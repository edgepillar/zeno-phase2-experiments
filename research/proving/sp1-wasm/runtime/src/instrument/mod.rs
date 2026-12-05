//! Deterministic deployment compiler for the Phase 1 integer WASM profile.
//! Serialization follows Zeno-L2/zeno-executor at a14bf0e08dad8eabeb1a0e0add9bbaf1e2adac9f.

mod binary;
mod profile;
#[cfg(test)]
mod tests;

use alloc::vec::Vec;
use wasm_encoder::{BlockType, Encode, Function, Instruction, Module, RawSection};
use wasmparser::{Validator, WasmFeatures};

use self::{
    binary::{I32, I64, Reader, Sections, VOID},
    profile::Profile,
};

include!(concat!(env!("OUT_DIR"), "/instrument_gas.rs"));

const MAX_OUTPUT: usize = 1 << 20;
const MAX_SOURCE: usize = 256 << 10;
const MAX_STACK_DEPTH: i32 = 512;
const HELPER_COUNT: u32 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Error {
    Encoding,
    Profile,
    Limit,
    CoreValidation,
}

type Result<T> = core::result::Result<T, Error>;

pub(super) fn instrument(source: &[u8]) -> Result<Vec<u8>> {
    if source.len() > MAX_SOURCE {
        return Err(Error::Limit);
    }
    let sections = Sections::parse(source)?;
    let profile = Profile::check(&sections)?;
    validate_core(source)?;
    let bytes = rewrite(&sections, profile)?;
    validate_core(&bytes)?;
    Ok(bytes)
}

fn validate_core(bytes: &[u8]) -> Result<()> {
    // This runs on the original index spaces before any helper is appended.
    let features = WasmFeatures::WASM1.difference(WasmFeatures::FLOATS);
    Validator::new_with_features(features)
        .validate_all(bytes)
        .map(|_| ())
        .map_err(|_| Error::CoreValidation)
}

fn section(module: &mut Module, id: u8, data: &[u8]) {
    module.section(&RawSection { id, data });
}

fn extended_vector(sections: &Sections<'_>, id: u8, additional: u32) -> Result<(u32, Vec<u8>)> {
    let mut reader = sections.read(id);
    let size = reader.unsigned()?;
    let mut payload = Vec::new();
    (size + additional).encode(&mut payload);
    payload.extend_from_slice(reader.remaining());
    Ok((size, payload))
}

fn rewrite(sections: &Sections<'_>, profile: Profile) -> Result<Vec<u8>> {
    let mut module = Module::new();
    let first_helper = profile.import_count + profile.results.len() as u32;
    let first_type = profile.type_count;

    let (_, mut types) = extended_vector(sections, 1, 4)?;
    for (params, results) in [
        (&[I64][..], &[][..]),
        (&[], &[]),
        (&[I32], &[I32]),
        (&[], &[I64]),
    ] {
        types.push(0x60);
        params.encode(&mut types);
        results.encode(&mut types);
    }
    section(&mut module, 1, &types);
    if let Some(imports) = sections.get(2) {
        section(&mut module, 2, imports);
    }

    let (_, mut functions) = extended_vector(sections, 3, HELPER_COUNT)?;
    for offset in [0, 1, 1, 2, 3, 0] {
        (first_type + offset).encode(&mut functions);
    }
    section(&mut module, 3, &functions);
    if let Some(table) = sections.get(4) {
        section(&mut module, 4, table);
    }

    let mut memory = alloc::vec![1, 1];
    profile.minimum_pages.encode(&mut memory);
    profile.maximum_pages.encode(&mut memory);
    section(&mut module, 5, &memory);

    let (gas_global, mut globals) = extended_vector(sections, 6, 2)?;
    // Neither helper global is exported.
    globals.extend_from_slice(&[I64, 1, 0x42, 0, 0x0b, I32, 1, 0x41, 0, 0x0b]);
    section(&mut module, 6, &globals);

    let (_, mut exports) = extended_vector(sections, 7, 2)?;
    for (name, index) in [("__zenon_gas_get", first_helper + 4), ("__zenon_gas_set", first_helper + 5)] {
        name.encode(&mut exports);
        exports.push(0);
        index.encode(&mut exports);
    }
    section(&mut module, 7, &exports);
    if let Some(elements) = sections.get(9) {
        section(&mut module, 9, elements);
    }

    let mut original_code = sections.read(10);
    let functions = original_code.unsigned()?;
    let mut code = Vec::new();
    (functions + HELPER_COUNT).encode(&mut code);
    for result in profile.results {
        let body = original_code.sized()?;
        let rewritten = rewrite_body(body, result, first_helper)?;
        rewritten.as_slice().encode(&mut code);
        if code.len() > MAX_OUTPUT {
            return Err(Error::Limit);
        }
    }
    original_code.end()?;
    append_helpers(&mut code, first_helper, gas_global, profile.maximum_pages);
    section(&mut module, 10, &code);
    if let Some(data) = sections.get(11) {
        section(&mut module, 11, data);
    }

    let bytes = module.finish();
    if bytes.len() > MAX_OUTPUT {
        return Err(Error::Limit);
    }
    Ok(bytes)
}

fn read_locals(reader: &mut Reader<'_>) -> Result<u64> {
    let mut declared = 0;
    for _ in 0..reader.count(u32::MAX)? {
        declared += u64::from(reader.unsigned()?);
        reader.integer_type()?;
    }
    Ok(declared)
}

fn check_body(body: &[u8]) -> Result<u64> {
    let mut reader = Reader::new(body);
    let declared = read_locals(&mut reader)?;
    scan_instructions(body, &mut reader, |_, _, _| Ok(()))?;
    Ok(declared)
}

fn scan_instructions(
    body: &[u8],
    reader: &mut Reader<'_>,
    mut visit: impl FnMut(&[u8], u64, bool) -> Result<()>,
) -> Result<()> {
    let mut depth = 1;
    while depth > 0 {
        let start = reader.position;
        let opcode = reader.byte()?;
        let mut cost = OPCODE_COST[usize::from(opcode)];
        if cost == 0 {
            return Err(Error::Profile);
        }
        match opcode {
            0x02..=0x04 => {
                if !matches!(reader.byte()?, I32 | I64 | VOID) {
                    return Err(Error::Profile);
                }
                depth += 1;
            }
            0x0b => depth -= 1,
            0x0c | 0x0d | 0x10 | 0x20..=0x24 => {
                reader.unsigned()?;
            }
            0x0e => {
                let targets = reader.count(u32::MAX)?;
                for _ in 0..=targets {
                    reader.unsigned()?;
                }
                cost += (u64::from(targets) + 1) * BR_TARGET_COST;
            }
            0x11 => {
                reader.unsigned()?;
                reader.expect(0)?;
            }
            0x28..=0x3e => {
                reader.unsigned()?;
                reader.unsigned()?;
            }
            0x3f | 0x40 => reader.expect(0)?,
            0x41 => {
                reader.signed(32)?;
            }
            0x42 => {
                reader.signed(64)?;
            }
            _ => {}
        }
        visit(&body[start..reader.position], cost, depth == 0)?;
    }
    reader.end()
}

fn rewrite_body(body: &[u8], result: Option<u8>, first_helper: u32) -> Result<Vec<u8>> {
    let mut reader = Reader::new(body);
    let declared = read_locals(&mut reader)?;
    let mut out = body[..reader.position].to_vec();
    Instruction::Call(first_helper + 1).encode(&mut out);
    out.extend_from_slice(&[0x02, result.unwrap_or(VOID)]);

    let mut segment = Vec::new();
    let mut total = declared * LOCAL_COST;
    scan_instructions(body, &mut reader, |bytes, cost, final_end| {
        total += cost;
        let opcode = bytes[0];
        if !final_end {
            match opcode {
                0x40 => Instruction::Call(first_helper + 3).encode(&mut segment),
                0x0f => {
                    Instruction::Call(first_helper + 2).encode(&mut segment);
                    segment.extend_from_slice(bytes);
                }
                _ => segment.extend_from_slice(bytes),
            }
        }
        if matches!(opcode, 0x00 | 0x03..=0x05 | 0x0b..=0x0f) {
            if total != 0 {
                Instruction::I64Const(total as i64).encode(&mut out);
                Instruction::Call(first_helper).encode(&mut out);
            }
            out.extend_from_slice(&segment);
            segment.clear();
            total = 0;
        }
        Ok(())
    })?;

    // Falling through the original final end pays its segment. A branch to the
    // original function label lands at the end of this wrapper and skips it.
    Instruction::End.encode(&mut out);
    Instruction::Call(first_helper + 2).encode(&mut out);
    Instruction::End.encode(&mut out);
    Ok(out)
}

fn append_helpers(code: &mut Vec<u8>, charge: u32, gas: u32, maximum_pages: u32) {
    use Instruction::*;

    fn append(code: &mut Vec<u8>, instructions: &[Instruction<'_>]) {
        let mut function = Function::new([]);
        for instruction in instructions {
            function.instruction(instruction);
        }
        function.encode(code);
    }

    let depth = gas + 1;
    append(code, &[
        GlobalGet(gas), LocalGet(0), I64LtS, If(BlockType::Empty),
        I64Const(-1), GlobalSet(gas), Unreachable, End,
        GlobalGet(gas), LocalGet(0), I64Sub, GlobalSet(gas), End,
    ]);
    append(code, &[
        GlobalGet(depth), I32Const(1), I32Add, GlobalSet(depth),
        GlobalGet(depth), I32Const(MAX_STACK_DEPTH), I32GtS, If(BlockType::Empty),
        Unreachable, End, End,
    ]);
    append(code, &[GlobalGet(depth), I32Const(1), I32Sub, GlobalSet(depth), End]);
    append(code, &[
        LocalGet(0), I32Const(maximum_pages as i32), MemorySize(0), I32Sub, I32GtU,
        If(BlockType::Empty), I32Const(-1), Return, End,
        LocalGet(0), I64ExtendI32U, I64Const(crate::gas::INITIAL_PAGE as i64),
        I64Mul, Call(charge), LocalGet(0), MemoryGrow(0), End,
    ]);
    append(code, &[GlobalGet(gas), End]);
    append(code, &[LocalGet(0), GlobalSet(gas), End]);
}
