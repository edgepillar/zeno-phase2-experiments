use alloc::vec::Vec;

use super::{
    Error, Result, check_body,
    binary::{I32, I64, Reader, Sections},
};

pub(super) const MAX_PAGES: u32 = 64;
const MAX_LOCALS: u32 = 8192;
const MAX_TOTAL_LOCALS: u64 = 1 << 20;
const MAX_FUNCTIONS: u32 = 8192;
const MAX_TYPES: u32 = 1024;
const MAX_TOTAL_PARAMS: usize = 1 << 16;
const MAX_GLOBALS: u32 = 1024;
const MAX_DATA_SEGMENTS: u32 = 1024;
const MAX_TABLE_ENTRIES: u32 = 10000;
const MAX_TOTAL_ELEMENT_ENTRIES: u32 = 16384;

struct Signature<'a> {
    params: &'a [u8],
    result: Option<u8>,
}

impl Signature<'_> {
    fn matches(&self, params: &[u8], result: Option<u8>) -> bool {
        self.params == params && self.result == result
    }
}

pub(super) struct Profile {
    pub(super) type_count: u32,
    pub(super) import_count: u32,
    pub(super) results: Vec<Option<u8>>,
    pub(super) minimum_pages: u32,
    pub(super) maximum_pages: u32,
}

impl Profile {
    pub(super) fn check(sections: &Sections<'_>) -> Result<Self> {
        let types = types(sections.read(1))?;
        let imports = imports(sections.read(2), &types)?;
        let funcs = functions(sections.read(3), &types)?;
        let table = table(sections.read(4))?;

        let mut memory = sections.read(5);
        memory.expect(1)?;
        let (minimum_pages, maximum) = memory.limits(MAX_PAGES)?;
        memory.end()?;

        let mutable_globals = globals(sections.read(6))?;
        exports(sections.read(7), imports, &funcs, table, &mutable_globals)?;
        elements(sections.read(9), table, imports + funcs.len() as u32)?;
        code(sections.read(10), &funcs)?;
        data(sections.read(11), minimum_pages)?;

        Ok(Self {
            type_count: types.len() as u32,
            import_count: imports,
            results: funcs.iter().map(|sig| sig.result).collect(),
            minimum_pages,
            maximum_pages: maximum.unwrap_or(MAX_PAGES).min(MAX_PAGES),
        })
    }
}

fn types(mut reader: Reader<'_>) -> Result<Vec<Signature<'_>>> {
    let count = reader.count(MAX_TYPES)?;
    let mut signatures = Vec::with_capacity(count as usize);
    let mut total_params = 0;
    for _ in 0..count {
        reader.expect(0x60)?;
        let params = reader.integer_types(MAX_LOCALS)?;
        total_params += params.len();
        if total_params > MAX_TOTAL_PARAMS {
            return Err(Error::Limit);
        }
        let result = reader.integer_types(1)?.first().copied();
        signatures.push(Signature { params, result });
    }
    reader.end()?;
    Ok(signatures)
}

fn imports(mut reader: Reader<'_>, types: &[Signature<'_>]) -> Result<u32> {
    let count = reader.count(3)?;
    let mut seen = 0u8;
    for _ in 0..count {
        if reader.name()? != "env" {
            return Err(Error::Profile);
        }
        let (bit, params, result): (u8, &[u8], _) = match reader.name()? {
            "storage_len" => (1, &[I32, I32], Some(I64)),
            "storage_read" => (2, &[I32, I32, I32, I32], Some(I64)),
            "abort" => (4, &[I32, I32, I32], None),
            _ => return Err(Error::Profile),
        };
        reader.expect(0)?;
        let sig = types.get(reader.unsigned()? as usize).ok_or(Error::Profile)?;
        if seen & bit != 0 || !sig.matches(params, result) {
            return Err(Error::Profile);
        }
        seen |= bit;
    }
    reader.end()?;
    Ok(count)
}

fn functions<'a>(
    mut reader: Reader<'_>,
    types: &'a [Signature<'a>],
) -> Result<Vec<&'a Signature<'a>>> {
    let count = reader.count(MAX_FUNCTIONS)?;
    let mut funcs = Vec::with_capacity(count as usize);
    for _ in 0..count {
        funcs.push(types.get(reader.unsigned()? as usize).ok_or(Error::Profile)?);
    }
    reader.end()?;
    Ok(funcs)
}

fn table(mut reader: Reader<'_>) -> Result<Option<u32>> {
    let count = reader.count(1)?;
    let minimum = if count == 1 {
        reader.expect(0x70)?;
        Some(reader.limits(MAX_TABLE_ENTRIES)?.0)
    } else {
        None
    };
    reader.end()?;
    Ok(minimum)
}

fn globals(mut reader: Reader<'_>) -> Result<Vec<bool>> {
    let count = reader.count(MAX_GLOBALS)?;
    let mut mutable = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let ty = reader.integer_type()?;
        mutable.push(match reader.byte()? {
            0 => false,
            1 => true,
            _ => return Err(Error::Profile),
        });
        reader.constant(ty)?;
    }
    reader.end()?;
    Ok(mutable)
}

fn exports(
    mut reader: Reader<'_>,
    imports: u32,
    funcs: &[&Signature<'_>],
    table: Option<u32>,
    mutable_globals: &[bool],
) -> Result<()> {
    let count = reader.count(u32::MAX)?;
    let mut memory = false;
    let mut run = false;
    for _ in 0..count {
        let name = reader.name()?;
        if name == "_start" || name.starts_with("__zenon_") {
            return Err(Error::Profile);
        }
        let kind = reader.byte()?;
        let index = reader.unsigned()?;
        match kind {
            0 if index < imports + funcs.len() as u32 => {
                if name == "run" {
                    let local = index.checked_sub(imports).ok_or(Error::Profile)? as usize;
                    if !funcs[local].matches(&[I32, I32], Some(I64)) {
                        return Err(Error::Profile);
                    }
                    run = true;
                }
            }
            1 if table.is_some() && index == 0 => {}
            2 if index == 0 => memory |= name == "memory",
            3 if mutable_globals.get(index as usize) == Some(&false) => {}
            _ => return Err(Error::Profile),
        }
    }
    reader.end()?;
    if memory && run { Ok(()) } else { Err(Error::Profile) }
}

fn elements(mut reader: Reader<'_>, table: Option<u32>, functions: u32) -> Result<()> {
    let count = reader.count(u32::MAX)?;
    let mut remaining_entries = MAX_TOTAL_ELEMENT_ENTRIES;
    for _ in 0..count {
        reader.expect(0)?;
        let offset = reader.constant(I32)? as u32;
        let entries = reader.count(remaining_entries)?;
        remaining_entries -= entries;
        let table_size = table.ok_or(Error::Profile)?;
        if u64::from(offset) + u64::from(entries) > u64::from(table_size) {
            return Err(Error::Profile);
        }
        for _ in 0..entries {
            if reader.unsigned()? >= functions {
                return Err(Error::Profile);
            }
        }
    }
    reader.end()
}

fn code(mut reader: Reader<'_>, funcs: &[&Signature<'_>]) -> Result<()> {
    let count = reader.count(MAX_FUNCTIONS)?;
    if count as usize != funcs.len() {
        return Err(Error::Profile);
    }
    let mut total_locals = 0;
    for sig in funcs {
        let locals = check_body(reader.sized()?)? + sig.params.len() as u64;
        total_locals += locals;
        if locals > u64::from(MAX_LOCALS) || total_locals > MAX_TOTAL_LOCALS {
            return Err(Error::Limit);
        }
    }
    reader.end()
}

fn data(mut reader: Reader<'_>, pages: u32) -> Result<()> {
    let count = reader.count(MAX_DATA_SEGMENTS)?;
    for _ in 0..count {
        reader.expect(0)?;
        let offset = reader.constant(I32)? as u32;
        let length = reader.sized()?.len();
        if u64::from(offset) + length as u64 > u64::from(pages) * 65_536 {
            return Err(Error::Profile);
        }
    }
    reader.end()
}
