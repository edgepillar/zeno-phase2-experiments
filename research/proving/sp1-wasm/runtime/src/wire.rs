use alloc::vec::Vec;

use crate::{Exit, Outcome, Path, ReplayError, State, StateView, commitments::hash, run};

const WITNESS: &[u8] = b"zeno:wasm-engine-witness:v1\0";
const PUBLIC: &[u8] = b"zeno:wasm-engine-run:v1\0";
pub(crate) const MAX_BUDGET: u64 = 100_000_000;
pub(crate) const MAX_CODE: usize = 1 << 20;
pub(crate) const MAX_WITNESS: usize = 8 << 20;
pub(crate) const MAX_PAYLOAD: usize = 8 << 10;
pub(crate) const MAX_FRAME: usize = 254 + MAX_PAYLOAD;
pub(crate) const MAX_STATE_VALUE: usize = 16 << 10;

pub(crate) struct Call<'a> {
    pub(crate) code: &'a [u8],
    pub(crate) frame: &'a [u8],
    pub(crate) budget: u64,
    pub(crate) contract_id: Path,
    pub(crate) state: StateView<'a>,
}

pub(crate) struct Frame<'a> {
    pub(crate) caller: Path,
    pub(crate) contract_id: Path,
    pub(crate) code_hash: Path,
    pub(crate) index: u64,
    pub(crate) asset: Path,
    pub(crate) amount: Path,
    pub(crate) payload: &'a [u8],
}

pub(crate) fn frame(mut raw: &[u8]) -> Result<Frame<'_>, ReplayError> {
    if read_u16(&mut raw)? != 1 {
        return Err(ReplayError::Witness);
    }
    cut(&mut raw, 32)?; // Chain ID.
    let caller = take(&mut raw)?;
    let contract_id = take(&mut raw)?;
    let code_hash = take(&mut raw)?;
    cut(&mut raw, 48)?; // Momentum height, time and hash.
    let result = Frame {
        caller,
        contract_id,
        code_hash,
        index: read_u64(&mut raw)?,
        asset: asset(&mut raw)?,
        amount: take(&mut raw)?,
        payload: sized(&mut raw, MAX_PAYLOAD)?,
    };
    finish(raw)?;
    Ok(result)
}

/// Execute one instrumented Phase 1 frame and commit its engine outcome.
/// The replay consumes a fixture snapshot and measures the interpreter boundary.
pub fn replay(witness: &[u8]) -> Result<Vec<u8>, ReplayError> {
    if witness.len() > MAX_WITNESS {
        return Err(ReplayError::Witness);
    }
    let mut fields = witness.strip_prefix(WITNESS).ok_or(ReplayError::Witness)?;
    let budget = read_u64(&mut fields)?;
    if budget > MAX_BUDGET {
        return Err(ReplayError::Witness);
    }
    let code = sized(&mut fields, MAX_CODE)?;
    let frame_bytes = sized(&mut fields, MAX_FRAME)?;
    let frame = frame(frame_bytes)?;
    if hash(&[code]) != frame.code_hash {
        return Err(ReplayError::CodeHash);
    }
    let state = read_state(&mut fields)?;
    finish(fields)?;
    let outcome = run(Call {
        code,
        frame: frame_bytes,
        budget,
        contract_id: frame.contract_id,
        state: StateView {
            values: &state,
            proven: None,
        },
    })?;
    Ok(encode(hash(&[witness]), outcome))
}

pub(crate) fn read_state(fields: &mut &[u8]) -> Result<State, ReplayError> {
    let count = read_u16(fields)?;
    let mut state = State::new();
    for _ in 0..count {
        let path = take(fields)?;
        let value = sized(fields, MAX_STATE_VALUE)?;
        if state
            .last_key_value()
            .is_some_and(|(previous, _)| *previous >= path)
        {
            return Err(ReplayError::Witness);
        }
        state.insert(path, value.to_vec());
    }
    Ok(state)
}

fn encode(witness: Path, outcome: Outcome) -> Vec<u8> {
    let (kind, ret, code, result, revert): (u8, i64, i32, &[u8], &[u8]) = match &outcome.exit {
        Exit::Returned(ret, result) => (0, *ret, 0, result, &[]),
        Exit::Aborted(code, revert) => (1, 0, *code, &[], revert),
        Exit::OutOfGas => (2, 0, 0, &[], &[]),
        Exit::Trapped => (3, 0, 0, &[], &[]),
        Exit::AbortTooLarge => (4, 0, 0, &[], &[]),
        Exit::ResultTooLarge => (5, 0, 0, &[], &[]),
    };
    let mut bytes = PUBLIC.to_vec();
    bytes.extend_from_slice(&witness);
    bytes.push(kind);
    bytes.extend_from_slice(&outcome.gas_used.to_be_bytes());
    bytes.extend_from_slice(&ret.to_be_bytes());
    bytes.extend_from_slice(&code.to_be_bytes());
    for item in [result, revert] {
        write_bytes(&mut bytes, item);
    }
    bytes.extend_from_slice(&(outcome.witnessed.len() as u32).to_be_bytes());
    for path in outcome.witnessed {
        bytes.extend_from_slice(&path);
    }
    bytes
}

pub(crate) fn take<const N: usize>(fields: &mut &[u8]) -> Result<[u8; N], ReplayError> {
    let (value, rest) = fields.split_first_chunk().ok_or(ReplayError::Witness)?;
    *fields = rest;
    Ok(*value)
}

pub(crate) fn cut<'a>(fields: &mut &'a [u8], count: usize) -> Result<&'a [u8], ReplayError> {
    let (value, rest) = fields.split_at_checked(count).ok_or(ReplayError::Witness)?;
    *fields = rest;
    Ok(value)
}

pub(crate) fn read_u16(fields: &mut &[u8]) -> Result<u16, ReplayError> {
    Ok(u16::from_be_bytes(take(fields)?))
}

pub(crate) fn read_u32(fields: &mut &[u8]) -> Result<u32, ReplayError> {
    Ok(u32::from_be_bytes(take(fields)?))
}

pub(crate) fn read_u64(fields: &mut &[u8]) -> Result<u64, ReplayError> {
    Ok(u64::from_be_bytes(take(fields)?))
}

pub(crate) fn sized<'a>(fields: &mut &'a [u8], maximum: usize) -> Result<&'a [u8], ReplayError> {
    let size = read_u32(fields)? as usize;
    if size > maximum {
        return Err(ReplayError::Witness);
    }
    cut(fields, size)
}

pub(crate) fn asset(fields: &mut &[u8]) -> Result<Path, ReplayError> {
    let asset: Path = take(fields)?;
    if asset[..22] != [0; 22] {
        return Err(ReplayError::Witness);
    }
    Ok(asset)
}

pub(crate) fn finish(fields: &[u8]) -> Result<(), ReplayError> {
    if fields.is_empty() {
        Ok(())
    } else {
        Err(ReplayError::Witness)
    }
}

pub(crate) fn write_bytes(output: &mut Vec<u8>, raw: &[u8]) {
    output.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    output.extend_from_slice(raw);
}
