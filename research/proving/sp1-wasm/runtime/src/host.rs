use alloc::{collections::BTreeSet, vec::Vec};
use core::fmt;
use wasmi::{Caller, Error, Extern, Linker, Memory, StoreLimits, errors::HostError};

use crate::{MAX_RETURN_DATA, Path, StateView, commitments::hash, gas};

pub(crate) struct Host<'a> {
    contract_id: Path,
    state: StateView<'a>,
    pub(crate) witnessed: BTreeSet<Path>,
    pub(crate) limits: StoreLimits,
}

impl<'a> Host<'a> {
    pub(crate) fn new(contract_id: Path, state: StateView<'a>, limits: StoreLimits) -> Self {
        Self {
            contract_id,
            state,
            witnessed: BTreeSet::new(),
            limits,
        }
    }
}

#[derive(Debug)]
pub(crate) enum HostFault {
    Ledger,
    StateWitness,
    Abort(i32, Vec<u8>),
    AbortTooLarge,
}

impl fmt::Display for HostFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ledger => f.write_str("gas ledger call failed"),
            Self::StateWitness => f.write_str("storage path is missing its proof"),
            Self::Abort(code, _) => write!(f, "contract abort {code}"),
            Self::AbortTooLarge => f.write_str("abort data exceeds the return-data limit"),
        }
    }
}

impl HostError for HostFault {}

pub(crate) fn install(linker: &mut Linker<Host<'_>>) -> Result<(), Error> {
    linker.func_wrap("env", "storage_len", storage_len)?;
    linker.func_wrap("env", "storage_read", storage_read)?;
    linker.func_wrap("env", "abort", abort)?;
    Ok(())
}

fn charge(caller: &mut Caller<'_, Host<'_>>, cost: u64) -> Result<(), Error> {
    let ledger_error = || Error::host(HostFault::Ledger);
    let get = caller
        .get_export("__zenon_gas_get")
        .and_then(Extern::into_func)
        .ok_or_else(ledger_error)?
        .typed::<(), i64>(&*caller)
        .map_err(|_| ledger_error())?;
    let set = caller
        .get_export("__zenon_gas_set")
        .and_then(Extern::into_func)
        .ok_or_else(ledger_error)?
        .typed::<i64, ()>(&*caller)
        .map_err(|_| ledger_error())?;
    let remaining = get.call(&mut *caller, ()).map_err(|_| ledger_error())?;
    if remaining < 0 || (remaining as u64) < cost {
        set.call(&mut *caller, -1).map_err(|_| ledger_error())?;
        return Err(Error::new("host charge exhausted the gas ledger"));
    }
    set.call(&mut *caller, remaining - cost as i64)
        .map_err(|_| ledger_error())
}

fn memory(caller: &Caller<'_, Host<'_>>) -> Result<Memory, Error> {
    caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| Error::new("expected contract memory"))
}

fn key_path(caller: &mut Caller<'_, Host<'_>>, ptr: u32, len: u32) -> Result<Path, Error> {
    if len > 32 {
        return Err(Error::new("storage key exceeds 32 bytes"));
    }
    let start = ptr as usize;
    let contract_memory = memory(caller)?;
    let key = start
        .checked_add(len as usize)
        .and_then(|end| contract_memory.data(&*caller).get(start..end))
        .ok_or_else(|| Error::new("storage key is outside contract memory"))?;
    let path = hash(&[&caller.data().contract_id, key]);
    if !caller.data().witnessed.contains(&path) {
        charge(caller, gas::WITNESS_KEY)?;
        caller.data_mut().witnessed.insert(path);
    }
    Ok(path)
}

fn storage_len(mut caller: Caller<'_, Host<'_>>, ptr: i32, len: i32) -> Result<i64, Error> {
    charge(&mut caller, gas::STORAGE_LEN)?;
    let path = key_path(&mut caller, ptr as u32, len as u32)?;
    Ok(caller
        .data()
        .state
        .get(&path)
        .map_err(|_| Error::host(HostFault::StateWitness))?
        .map_or(-1, |value| value.len() as i64))
}

fn storage_read(
    mut caller: Caller<'_, Host<'_>>,
    ptr: i32,
    len: i32,
    out_ptr: i32,
    out_len: i32,
) -> Result<i64, Error> {
    charge(&mut caller, gas::STORAGE_READ)?;
    let path = key_path(&mut caller, ptr as u32, len as u32)?;
    let Some(value) = caller
        .data()
        .state
        .get(&path)
        .map_err(|_| Error::host(HostFault::StateWitness))?
    else {
        return Ok(-1);
    };
    let size = value.len();
    charge(
        &mut caller,
        gas::STORAGE_READ_WORD * (size as u64).div_ceil(32),
    )?;
    let out_len = out_len as u32 as usize;
    if out_len < size {
        return Ok(-2);
    }
    let start = out_ptr as u32 as usize;
    let memory = memory(&caller)?;
    start
        .checked_add(out_len)
        .filter(|end| *end <= memory.data_size(&caller))
        .ok_or_else(|| Error::new("storage output is outside contract memory"))?;
    memory
        .write(&mut caller, start, value)
        .map_err(|_| Error::new("storage output is outside contract memory"))?;
    Ok(size as i64)
}

fn abort(mut caller: Caller<'_, Host<'_>>, code: i32, ptr: i32, len: i32) -> Result<(), Error> {
    let len = len as u32;
    charge(
        &mut caller,
        gas::ABORT + gas::ABORT_WORD * u64::from(len).div_ceil(32),
    )?;
    if len > MAX_RETURN_DATA {
        return Err(Error::host(HostFault::AbortTooLarge));
    }
    let mut data = Vec::new();
    if len != 0 {
        let start = ptr as u32 as usize;
        let memory = memory(&caller)?;
        let bytes = start
            .checked_add(len as usize)
            .and_then(|end| memory.data(&caller).get(start..end))
            .ok_or_else(|| Error::new("abort data is outside contract memory"))?;
        data.extend_from_slice(bytes);
    }
    Err(Error::host(HostFault::Abort(code, data)))
}
