#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod admitted;
mod batch;
mod caps;
mod commitments;
#[cfg(not(feature = "native-instrumentor"))]
mod compiler;
#[cfg(feature = "native-instrumentor")]
#[path = "native_compiler.rs"]
mod compiler;
mod da;
mod deployment;
mod effects;
mod host;
#[cfg(feature = "native-instrumentor")]
mod instrument;
mod sparse;
mod transition;
mod wire;

use alloc::{collections::BTreeSet, vec::Vec};
use wasmi::{Config, Engine, ExternType, Linker, Module, Store, StoreLimitsBuilder, TrapCode};

use host::{Host, HostFault};
use wire::Call;

pub use admitted::{ADMITTED_WITNESS, replay_admitted};
pub use batch::{BATCH_WITNESS, BATCH_WITNESS_V2, replay_batch};
pub use transition::{SPARSE_WITNESS, WITNESS as TRANSITION_WITNESS, replay_transition};
pub use wire::replay;

mod gas {
    include!(concat!(env!("OUT_DIR"), "/gas.rs"));
}

const MEMORY_PAGES: u64 = 64;
const PAGE_BYTES: usize = 65_536;
const MAX_RESULT: usize = 64 << 10;
const MAX_RETURN_DATA: u32 = 4 << 10;
// A qualification bound for the interpreter. Exhaustion stops the experiment
// without emitting a Phase 1 outcome or treating Wasmi fuel as protocol gas.
const EXECUTION_FUEL: u64 = 10_000_000;

type Path = [u8; 32];
type State = alloc::collections::BTreeMap<Path, Vec<u8>>;
type StateDiff = alloc::collections::BTreeMap<Path, Option<Vec<u8>>>;

#[derive(Clone, Copy)]
struct StateView<'a> {
    values: &'a State,
    proven: Option<&'a [Path]>,
}

impl<'a> StateView<'a> {
    fn get(self, path: &Path) -> Result<Option<&'a [u8]>, ReplayError> {
        if self
            .proven
            .is_some_and(|keys| keys.binary_search(path).is_err())
        {
            return Err(ReplayError::StateWitness);
        }
        Ok(self.values.get(path).map(Vec::as_slice))
    }
}

#[derive(Debug)]
pub enum ReplayError {
    Witness,
    CodeHash,
    Profile,
    Engine(wasmi::Error),
    GasLedger,
    ExecutionFuel,
    State,
    StateWitness,
    CapWitness,
    Admission(zeno_settlement_claim::replay_witness::WitnessError),
    DaWitness,
    BatchAssetLimit,
    BatchAmountOverflow,
    BatchWithdrawalCap,
    DeploymentWitness,
    DeploymentCompiler(wasmi::Error),
}

impl From<wasmi::Error> for ReplayError {
    fn from(error: wasmi::Error) -> Self {
        Self::Engine(error)
    }
}

enum Exit {
    Returned(i64, Vec<u8>),
    Aborted(i32, Vec<u8>),
    OutOfGas,
    Trapped,
    AbortTooLarge,
    ResultTooLarge,
}

struct Outcome {
    exit: Exit,
    gas_used: u64,
    witnessed: BTreeSet<Path>,
}

fn run(call: Call<'_>) -> Result<Outcome, ReplayError> {
    let mut config = Config::default();
    config
        .allow_start_fn(false)
        .floats(false)
        .wasm_sign_extension(false)
        .wasm_saturating_float_to_int(false)
        .wasm_multi_value(false)
        .wasm_bulk_memory(false)
        .wasm_reference_types(false)
        .wasm_tail_call(false)
        .wasm_extended_const(false)
        .consume_fuel(true);
    let engine = Engine::new(&config);
    let module = Module::new(&engine, call.code)?;
    let Some(ExternType::Memory(memory)) = module.get_export("memory") else {
        return Err(ReplayError::Profile);
    };
    if memory.is_64() || memory.maximum().is_none_or(|pages| pages > MEMORY_PAGES) {
        return Err(ReplayError::Profile);
    }
    let initial = gas::INITIAL_PAGE * memory.minimum();
    let Some(remaining) = call.budget.checked_sub(initial) else {
        return Ok(Outcome {
            exit: Exit::OutOfGas,
            gas_used: call.budget,
            witnessed: BTreeSet::new(),
        });
    };

    let limits = StoreLimitsBuilder::new()
        .instances(1)
        .memories(1)
        .memory_size(MEMORY_PAGES as usize * PAGE_BYTES)
        .tables(1)
        .table_elements(10_000)
        .build();
    let mut store = Store::new(&engine, Host::new(call.contract_id, call.state, limits));
    store.limiter(|host| &mut host.limits);
    store.set_fuel(EXECUTION_FUEL)?;
    let mut linker = Linker::new(&engine);
    host::install(&mut linker)?;
    let instance = linker.instantiate_and_start(&mut store, &module)?;
    let memory = instance
        .get_memory(&store, "memory")
        .ok_or(ReplayError::Profile)?;
    let set = instance.get_typed_func::<i64, ()>(&store, "__zenon_gas_set")?;
    let get = instance.get_typed_func::<(), i64>(&store, "__zenon_gas_get")?;
    set.call(&mut store, remaining as i64)?;
    if memory.write(&mut store, 0, call.frame).is_err() {
        return Ok(Outcome {
            exit: Exit::Trapped,
            gas_used: initial,
            witnessed: BTreeSet::new(),
        });
    }
    let run = instance.get_typed_func::<(i32, i32), i64>(&store, "run")?;
    let result = run.call(&mut store, (0, call.frame.len() as i32));
    if let Err(error) = &result {
        if error.as_trap_code() == Some(TrapCode::OutOfFuel) {
            return Err(ReplayError::ExecutionFuel);
        }
        match error.downcast_ref::<HostFault>() {
            Some(HostFault::Ledger) => return Err(ReplayError::GasLedger),
            Some(HostFault::StateWitness) => return Err(ReplayError::StateWitness),
            _ => {}
        }
    }
    let gas = get.call(&mut store, ())?;
    let gas_used = if gas < 0 {
        call.budget
    } else {
        call.budget
            .checked_sub(gas as u64)
            .ok_or(ReplayError::GasLedger)?
    };
    let exit = match result {
        Ok(ret) => returned(ret, memory.data(&store)),
        Err(error) => match error.downcast::<HostFault>() {
            Some(HostFault::Abort(code, data)) => Exit::Aborted(code, data),
            Some(HostFault::AbortTooLarge) => Exit::AbortTooLarge,
            _ if gas < 0 => Exit::OutOfGas,
            _ => Exit::Trapped,
        },
    };
    Ok(Outcome {
        exit,
        gas_used,
        witnessed: core::mem::take(&mut store.data_mut().witnessed),
    })
}

fn returned(ret: i64, memory: &[u8]) -> Exit {
    if ret < 0 {
        return Exit::Returned(ret, Vec::new());
    }
    let pointer = (ret as u64 >> 32) as usize;
    let len = ret as u32 as usize;
    // Bounds precede the blob-size check. Copy only after both checks pass.
    let Some(bytes) = pointer
        .checked_add(len)
        .and_then(|end| memory.get(pointer..end))
    else {
        return Exit::Trapped;
    };
    if bytes.len() > MAX_RESULT {
        return Exit::ResultTooLarge;
    }
    Exit::Returned(ret, bytes.to_vec())
}
