use alloc::{vec, vec::Vec};
use wasmi::{
    Caller, CompilationMode, Config, Engine, Error, Extern, Linker, Memory, Module, Store,
    StoreLimits, StoreLimitsBuilder,
};

use crate::{ReplayError, wire::MAX_CODE};

const WORKER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/deploy-compiler.wasm"));
const WASI: &str = "wasi_snapshot_preview1";
const BAD_FD: i32 = 8;
const COMPILER_MEMORY: usize = 128 << 20;
const COMPILER_FUEL: u64 = 1_000_000_000;

#[derive(Default)]
pub(crate) struct Compiler(Option<(Engine, Module)>);

struct CompilerIo<'a> {
    source: &'a [u8],
    output: Option<Vec<u8>>,
    status: Option<i32>,
    clock: u64,
    limits: StoreLimits,
}

impl Compiler {
    pub(crate) fn instrument(&mut self, source: &[u8]) -> Result<Option<Vec<u8>>, ReplayError> {
        if self.0.is_none() {
            if WORKER.is_empty() {
                return Err(ReplayError::DeploymentCompiler(Error::new(
                    "deployment compiler was not embedded",
                )));
            }
            let mut config = Config::default();
            config
                .consume_fuel(true)
                .compilation_mode(CompilationMode::LazyTranslation);
            let engine = Engine::new(&config);
            let module = Module::new(&engine, WORKER).map_err(ReplayError::DeploymentCompiler)?;
            self.0 = Some((engine, module));
        }
        let (engine, module) = self.0.as_ref().expect("compiled worker");
        run(engine, module, source).map_err(ReplayError::DeploymentCompiler)
    }
}

fn run(engine: &Engine, module: &Module, source: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    let limits = StoreLimitsBuilder::new()
        .instances(1)
        .memories(1)
        .memory_size(COMPILER_MEMORY)
        .build();
    let mut store = Store::new(
        engine,
        CompilerIo {
            source,
            output: None,
            status: None,
            clock: 1,
            limits,
        },
    );
    store.limiter(|io| &mut io.limits);
    store.set_fuel(COMPILER_FUEL)?;
    let mut linker = Linker::new(engine);
    install_io(&mut linker)?;
    install_startup(&mut linker)?;
    let instance = linker.instantiate_and_start(&mut store, module)?;
    let main = instance.get_typed_func::<(), ()>(&store, "_start")?;
    if let Err(error) = main.call(&mut store, ())
        && error.i32_exit_status() != Some(0)
    {
        return Err(error);
    }
    let output = store.data_mut().output.take();
    match (store.data().status, &output) {
        (Some(0), None) | (Some(1), Some(_)) => Ok(output),
        _ => Err(Error::new("compiler did not return a complete result")),
    }
}

fn memory(caller: &Caller<'_, CompilerIo<'_>>) -> Result<Memory, Error> {
    caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| Error::new("compiler memory missing"))
}

fn write(caller: &mut Caller<'_, CompilerIo<'_>>, ptr: i32, bytes: &[u8]) -> Result<(), Error> {
    memory(caller)?
        .write(caller, ptr as u32 as usize, bytes)
        .map_err(|_| Error::new("compiler memory write outside its bounds"))
}

fn install_io(linker: &mut Linker<CompilerIo<'_>>) -> Result<(), Error> {
    linker.func_wrap(
        "zeno",
        "source_size",
        |caller: Caller<'_, CompilerIo<'_>>| caller.data().source.len() as i32,
    )?;
    linker.func_wrap(
        "zeno",
        "read_source",
        |mut caller: Caller<'_, CompilerIo<'_>>, ptr: i32, len: i32| {
            let source = caller.data().source;
            if len as u32 as usize != source.len() {
                return Err(Error::new("compiler requested the wrong source length"));
            }
            write(&mut caller, ptr, source)
        },
    )?;
    linker.func_wrap(
        "zeno",
        "write_instrumented",
        |mut caller: Caller<'_, CompilerIo<'_>>, ptr: i32, len: i32| {
            let len = len as u32 as usize;
            if len == 0 || len > MAX_CODE || caller.data().output.is_some() {
                return Err(Error::new("invalid compiler output length or count"));
            }
            let mut output = vec![0; len];
            memory(&caller)?
                .read(&caller, ptr as u32 as usize, &mut output)
                .map_err(|_| Error::new("invalid compiler output address"))?;
            caller.data_mut().output = Some(output);
            Ok(())
        },
    )?;
    linker.func_wrap(
        "zeno",
        "finish",
        |mut caller: Caller<'_, CompilerIo<'_>>, status: i32| {
            if !matches!(status, 0 | 1) || caller.data().status.is_some() {
                return Err(Error::new("invalid compiler response status"));
            }
            caller.data_mut().status = Some(status);
            Ok(())
        },
    )?;
    Ok(())
}

fn no_arguments(
    mut caller: Caller<'_, CompilerIo<'_>>,
    count: i32,
    size: i32,
) -> Result<i32, Error> {
    write(&mut caller, count, &[0; 4])?;
    write(&mut caller, size, &[0; 4])?;
    Ok(0)
}

fn install_startup(linker: &mut Linker<CompilerIo<'_>>) -> Result<(), Error> {
    linker.func_wrap(WASI, "sched_yield", || 0i32)?;
    linker.func_wrap(WASI, "proc_exit", |status: i32| -> Result<(), Error> {
        Err(Error::i32_exit(status))
    })?;
    linker.func_wrap(WASI, "args_get", |_: i32, _: i32| 0i32)?;
    linker.func_wrap(WASI, "environ_get", |_: i32, _: i32| 0i32)?;
    linker.func_wrap(WASI, "args_sizes_get", no_arguments)?;
    linker.func_wrap(WASI, "environ_sizes_get", no_arguments)?;
    linker.func_wrap(
        WASI,
        "clock_time_get",
        |mut caller: Caller<'_, CompilerIo<'_>>, _: i32, _: i64, ptr: i32| {
            let clock = caller.data().clock;
            caller.data_mut().clock = clock.saturating_add(1_000_000);
            write(&mut caller, ptr, &clock.to_le_bytes())?;
            Ok::<i32, Error>(0)
        },
    )?;
    linker.func_wrap(
        WASI,
        "random_get",
        |mut caller: Caller<'_, CompilerIo<'_>>, ptr: i32, len: i32| {
            let start = ptr as u32 as usize;
            let end = start
                .checked_add(len as u32 as usize)
                .ok_or_else(|| Error::new("compiler seed range overflow"))?;
            memory(&caller)?
                .data_mut(&mut caller)
                .get_mut(start..end)
                .ok_or_else(|| Error::new("compiler seed outside memory"))?
                .fill(0x5a);
            Ok::<i32, Error>(0)
        },
    )?;
    linker.func_wrap(
        WASI,
        "poll_oneoff",
        |_: i32, _: i32, _: i32, _: i32| -> Result<i32, Error> {
            Err(Error::new("compiler cannot poll host resources"))
        },
    )?;
    // The pinned runtime probes descriptors during startup. It has no preopened files or host I/O.
    linker.func_wrap(WASI, "fd_close", |_: i32| BAD_FD)?;
    linker.func_wrap(WASI, "fd_read", |_: i32, _: i32, _: i32, _: i32| BAD_FD)?;
    linker.func_wrap(
        WASI,
        "fd_write",
        |caller: Caller<'_, CompilerIo<'_>>,
         _: i32,
         ptr: i32,
         _: i32,
         _: i32|
         -> Result<i32, Error> {
            let data = memory(&caller)?.data(&caller);
            let index = ptr as u32 as usize;
            let record = data
                .get(index..index.saturating_add(8))
                .ok_or_else(|| Error::new("invalid compiler diagnostic address"))?;
            let start = u32::from_le_bytes(record[..4].try_into().unwrap()) as usize;
            let size = u32::from_le_bytes(record[4..].try_into().unwrap()).min(160) as usize;
            let diagnostic = data
                .get(start..start.saturating_add(size))
                .and_then(|bytes| core::str::from_utf8(bytes).ok())
                .unwrap_or("compiler wrote a diagnostic");
            Err(Error::new(diagnostic))
        },
    )?;
    linker.func_wrap(WASI, "fd_fdstat_get", |_: i32, _: i32| BAD_FD)?;
    linker.func_wrap(WASI, "fd_fdstat_set_flags", |_: i32, _: i32| BAD_FD)?;
    linker.func_wrap(WASI, "fd_prestat_get", |_: i32, _: i32| BAD_FD)?;
    linker.func_wrap(WASI, "fd_prestat_dir_name", |_: i32, _: i32, _: i32| BAD_FD)?;
    linker.func_wrap(
        WASI,
        "path_filestat_get",
        |_: i32, _: i32, _: i32, _: i32, _: i32| BAD_FD,
    )?;
    linker.func_wrap(
        WASI,
        "path_open",
        |_: i32, _: i32, _: i32, _: i32, _: i32, _: i64, _: i64, _: i32, _: i32| BAD_FD,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the pinned Go deployment compiler WASM"]
    fn compiler_accepts_core_module_and_rejects_invalid_source() {
        let source = b"\0asm\x01\0\0\0\x01\x07\x01\x60\x02\x7f\x7f\x01\x7e\x03\x02\x01\0\x05\x03\x01\0\x01\x07\x10\x02\x06memory\x02\0\x03run\0\0\x0a\x06\x01\x04\0\x42\0\x0b";
        let mut compiler = Compiler::default();
        assert!(compiler.instrument(source).unwrap().unwrap().len() > source.len());
        assert!(compiler.instrument(b"invalid module").unwrap().is_none());
    }
}
