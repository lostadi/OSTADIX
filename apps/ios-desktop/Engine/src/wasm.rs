//! Local interpreter for the single bundled OSTADIX WASI Preview 1 command.
//! Only the translated module is shared. Each run has fresh state, store,
//! memory, file descriptors and fuel. No ambient WASI implementation is linked.
use std::{
    sync::OnceLock,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use wasmi::{
    Caller, Config, Engine, Error, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder,
};

const MODULE: &[u8] = include_bytes!("../../Wasm/ostadix.wasm");
const ABI: &str = "wasi_snapshot_preview1";
const FUEL: u64 = 750_000_000;
const INPUT: usize = 16 * 1024;
const OUTPUT: usize = 256 * 1024;
const BADFD: i32 = 8;
const DENIED: i32 = 76;
const INVALID: i32 = 28;
type Host<'a> = Caller<'a, State>;
type Status = Result<i32, Error>;

struct State {
    input: Vec<u8>,
    cursor: usize,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    closed: [bool; 3],
    started: Instant,
    entropy_left: usize,
    limits: StoreLimits,
}
impl State {
    fn new(src: &str) -> Self {
        Self {
            input: src.as_bytes().to_vec(),
            cursor: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            closed: [false; 3],
            started: Instant::now(),
            entropy_left: 256 * 1024,
            limits: StoreLimitsBuilder::new()
                .instances(1)
                .memories(1)
                .tables(1)
                .memory_size(64 * 1024 * 1024)
                .table_elements(65_536)
                .trap_on_grow_failure(true)
                .build(),
        }
    }
    fn open(&self, fd: i32) -> bool {
        self.closed.get(fd as usize) == Some(&false)
    }
}

fn memory(c: &Host<'_>) -> Result<Memory, Error> {
    c.get_export("memory")
        .and_then(|e| e.into_memory())
        .ok_or_else(|| Error::new("Missing WASI memory"))
}
fn region(mem: &mut [u8], offset: usize, size: usize) -> Result<&mut [u8], Error> {
    mem.get_mut(offset..offset.saturating_add(size))
        .ok_or_else(|| Error::new("Invalid WASI buffer"))
}
fn put(c: &mut Host<'_>, p: i32, bytes: &[u8]) -> Result<(), Error> {
    let m = memory(c)?;
    region(m.data_mut(c), p as u32 as usize, bytes.len())?.copy_from_slice(bytes);
    Ok(())
}

fn transfer(mut c: Host<'_>, fd: i32, ptr: i32, count: i32, done: i32, write: bool) -> Status {
    if !c.data().open(fd) || write != (fd != 0) {
        return Ok(BADFD);
    }
    if !(0..=128).contains(&count) {
        return Ok(INVALID);
    }
    let m = memory(&c)?;
    let (mem, state) = m.data_and_store_mut(&mut c);
    let mut bytes = 0usize;
    for i in 0..count as usize {
        let pair = region(mem, ptr as u32 as usize + i * 8, 8)?;
        let p = u32::from_le_bytes(pair[..4].try_into().unwrap()) as usize;
        let n = u32::from_le_bytes(pair[4..].try_into().unwrap()) as usize;
        let data = region(mem, p, n)?;
        if write {
            if n > OUTPUT - state.stdout.len() - state.stderr.len() {
                return Err(Error::new("WASI output exceeds 256 KiB"));
            }
            (if fd == 1 {
                &mut state.stdout
            } else {
                &mut state.stderr
            })
            .extend_from_slice(data);
            bytes += n;
        } else {
            let len = n.min(state.input.len() - state.cursor);
            data[..len].copy_from_slice(&state.input[state.cursor..state.cursor + len]);
            state.cursor += len;
            bytes += len;
            if len < n {
                break;
            }
        }
    }
    put(&mut c, done, &(bytes as u32).to_le_bytes())?;
    Ok(0)
}

fn link(engine: &Engine) -> Result<Linker<State>, Error> {
    let mut l = Linker::<State>::new(engine);
    macro_rules! host {
        ($name:literal,$handler:expr) => {
            l.func_wrap(ABI, $name, $handler)
                .map_err(|e| Error::new(e.to_string()))?
        };
    }
    fn empty(mut c: Host<'_>, count: i32, size: i32) -> Status {
        put(&mut c, count, &[0; 4])?;
        put(&mut c, size, &[0; 4])?;
        Ok(0)
    }
    host!("args_sizes_get", empty);
    host!("environ_sizes_get", empty);
    host!("args_get", |_: i32, _: i32| 0i32);
    host!("environ_get", |_: i32, _: i32| 0i32);
    host!("sched_yield", || 0i32);
    host!("proc_exit", |status: i32| -> Result<(), Error> {
        Err(Error::i32_exit(status))
    });
    host!("random_get", |mut c: Host<'_>,
                         ptr: i32,
                         n: i32|
     -> Status {
        let m = memory(&c)?;
        let (mem, state) = m.data_and_store_mut(&mut c);
        let n = n as u32 as usize;
        state.entropy_left = state
            .entropy_left
            .checked_sub(n)
            .ok_or_else(|| Error::new("Random byte limit reached"))?;
        getrandom::fill(region(mem, ptr as u32 as usize, n)?)
            .map_err(|_| Error::new("Randomness unavailable"))?;
        Ok(0)
    });
    host!("clock_time_get", |mut c: Host<'_>,
                             clock: i32,
                             _: i64,
                             out: i32|
     -> Status {
        let d = match clock {
            0 => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default(),
            1 => c.data().started.elapsed(),
            _ => return Ok(INVALID),
        };
        put(&mut c, out, &(d.as_nanos() as u64).to_le_bytes())?;
        Ok(0)
    });
    host!("fd_read", |c: Host<'_>, f: i32, p: i32, n: i32, r: i32| {
        transfer(c, f, p, n, r, false)
    });
    host!("fd_write", |c: Host<'_>, f: i32, p: i32, n: i32, r: i32| {
        transfer(c, f, p, n, r, true)
    });
    host!("fd_close", |mut c: Host<'_>, fd: i32| {
        if !c.data().open(fd) {
            return BADFD;
        }
        c.data_mut().closed[fd as usize] = true;
        0
    });
    host!("fd_fdstat_get", |mut c: Host<'_>,
                            fd: i32,
                            p: i32|
     -> Status {
        if !c.data().open(fd) {
            return Ok(BADFD);
        }
        let mut stat = [0u8; 24];
        stat[0] = 2;
        stat[8] = if fd == 0 { 2 } else { 64 };
        put(&mut c, p, &stat)?;
        Ok(0)
    });
    host!("fd_filestat_get", |mut c: Host<'_>,
                              fd: i32,
                              p: i32|
     -> Status {
        if !c.data().open(fd) {
            return Ok(BADFD);
        }
        let mut stat = [0u8; 64];
        stat[16] = 2;
        put(&mut c, p, &stat)?;
        Ok(0)
    });
    // No directory, filesystem or polling capabilities. Rust libc probes
    // for preopened directories even on a program that only uses stdio.
    host!("fd_prestat_get", |_: i32, _: i32| BADFD);
    host!("fd_prestat_dir_name", |_: i32, _: i32, _: i32| BADFD);
    host!("fd_seek", |_: i32, _: i64, _: i32, _: i32| BADFD);
    host!("fd_readdir", |_: i32, _: i32, _: i32, _: i64, _: i32| BADFD);
    host!("path_create_directory", |_: i32, _: i32, _: i32| DENIED);
    host!("path_remove_directory", |_: i32, _: i32, _: i32| DENIED);
    host!("path_unlink_file", |_: i32, _: i32, _: i32| DENIED);
    host!(
        "path_filestat_get",
        |_: i32, _: i32, _: i32, _: i32, _: i32| DENIED
    );
    host!("path_open", |_: i32,
                        _: i32,
                        _: i32,
                        _: i32,
                        _: i32,
                        _: i64,
                        _: i64,
                        _: i32,
                        _: i32| DENIED);
    host!("path_readlink", |_: i32,
                            _: i32,
                            _: i32,
                            _: i32,
                            _: i32,
                            _: i32| DENIED);
    host!("path_rename", |_: i32,
                          _: i32,
                          _: i32,
                          _: i32,
                          _: i32,
                          _: i32| DENIED);
    host!("poll_oneoff", |_: i32, _: i32, _: i32, _: i32| DENIED);
    // Every other import fails at instantiation.
    Ok(l)
}

pub fn execute(src: &str) -> Result<String, String> {
    static CODE: OnceLock<Result<Module, String>> = OnceLock::new();
    if src.len() > INPUT {
        return Err("Maximum Wasm source size is 16 KiB.".into());
    }
    let module = CODE
        .get_or_init(|| {
            let mut config = Config::default();
            config.consume_fuel(true);
            Module::new(&Engine::new(&config), MODULE).map_err(|e| format!("Wasm module: {e}"))
        })
        .as_ref()
        .map_err(Clone::clone)?;
    let engine = module.engine();
    let mut store = Store::new(engine, State::new(src));
    store.limiter(|s| &mut s.limits);
    store.set_fuel(FUEL).map_err(|e| e.to_string())?;
    let instance = link(engine)
        .and_then(|l| l.instantiate(&mut store, module))
        .and_then(|i| i.start(&mut store))
        .map_err(|e| format!("Wasm initialization: {e}"))?;
    let start = instance
        .get_typed_func::<(), ()>(&store, "_start")
        .map_err(|e| e.to_string())?;
    let status = start.call(&mut store, ());
    let used = FUEL - store.get_fuel().map_err(|e| e.to_string())?;
    let receipt = format!("Wasm fuel used: {used} / {FUEL}");
    let state = store.data();
    let diagnostics = String::from_utf8_lossy(&state.stderr);
    if let Err(e) = status {
        if e.i32_exit_status() != Some(0) {
            return Err(format!("Wasm: {e}\n{}\n{receipt}", diagnostics.trim()));
        }
    }
    if !diagnostics.is_empty() {
        return Err(format!("{}\n{receipt}", diagnostics.trim()));
    }
    let out = std::str::from_utf8(&state.stdout).map_err(|_| "Wasm stdout is not UTF-8.")?;
    Ok(format!("{}\n{receipt}", out.trim_end()))
}
