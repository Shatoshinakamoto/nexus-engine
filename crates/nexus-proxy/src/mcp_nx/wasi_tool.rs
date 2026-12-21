// =============================================================================
// Security references in this file: CWE-94, CWE-829, NIST AC-6, CWE-400, CWE-770, NIST SC-5, CWE-345, NIST SI-7 (cited in the comments below).
//
// File: crates/nexus-proxy/src/mcp_nx/wasi_tool.rs
// Purpose: In-process WebAssembly micro-tool runtime (CAP-296) and verified
//          ephemeral tool synthesis (CAP-297), plus the WASI rows of the Domain VIII
//          profile table (CAP-1328 frame, CAP-1336 gate, CAP-1344 provenance,
//          CAP-1352 bounded, CAP-1360 rollback; synthesis rows 1329/1337/1345/1353/1361).
//
//          A micro-tool is a WASI "command" module (exports `_start`, reads its input
//          on fd 0, writes its answer on fd 1). It runs inside the `wasmi`
//          interpreter in the proxy process: no child process, no Node or Python.
//          Each call gets a fresh `Store` (nothing survives between calls), a fuel
//          budget (instruction cap), a linear-memory cap and an output cap.
//
//          Capability confinement: the module may import ONLY the functions in
//          `ALLOWED_WASI` plus, when granted, the `nexus.blob_*` read-only inputs.
//          Every other import (`path_open`, `sock_*`, `fd_readdir`, a host memory, ...)
//          is refused before instantiation, so a tool has no filesystem and no network
//          unless a grant adds a named read-only blob. `fd_prestat_get` answers EBADF
//          (no pre-opened directories). Clock and random answer ENOTCAPABLE unless
//          granted.
//
//          Synthesis: the model proposes WAT (or wasm) source plus fixtures; the
//          synthesizer compiles it in the sandbox, runs every fixture under the same
//          limits, and only when all pass does it issue a signed approval card. After
//          the person approves, the tool is mounted as a session-scoped `ToolSpec`
//          (server `session`, side effect `readonly`); the approval card is bound to
//          the SHA-256 of the exact code that passed the fixtures, and the session's
//          tools vanish with `SessionTools::end_session`.
// Inputs:  untrusted wasm/WAT bytes, untrusted tool input, untrusted fixtures.
// Outputs: stdout/stderr bytes, exit code, fuel used; synthesis reports; ToolSpecs.
// Security controls:
//   - CWE-94 / CWE-829: model-written code runs only inside the validating
//     interpreter, never as native code; WAT is parsed, not evaluated.
//   - NIST AC-6 / AC-3: deny-by-default import allow-list (least functionality, CM-7).
//   - CWE-400 / CWE-770 / NIST SC-5: fuel, memory, table, instance, output, module
//     size and fixture count caps; every call is a new Store.
//   - CWE-345 / NIST SI-7: the approval is bound to the SHA-256 of the verified
//     code, so a different module cannot be mounted with that approval.
//   - NIST AC-3(2) / CWE-862: mounting needs an HMAC-signed, one-shot approval.
// Dependencies: wasmi 2.0.5 (validating interpreter, std+validate features only),
//   wat 1.264.0 (WAT text parser). OSV query 2026-12-08: no advisories for either or
//   their transitive crates (see docs/SECURITY-LOG.md).
// =============================================================================

use super::approval::{ApprovalCard, ApprovalGate, Decision};
use super::catalog::{ToolRegistry, ToolSource, ToolSpec};
use super::{sha256_hex, valid_ident, McpNxError, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};
use wasmi::{
    Caller, Config, Engine, Extern, Linker, Module, Store, StoreLimits, StoreLimitsBuilder,
};

/// WASI preview1 module name.
pub const WASI: &str = "wasi_snapshot_preview1";
/// The only WASI functions a micro-tool may import.
pub const ALLOWED_WASI: &[&str] = &[
    "fd_write",
    "fd_read",
    "fd_close",
    "fd_seek",
    "fd_fdstat_get",
    "fd_prestat_get",
    "fd_prestat_dir_name",
    "proc_exit",
    "args_sizes_get",
    "args_get",
    "environ_sizes_get",
    "environ_get",
    "clock_time_get",
    "random_get",
];
/// Host module for granted read-only blobs.
pub const NEXUS_HOST: &str = "nexus";

// WASI errno values (preview1).
const ESUCCESS: i32 = 0;
const EBADF: i32 = 8;
const EFAULT: i32 = 21;
const EINVAL: i32 = 28;
const ESPIPE: i32 = 70;
const ENOTCAPABLE: i32 = 76;

/// Hard limits for one micro-tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MicroToolLimits {
    /// Fuel (roughly one unit per executed instruction).
    pub fuel: u64,
    /// Most linear-memory bytes.
    pub memory_bytes: usize,
    /// Most stdout + stderr bytes.
    pub output_bytes: usize,
    /// Most input bytes.
    pub input_bytes: usize,
    /// Most module bytes.
    pub module_bytes: usize,
}

impl Default for MicroToolLimits {
    fn default() -> Self {
        Self {
            fuel: 50_000_000,
            memory_bytes: 16 * 1024 * 1024,
            output_bytes: 1024 * 1024,
            input_bytes: 4 * 1024 * 1024,
            module_bytes: 4 * 1024 * 1024,
        }
    }
}

/// Capabilities granted to a tool. Default: none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grants {
    /// Named read-only inputs (`nexus.blob_len` / `nexus.blob_read`).
    pub blobs: BTreeMap<String, Vec<u8>>,
    /// `clock_time_get` returns the real clock.
    pub clock: bool,
    /// `random_get` returns CSPRNG bytes.
    pub random: bool,
}

/// What one call produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    /// fd 1 bytes.
    pub stdout: Vec<u8>,
    /// fd 2 bytes.
    pub stderr: Vec<u8>,
    /// `proc_exit` code (0 when `_start` returned).
    pub exit_code: i32,
    /// Fuel consumed.
    pub fuel_used: u64,
    /// Wall time of the call (instantiate + run).
    pub elapsed: Duration,
}

struct Host {
    input: Vec<u8>,
    in_pos: usize,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    out_cap: usize,
    grants: Grants,
    limits: StoreLimits,
}

/// A compiled, validated micro-tool.
pub struct MicroTool {
    engine: Engine,
    module: Module,
    linker: Linker<Host>,
    /// SHA-256 of the wasm bytes.
    pub code_sha256: String,
    wasm: Vec<u8>,
    /// Limits applied to every call.
    pub limits: MicroToolLimits,
    grants: Grants,
}

/// Turns WAT text or wasm bytes into wasm bytes (WAT is parsed, never executed).
///
/// # Errors
/// `Limit` past `max_bytes`, `Invalid` for unparsable text.
pub fn to_wasm(source: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    if source.len() > max_bytes {
        return Err(McpNxError::Limit("module bytes".into()));
    }
    if source.starts_with(b"\0asm") {
        return Ok(source.to_vec());
    }
    let text = std::str::from_utf8(source)
        .map_err(|_| McpNxError::Invalid("module is not UTF-8 WAT".into()))?;
    let wasm =
        wat::parse_str(text).map_err(|_| McpNxError::Invalid("WAT does not parse".into()))?;
    if wasm.len() > max_bytes {
        return Err(McpNxError::Limit("module bytes".into()));
    }
    Ok(wasm)
}

fn trap(msg: &str) -> wasmi::Error {
    wasmi::Error::new(msg.to_string())
}

fn memory(caller: &Caller<'_, Host>) -> std::result::Result<wasmi::Memory, wasmi::Error> {
    caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| trap("module exports no memory"))
}

fn read_bytes(caller: &Caller<'_, Host>, ptr: i32, len: i32) -> std::result::Result<Vec<u8>, i32> {
    let mem = memory(caller).map_err(|_| EFAULT)?;
    let (ptr, len) = (ptr as u32 as usize, len as u32 as usize);
    let mut buf = vec![0u8; len];
    // SECURITY: bounds-checked read; an out-of-range pointer is EFAULT, not UB (CWE-125).
    mem.read(caller, ptr, &mut buf).map_err(|_| EFAULT)?;
    Ok(buf)
}

fn write_bytes(caller: &mut Caller<'_, Host>, ptr: i32, data: &[u8]) -> i32 {
    let Ok(mem) = memory(caller) else {
        return EFAULT;
    };
    // SECURITY: bounds-checked write (CWE-787).
    match mem.write(caller, ptr as u32 as usize, data) {
        Ok(()) => ESUCCESS,
        Err(_) => EFAULT,
    }
}

fn read_u32(caller: &Caller<'_, Host>, ptr: u32) -> std::result::Result<u32, i32> {
    let b = read_bytes(caller, ptr as i32, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// iovec list -> (ptr, len) pairs, capped at 1024 entries.
fn iovecs(
    caller: &Caller<'_, Host>,
    iovs: i32,
    n: i32,
) -> std::result::Result<Vec<(u32, u32)>, i32> {
    if !(0..=1024).contains(&n) {
        return Err(EINVAL);
    }
    let mut v = Vec::with_capacity(n as usize);
    for i in 0..n as u32 {
        let base = (iovs as u32).checked_add(i * 8).ok_or(EFAULT)?;
        v.push((read_u32(caller, base)?, read_u32(caller, base + 4)?));
    }
    Ok(v)
}

fn link(engine: &Engine) -> Result<Linker<Host>> {
    let mut l: Linker<Host> = Linker::new(engine);
    let e = |_| McpNxError::Invalid("linker".into());
    l.func_wrap(
        WASI,
        "fd_write",
        |mut c: Caller<'_, Host>, fd: i32, iovs: i32, n: i32, nw: i32| -> i32 {
            if fd != 1 && fd != 2 {
                return EBADF;
            }
            let list = match iovecs(&c, iovs, n) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let mut total = 0u32;
            for (p, len) in list {
                let data = match read_bytes(&c, p as i32, len as i32) {
                    Ok(d) => d,
                    Err(e) => return e,
                };
                let h = c.data_mut();
                // SECURITY: output cap (CWE-400); excess is an error, never silently kept.
                if h.stdout.len() + h.stderr.len() + data.len() > h.out_cap {
                    return EINVAL;
                }
                if fd == 1 {
                    h.stdout.extend_from_slice(&data);
                } else {
                    h.stderr.extend_from_slice(&data);
                }
                total = total.saturating_add(len);
            }
            write_bytes(&mut c, nw, &total.to_le_bytes())
        },
    )
    .map_err(e)?;
    l.func_wrap(
        WASI,
        "fd_read",
        |mut c: Caller<'_, Host>, fd: i32, iovs: i32, n: i32, nr: i32| -> i32 {
            if fd != 0 {
                return EBADF;
            }
            let list = match iovecs(&c, iovs, n) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let mut total = 0u32;
            for (p, len) in list {
                let h = c.data();
                let left = h.input.len() - h.in_pos;
                let take = (len as usize).min(left);
                let chunk = h.input[h.in_pos..h.in_pos + take].to_vec();
                let r = write_bytes(&mut c, p as i32, &chunk);
                if r != ESUCCESS {
                    return r;
                }
                c.data_mut().in_pos += take;
                total += take as u32;
                if take < len as usize {
                    break;
                }
            }
            write_bytes(&mut c, nr, &total.to_le_bytes())
        },
    )
    .map_err(e)?;
    l.func_wrap(WASI, "fd_close", |_c: Caller<'_, Host>, _fd: i32| -> i32 {
        EBADF
    })
    .map_err(e)?;
    l.func_wrap(
        WASI,
        "fd_seek",
        |_c: Caller<'_, Host>, _fd: i32, _o: i64, _w: i32, _r: i32| -> i32 { ESPIPE },
    )
    .map_err(e)?;
    l.func_wrap(
        WASI,
        "fd_fdstat_get",
        |mut c: Caller<'_, Host>, fd: i32, out: i32| -> i32 {
            if !(0..=2).contains(&fd) {
                return EBADF;
            }
            // filetype 2 = character device; flags 0; rights: fd_read (bit 1) or fd_write (bit 6).
            let mut st = [0u8; 24];
            st[0] = 2;
            let rights: u64 = if fd == 0 { 1 << 1 } else { 1 << 6 };
            st[8..16].copy_from_slice(&rights.to_le_bytes());
            write_bytes(&mut c, out, &st)
        },
    )
    .map_err(e)?;
    // SECURITY: no pre-opened directories, so WASI libc sees no filesystem at all.
    l.func_wrap(
        WASI,
        "fd_prestat_get",
        |_c: Caller<'_, Host>, _fd: i32, _o: i32| -> i32 { EBADF },
    )
    .map_err(e)?;
    l.func_wrap(
        WASI,
        "fd_prestat_dir_name",
        |_c: Caller<'_, Host>, _fd: i32, _p: i32, _l: i32| -> i32 { EBADF },
    )
    .map_err(e)?;
    l.func_wrap(
        WASI,
        "proc_exit",
        |_c: Caller<'_, Host>, code: i32| -> std::result::Result<(), wasmi::Error> {
            Err(wasmi::Error::i32_exit(code))
        },
    )
    .map_err(e)?;
    for name in ["args_sizes_get", "environ_sizes_get"] {
        // SECURITY: no arguments and no environment reach the tool (CWE-526).
        l.func_wrap(
            WASI,
            name,
            |mut c: Caller<'_, Host>, a: i32, b: i32| -> i32 {
                let r = write_bytes(&mut c, a, &0u32.to_le_bytes());
                if r != ESUCCESS {
                    return r;
                }
                write_bytes(&mut c, b, &0u32.to_le_bytes())
            },
        )
        .map_err(e)?;
    }
    for name in ["args_get", "environ_get"] {
        l.func_wrap(
            WASI,
            name,
            |_c: Caller<'_, Host>, _a: i32, _b: i32| -> i32 { ESUCCESS },
        )
        .map_err(e)?;
    }
    l.func_wrap(
        WASI,
        "clock_time_get",
        |mut c: Caller<'_, Host>, _id: i32, _p: i64, out: i32| -> i32 {
            if !c.data().grants.clock {
                return ENOTCAPABLE;
            }
            let ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            write_bytes(&mut c, out, &ns.to_le_bytes())
        },
    )
    .map_err(e)?;
    l.func_wrap(
        WASI,
        "random_get",
        |mut c: Caller<'_, Host>, buf: i32, len: i32| -> i32 {
            if !c.data().grants.random {
                return ENOTCAPABLE;
            }
            if !(0..=65_536).contains(&len) {
                return EINVAL;
            }
            let mut b = vec![0u8; len as usize];
            // SECURITY: CSPRNG when granted (CWE-338).
            if getrandom::getrandom(&mut b).is_err() {
                return EINVAL;
            }
            write_bytes(&mut c, buf, &b)
        },
    )
    .map_err(e)?;
    l.func_wrap(
        NEXUS_HOST,
        "blob_len",
        |c: Caller<'_, Host>, np: i32, nl: i32| -> i64 {
            if !(0..=64).contains(&nl) {
                return -1;
            }
            let Ok(name) = read_bytes(&c, np, nl) else {
                return -1;
            };
            let name = String::from_utf8_lossy(&name).into_owned();
            c.data()
                .grants
                .blobs
                .get(&name)
                .map_or(-1, |b| b.len() as i64)
        },
    )
    .map_err(e)?;
    l.func_wrap(
        NEXUS_HOST,
        "blob_read",
        |mut c: Caller<'_, Host>, np: i32, nl: i32, dst: i32, dl: i32| -> i64 {
            if !(0..=64).contains(&nl) || dl < 0 {
                return -1;
            }
            let Ok(name) = read_bytes(&c, np, nl) else {
                return -1;
            };
            let name = String::from_utf8_lossy(&name).into_owned();
            let Some(blob) = c.data().grants.blobs.get(&name).cloned() else {
                return -1;
            };
            let n = blob.len().min(dl as usize);
            if write_bytes(&mut c, dst, &blob[..n]) != ESUCCESS {
                return -1;
            }
            n as i64
        },
    )
    .map_err(e)?;
    Ok(l)
}

impl MicroTool {
    /// Validates and compiles a module and checks its imports against the grants.
    ///
    /// # Errors
    /// `Limit` (size), `Invalid` (not wasm / fails validation / no `_start`),
    /// `Refused` (an import outside the allow-list, an ungranted `nexus` import,
    /// or an imported memory/table/global).
    pub fn compile(source: &[u8], limits: MicroToolLimits, grants: Grants) -> Result<Self> {
        let wasm = to_wasm(source, limits.module_bytes)?;
        let mut cfg = Config::default();
        cfg.consume_fuel(true);
        let engine = Engine::new(&cfg);
        // SECURITY: wasmi validates the module (type safety, control flow) before use (CWE-20).
        let module = Module::new(&engine, &wasm[..])
            .map_err(|_| McpNxError::Invalid("module failed validation".into()))?;
        let allowed: BTreeSet<&str> = ALLOWED_WASI.iter().copied().collect();
        for imp in module.imports() {
            let (m, n) = (imp.module(), imp.name());
            let ok = match (m, imp.ty()) {
                (WASI, wasmi::ExternType::Func(_)) => allowed.contains(n),
                (NEXUS_HOST, wasmi::ExternType::Func(_)) => {
                    matches!(n, "blob_len" | "blob_read") && !grants.blobs.is_empty()
                }
                _ => false,
            };
            if !ok {
                // SECURITY: deny by default; no filesystem, socket or host-memory import (NIST CM-7).
                return Err(McpNxError::Refused(format!(
                    "import {m}.{n} is not granted"
                )));
            }
        }
        if !module.exports().any(|e| e.name() == "_start") {
            return Err(McpNxError::Invalid("module has no _start export".into()));
        }
        let linker = link(&engine)?;
        Ok(Self {
            engine,
            module,
            linker,
            code_sha256: sha256_hex(&wasm),
            wasm,
            limits,
            grants,
        })
    }

    /// The validated wasm bytes (for savepoints).
    pub fn wasm(&self) -> &[u8] {
        &self.wasm
    }

    /// Runs the tool on a `nexus-binary-v1` Artifact frame and returns stdout as an
    /// Artifact frame (CAP-1328). The input payload is borrowed from the frame (no copy
    /// before it enters the sandbox); a non-zero exit or any error returns `Err`.
    ///
    /// # Errors
    /// Frame errors, run errors, `Invalid` for a non-zero exit code.
    pub fn run_frame(&self, frame_bytes: &[u8]) -> Result<Vec<u8>> {
        let f = super::frame::decode_with_cap(frame_bytes, self.limits.input_bytes as u64)?;
        if f.kind != super::frame::FrameKind::Artifact {
            return Err(McpNxError::Invalid(
                "micro-tool input must be an artifact frame".into(),
            ));
        }
        let out = self.run(f.payload)?;
        if out.exit_code != 0 {
            return Err(McpNxError::Invalid(format!(
                "tool exited with {}",
                out.exit_code
            )));
        }
        super::frame::encode(
            super::frame::FrameKind::Artifact,
            &json!({"code_sha256": self.code_sha256, "fuel_used": out.fuel_used}),
            &out.stdout,
            false,
        )
    }

    /// Runs the tool once on `input` in a fresh store.
    ///
    /// # Errors
    /// `Limit` for input size, fuel or output exhaustion; `Invalid` for a trap.
    pub fn run(&self, input: &[u8]) -> Result<RunOutput> {
        if input.len() > self.limits.input_bytes {
            return Err(McpNxError::Limit("tool input bytes".into()));
        }
        let start = Instant::now();
        let host = Host {
            input: input.to_vec(),
            in_pos: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            out_cap: self.limits.output_bytes,
            grants: self.grants.clone(),
            limits: StoreLimitsBuilder::new()
                .memory_size(self.limits.memory_bytes)
                .memories(1)
                .tables(4)
                .table_elements(10_000)
                .instances(1)
                .build(),
        };
        // SECURITY: a fresh store per call: no state leaks between calls or sessions.
        let mut store = Store::new(&self.engine, host);
        store.limiter(|h| &mut h.limits);
        store
            .set_fuel(self.limits.fuel)
            .map_err(|_| McpNxError::Invalid("fuel".into()))?;
        let inst = self
            .linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|e| classify(&e))?;
        let f = inst
            .get_typed_func::<(), ()>(&store, "_start")
            .map_err(|_| McpNxError::Invalid("_start has the wrong type".into()))?;
        let exit_code = match f.call(&mut store, ()) {
            Ok(()) => 0,
            Err(e) => match e.i32_exit_status() {
                Some(code) => code,
                None => return Err(classify(&e)),
            },
        };
        let fuel_left = store.get_fuel().unwrap_or(0);
        let elapsed = start.elapsed();
        // CAP-1368: micro-tool telemetry (fuel used, per tool code digest prefix).
        super::telemetry::emit(
            "mcp_nx.wasi",
            &self.code_sha256[..16],
            super::telemetry::MetricKind::Progress,
            (self.limits.fuel - fuel_left) as f64,
            Some(self.limits.fuel as f64),
            true,
        );
        let h = store.into_data();
        Ok(RunOutput {
            stdout: h.stdout,
            stderr: h.stderr,
            exit_code,
            fuel_used: self.limits.fuel - fuel_left,
            elapsed,
        })
    }
}

fn classify(e: &wasmi::Error) -> McpNxError {
    if matches!(e.as_trap_code(), Some(wasmi::TrapCode::OutOfFuel)) {
        McpNxError::Limit("fuel exhausted".into())
    } else {
        // SECURITY: the trap text stays internal; callers get a fixed class (CWE-209).
        McpNxError::Invalid("tool trapped".into())
    }
}

/// One fixture: input and the exact expected stdout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fixture {
    /// Bytes on fd 0.
    pub input: Vec<u8>,
    /// Exact bytes expected on fd 1.
    pub expected_stdout: Vec<u8>,
}

/// A model's tool proposal.
#[derive(Debug, Clone)]
pub struct Proposal {
    /// Tool name (identifier).
    pub name: String,
    /// One-line purpose.
    pub description: String,
    /// WAT text or wasm bytes.
    pub source: Vec<u8>,
    /// JSON schema of the input the tool expects.
    pub input_schema: Value,
    /// Fixtures (at least `MIN_FIXTURES`).
    pub fixtures: Vec<Fixture>,
}

impl Proposal {
    /// Encodes the proposal as one `nexus-binary-v1` Artifact frame: the module bytes
    /// are the payload, everything else (fixtures as hex) is the JSON header (CAP-1329).
    pub fn to_frame(&self) -> Result<Vec<u8>> {
        let fx: Vec<Value> = self
            .fixtures
            .iter()
            .map(|f| json!({"in": hex::encode(&f.input), "out": hex::encode(&f.expected_stdout)}))
            .collect();
        super::frame::encode(
            super::frame::FrameKind::Artifact,
            &json!({"proposal": "nx-microtool-v1", "name": self.name, "description": self.description,
                    "input_schema": self.input_schema, "fixtures": fx}),
            &self.source,
            true,
        )
    }

    /// Decodes a proposal frame (untrusted model output).
    ///
    /// # Errors
    /// Frame errors; `Invalid` for a missing field or bad hex; `Limit` for size.
    pub fn from_frame(bytes: &[u8], limits: MicroToolLimits) -> Result<Self> {
        let f = super::frame::decode_with_cap(bytes, limits.module_bytes as u64)?;
        let h = &f.header;
        if h.get("proposal").and_then(Value::as_str) != Some("nx-microtool-v1") {
            return Err(McpNxError::Invalid(
                "not a micro-tool proposal frame".into(),
            ));
        }
        let bad = || McpNxError::Invalid("proposal field".into());
        let fixtures = h
            .get("fixtures")
            .and_then(Value::as_array)
            .ok_or_else(bad)?
            .iter()
            .take(MAX_FIXTURES + 1)
            .map(|x| {
                Ok(Fixture {
                    input: hex::decode(x.get("in").and_then(Value::as_str).ok_or_else(bad)?)
                        .map_err(|_| bad())?,
                    expected_stdout: hex::decode(
                        x.get("out").and_then(Value::as_str).ok_or_else(bad)?,
                    )
                    .map_err(|_| bad())?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            name: h
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(bad)?
                .into(),
            description: h
                .get("description")
                .and_then(Value::as_str)
                .ok_or_else(bad)?
                .into(),
            source: f.payload.to_vec(),
            input_schema: h.get("input_schema").cloned().ok_or_else(bad)?,
            fixtures,
        })
    }
}

/// Fewest fixtures a proposal must carry.
pub const MIN_FIXTURES: usize = 2;
/// Most fixtures checked.
pub const MAX_FIXTURES: usize = 64;

/// Per-fixture result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureResult {
    /// Index.
    pub index: usize,
    /// True when stdout matched exactly and the exit code was 0.
    pub passed: bool,
    /// Fuel used (0 on error).
    pub fuel_used: u64,
}

/// Synthesis outcome.
pub struct Verified {
    /// The compiled tool.
    pub tool: MicroTool,
    /// Proposed spec (server `session`).
    pub spec: ToolSpec,
    /// Fixture results (all passed).
    pub results: Vec<FixtureResult>,
    /// Signed approval card the person must approve before mounting.
    pub card: ApprovalCard,
}

/// The pseudo-tool whose approval mounts a synthesized tool.
pub fn mount_action_spec() -> Result<ToolSpec> {
    ToolSpec::native(
        "mount_micro_tool",
        "Mount a verified model-written micro-tool for this session",
        json!({"type": "object", "properties": {"name": {"type": "string"}, "code_sha256": {"type": "string"}},
               "required": ["name", "code_sha256"]}),
        "write",
    )
}

fn mount_args(name: &str, sha: &str) -> Value {
    json!({"name": name, "code_sha256": sha})
}

/// Compiles and tests a proposal in the sandbox; on success returns a signed card.
///
/// # Errors
/// `Invalid` for a bad name / too few fixtures / a failing fixture (the result
/// list is in the message), plus every `MicroTool::compile` error.
pub fn verify_proposal(
    p: &Proposal,
    limits: MicroToolLimits,
    gate: &ApprovalGate,
    now_ms: u64,
) -> Result<Verified> {
    if !valid_ident(&p.name) {
        return Err(McpNxError::Invalid("tool name".into()));
    }
    if p.fixtures.len() < MIN_FIXTURES || p.fixtures.len() > MAX_FIXTURES {
        return Err(McpNxError::Invalid(format!(
            "need {MIN_FIXTURES}..={MAX_FIXTURES} fixtures"
        )));
    }
    // SECURITY: synthesized tools never get grants (no clock, random or blobs).
    let tool = MicroTool::compile(&p.source, limits, Grants::default())?;
    let mut results = Vec::new();
    for (i, f) in p.fixtures.iter().enumerate() {
        let r = tool.run(&f.input);
        let (passed, fuel_used) = match &r {
            Ok(o) => (
                o.exit_code == 0 && o.stdout == f.expected_stdout,
                o.fuel_used,
            ),
            Err(_) => (false, 0),
        };
        results.push(FixtureResult {
            index: i,
            passed,
            fuel_used,
        });
        // CAP-1369: synthesis telemetry (fixtures checked of total, per proposal name).
        super::telemetry::emit(
            "mcp_nx.synth",
            &p.name,
            super::telemetry::MetricKind::Progress,
            (i + 1) as f64,
            Some(p.fixtures.len() as f64),
            i + 1 == p.fixtures.len(),
        );
    }
    let failed: Vec<usize> = results
        .iter()
        .filter(|r| !r.passed)
        .map(|r| r.index)
        .collect();
    if !failed.is_empty() {
        return Err(McpNxError::Invalid(format!("fixtures failed: {failed:?}")));
    }
    let spec = ToolSpec {
        server: "session".into(),
        name: p.name.clone(),
        description: p.description.clone(),
        input_schema: p.input_schema.clone(),
        side_effect: "readonly".into(),
        source: ToolSource::Native,
    }
    .checked()?;
    let action = mount_action_spec()?;
    let card = match gate.check(&action, &mount_args(&p.name, &tool.code_sha256), now_ms)? {
        Decision::NeedsApproval(c) => c,
        Decision::Run { .. } => {
            return Err(McpNxError::Refused(
                "mounting needs an approval gate with writes_need_approval".into(),
            ))
        }
    };
    Ok(Verified {
        tool,
        spec,
        results,
        card,
    })
}

/// Session-scoped mounted micro-tools.
#[derive(Default)]
pub struct SessionTools {
    tools: BTreeMap<String, MicroTool>,
}

/// Most mounted tools per session.
pub const MAX_SESSION_TOOLS: usize = 64;

impl SessionTools {
    /// New, empty.
    pub fn new() -> Self {
        Self::default()
    }

    /// Mounts a verified tool after the person approved `card`.
    ///
    /// # Errors
    /// Every `ApprovalGate::approve` error; `Limit`; registry errors.
    pub fn mount(
        &mut self,
        v: Verified,
        card: &ApprovalCard,
        gate: &mut ApprovalGate,
        registry: &mut ToolRegistry,
        now_ms: u64,
    ) -> Result<String> {
        let action = mount_action_spec()?;
        // SECURITY: one-shot HMAC approval bound to this exact tool name and code hash.
        gate.approve(
            card,
            &action,
            &mount_args(&v.spec.name, &v.tool.code_sha256),
            now_ms,
        )?;
        if self.tools.len() >= MAX_SESSION_TOOLS {
            return Err(McpNxError::Limit("session tools".into()));
        }
        let id = registry.register(v.spec)?;
        self.tools.insert(id.clone(), v.tool);
        Ok(id)
    }

    /// Calls a mounted tool.
    ///
    /// # Errors
    /// `NotFound`, run errors.
    pub fn call(&self, id: &str, input: &[u8]) -> Result<RunOutput> {
        self.tools
            .get(id)
            .ok_or_else(|| McpNxError::NotFound(id.into()))?
            .run(input)
    }

    /// Code hash of a mounted tool.
    pub fn code_sha256(&self, id: &str) -> Option<&str> {
        self.tools.get(id).map(|t| t.code_sha256.as_str())
    }

    /// Ids mounted now.
    pub fn ids(&self) -> Vec<String> {
        self.tools.keys().cloned().collect()
    }

    /// Sealed snapshot of the mounted tools (spec + verified wasm) for a savepoint.
    pub fn snapshot(&self, registry: &ToolRegistry) -> Vec<u8> {
        let tools: Vec<Value> = self
            .tools
            .iter()
            .filter_map(|(id, t)| {
                registry.get(id).map(|s| {
                    json!({"name": s.name, "description": s.description, "input_schema": s.input_schema,
                           "code_sha256": t.code_sha256, "wasm_hex": hex::encode(&t.wasm),
                           "limits": [t.limits.fuel, t.limits.memory_bytes, t.limits.output_bytes, t.limits.input_bytes, t.limits.module_bytes]})
                })
            })
            .collect();
        let body =
            crate::cache::canonicalize_json_value(&json!({"version": 1, "session_tools": tools}));
        json!({"body": body, "sha256": sha256_hex(body.to_string().as_bytes())})
            .to_string()
            .into_bytes()
    }

    /// Restores mounted tools from a snapshot (after a crash). Every module is
    /// re-validated and must hash to the recorded code hash; any mismatch refuses the
    /// whole snapshot and changes nothing (all or nothing).
    ///
    /// # Errors
    /// `Integrity` for a broken seal or code hash, `Invalid` for a bad entry.
    pub fn restore_snapshot(bytes: &[u8], registry: &mut ToolRegistry) -> Result<Self> {
        let v: Value = serde_json::from_slice(bytes)
            .map_err(|_| McpNxError::Integrity("snapshot is not JSON (torn?)".into()))?;
        let body = v
            .get("body")
            .ok_or_else(|| McpNxError::Invalid("snapshot".into()))?;
        // SECURITY: seal check before using any field (CWE-345).
        if v.get("sha256").and_then(Value::as_str)
            != Some(
                sha256_hex(
                    crate::cache::canonicalize_json_value(body)
                        .to_string()
                        .as_bytes(),
                )
                .as_str(),
            )
        {
            return Err(McpNxError::Integrity("snapshot seal mismatch".into()));
        }
        let bad = || McpNxError::Invalid("snapshot entry".into());
        let mut staged = Vec::new();
        for t in body
            .get("session_tools")
            .and_then(Value::as_array)
            .ok_or_else(bad)?
            .iter()
            .take(MAX_SESSION_TOOLS + 1)
        {
            let lim: Vec<u64> = t
                .get("limits")
                .and_then(Value::as_array)
                .ok_or_else(bad)?
                .iter()
                .filter_map(Value::as_u64)
                .collect();
            if lim.len() != 5 {
                return Err(bad());
            }
            let limits = MicroToolLimits {
                fuel: lim[0].min(MicroToolLimits::default().fuel * 10),
                memory_bytes: lim[1].min(256 << 20) as usize,
                output_bytes: lim[2].min(64 << 20) as usize,
                input_bytes: lim[3].min(64 << 20) as usize,
                module_bytes: lim[4].min(16 << 20) as usize,
            };
            let wasm = hex::decode(t.get("wasm_hex").and_then(Value::as_str).ok_or_else(bad)?)
                .map_err(|_| bad())?;
            let tool = MicroTool::compile(&wasm, limits, Grants::default())?;
            if Some(tool.code_sha256.as_str()) != t.get("code_sha256").and_then(Value::as_str) {
                return Err(McpNxError::Integrity("micro-tool code hash".into()));
            }
            let spec = ToolSpec {
                server: "session".into(),
                name: t
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(bad)?
                    .into(),
                description: t
                    .get("description")
                    .and_then(Value::as_str)
                    .ok_or_else(bad)?
                    .into(),
                input_schema: t.get("input_schema").cloned().ok_or_else(bad)?,
                side_effect: "readonly".into(),
                source: ToolSource::Native,
            }
            .checked()?;
            staged.push((spec, tool));
        }
        if staged.len() > MAX_SESSION_TOOLS {
            return Err(McpNxError::Limit("session tools".into()));
        }
        let mut out = Self::new();
        for (spec, tool) in staged {
            let id = registry.register(spec)?;
            out.tools.insert(id, tool);
        }
        Ok(out)
    }

    /// Ends the session: unregisters every mounted tool.
    pub fn end_session(&mut self, registry: &mut ToolRegistry) -> usize {
        self.tools.clear();
        registry.remove_server("session")
    }
}
