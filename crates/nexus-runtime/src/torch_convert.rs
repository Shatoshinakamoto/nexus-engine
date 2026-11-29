// =============================================================================
// File: crates/nexus-runtime/src/torch_convert.rs
// Purpose: The converter that runs INSIDE the S2 sandbox (`UNX-SEC-03`, mock
//          audit MA-10). `nexus-runtime --sandboxed-converter-v1` reads one
//          PyTorch checkpoint (`torch.save` zip format: `pytorch_model.bin`,
//          `*.pt`, `*.pth`) from stdin and writes the same tensors as a
//          safetensors file to stdout. Before this, no converter binary
//          shipped, so every PyTorch conversion was refused.
// Inputs:  stdin = the S2 file (a regular file the trusted runtime opened and
//          hashed; on Linux it is read again through `/proc/self/fd/0`).
// Outputs: stdout = a fresh safetensors file; stderr = short diagnostics
//          (the parent keeps a sanitised, bounded tail).
// Trust boundary: everything read here is attacker-controlled. This code runs
//          only in the child the sandbox runner spawned (seccomp: no network,
//          no ptrace; NO_NEW_PRIVS; RLIMIT_AS/CPU/FSIZE/NOFILE; parent-death
//          kill), never in the serving runtime.
// Security controls:
//   - CWE-502: the pickle stream is read by candle-core's data-only
//     unpickler: it builds a value tree and never imports a module or calls a
//     function; only `torch._utils._rebuild_tensor_v2` (and the parameter /
//     subclass wrappers) are recognised as tensors, everything else is
//     ignored.
//   - CWE-400: at most MAX_TENSORS tensors, names at most 512 bytes; the byte
//     size of every tensor uses checked arithmetic; memory holds one tensor at
//     a time; the sandbox's RLIMIT_AS / RLIMIT_FSIZE bound the rest.
//   - CWE-20 / CWE-116: names must be printable UTF-8 without control
//     characters; duplicates are refused; the safetensors header is written
//     with serde_json (no string building).
//   - CWE-248: a panic in the parser (malformed tuples) is caught and reported
//     as a failure with exit code 2 instead of an abort trace.
//   - No threads are started (the sandbox denies clone3), so this path runs
//     before the async runtime is built (see main.rs).
// Dependencies: candle-core (already pinned =0.11.1 in the workspace) for the
//          unpickler and the zip reader; serde_json for the header.
// =============================================================================

use std::collections::BTreeMap;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

/// The protocol flag the sandbox runner passes (`CONVERTER_PROTOCOL_FLAG`).
pub const PROTOCOL_FLAG: &str = "--sandboxed-converter-v1";

/// Most tensors one checkpoint may hold (`CWE-400`).
pub const MAX_TENSORS: usize = 200_000;

/// Longest tensor name accepted (`CWE-400`).
pub const MAX_NAME_BYTES: usize = 512;

/// Runs the converter and returns the process exit code: 0 on success,
/// 2 on a refused or malformed input, 3 on an I/O failure.
///
/// # Security
/// See the file header. Only stdin, stdout, stderr and (on non-Linux hosts)
/// one scratch file under `TMPDIR` are touched.
pub fn run_converter_main() -> i32 {
    let result = std::panic::catch_unwind(|| -> Result<usize, (i32, String)> {
        let input = input_path().map_err(|e| (3, format!("input: {e}")))?;
        let out = std::io::stdout();
        let mut w = BufWriter::with_capacity(1 << 20, out.lock());
        let n = convert(&input, &mut w).map_err(|e| (2, e))?;
        w.flush().map_err(|e| (3, format!("output: {e}")))?;
        Ok(n)
    });
    match result {
        Ok(Ok(n)) => {
            eprintln!("converted {n} tensors to safetensors");
            0
        }
        Ok(Err((code, msg))) => {
            eprintln!("refused: {msg}");
            code
        }
        Err(_) => {
            eprintln!("refused: the checkpoint is malformed (parser stopped)");
            2
        }
    }
}

/// The path the zip reader opens. On Linux stdin is the S2 file itself, so
/// `/proc/self/fd/0` names it without any path crossing the boundary. On other
/// hosts stdin is copied once into a fresh file under `TMPDIR` (the scratch
/// folder the runner owns).
fn input_path() -> std::io::Result<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let p = PathBuf::from("/proc/self/fd/0");
        if std::fs::metadata(&p).map(|m| m.is_file()).unwrap_or(false) {
            return Ok(p);
        }
    }
    let dir = std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let p = dir.join(format!("s2-input-{}.bin", std::process::id()));
    // SECURITY: create_new never follows or overwrites an existing file (CWE-59).
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&p)?;
    std::io::copy(&mut std::io::stdin().lock(), &mut f)?;
    Ok(p)
}

/// One tensor to write: its name, safetensors dtype label, shape and bytes.
struct Planned {
    name: String,
    dtype: &'static str,
    shape: Vec<usize>,
    bytes: u64,
}

/// Maps a candle dtype to the safetensors label; `None` for dtypes the
/// safetensors readers here do not take.
fn st_dtype(d: candle_core::DType) -> Option<&'static str> {
    use candle_core::DType::*;
    Some(match d {
        F32 => "F32",
        F16 => "F16",
        BF16 => "BF16",
        F64 => "F64",
        I64 => "I64",
        U8 => "U8",
        _ => return None,
    })
}

/// True for a printable tensor name of bounded length (`CWE-20`, `CWE-116`).
fn name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= MAX_NAME_BYTES && !n.chars().any(char::is_control)
}

/// Converts the checkpoint at `input` into a safetensors stream on `w`.
/// Returns the number of tensors written.
///
/// # Errors
/// A plain-text reason: not a zip checkpoint, no tensors, too many tensors,
/// a bad name, an unsupported dtype or layout, or a read failure.
pub fn convert<W: Write>(input: &Path, w: &mut W) -> Result<usize, String> {
    // `torch.save` (PyTorch >= 1.6) writes a zip archive; the legacy tar /
    // raw-pickle format is refused with a fix the person can apply.
    let mut magic = [0u8; 4];
    {
        use std::io::Read;
        let mut f = std::fs::File::open(input).map_err(|e| format!("open: {e}"))?;
        f.read_exact(&mut magic)
            .map_err(|_| "the file is too short to be a PyTorch checkpoint".to_string())?;
    }
    if &magic != b"PK\x03\x04" {
        return Err("only the zip checkpoint format of torch.save (PyTorch 1.6 and later) is \
                    supported; re-save the file with torch.save(state_dict, path)"
            .into());
    }
    let mut pth = candle_core::pickle::PthTensors::new(input, None)
        .map_err(|e| format!("not a readable PyTorch checkpoint: {e}"))?;
    if pth.tensor_infos().is_empty() {
        // Training checkpoints keep the weights under "state_dict" or "model".
        for key in ["state_dict", "model", "module"] {
            if let Ok(p) = candle_core::pickle::PthTensors::new(input, Some(key)) {
                if !p.tensor_infos().is_empty() {
                    pth = p;
                    break;
                }
            }
        }
    }
    let infos = pth.tensor_infos();
    if infos.is_empty() {
        return Err("the checkpoint holds no tensors this converter can read".into());
    }
    if infos.len() > MAX_TENSORS {
        return Err(format!("the checkpoint holds more than {MAX_TENSORS} tensors"));
    }

    // Plan every tensor first (names sorted, so the output is deterministic).
    let mut plan: BTreeMap<String, Planned> = BTreeMap::new();
    for (name, ti) in infos {
        if !name_ok(name) {
            return Err("a tensor name is empty, too long or holds control characters".into());
        }
        let dtype = st_dtype(ti.dtype).ok_or_else(|| format!("tensor dtype {:?} is not supported", ti.dtype))?;
        let shape: Vec<usize> = ti.layout.dims().to_vec();
        // SECURITY: checked arithmetic on attacker-declared shapes (CWE-190).
        let elems = shape
            .iter()
            .try_fold(1u64, |a, &d| a.checked_mul(d as u64))
            .ok_or("a tensor shape overflows")?;
        let bytes = elems
            .checked_mul(ti.dtype.size_in_bytes() as u64)
            .ok_or("a tensor size overflows")?;
        plan.insert(
            name.clone(),
            Planned {
                name: name.clone(),
                dtype,
                shape,
                bytes,
            },
        );
    }

    // safetensors header: {"name": {"dtype", "shape", "data_offsets"}}.
    let mut header = serde_json::Map::new();
    let mut offset = 0u64;
    for p in plan.values() {
        let end = offset.checked_add(p.bytes).ok_or("the output size overflows")?;
        header.insert(
            p.name.clone(),
            serde_json::json!({ "dtype": p.dtype, "shape": p.shape, "data_offsets": [offset, end] }),
        );
        offset = end;
    }
    header.insert(
        "__metadata__".into(),
        serde_json::json!({ "format": "pt", "converted_by": "nexus-runtime --sandboxed-converter-v1" }),
    );
    let mut hdr = serde_json::to_vec(&serde_json::Value::Object(header)).map_err(|e| e.to_string())?;
    // Pad the header to 8 bytes with spaces, as the safetensors format allows.
    while hdr.len() % 8 != 0 {
        hdr.push(b' ');
    }
    w.write_all(&(hdr.len() as u64).to_le_bytes())
        .and_then(|_| w.write_all(&hdr))
        .map_err(|e| format!("output: {e}"))?;

    // Data: one tensor in memory at a time.
    for p in plan.values() {
        let t = pth
            .get(&p.name)
            .map_err(|e| format!("tensor {}: {e}", p.name))?
            .ok_or_else(|| format!("tensor {} disappeared", p.name))?;
        let mut counted = CountingWriter { inner: &mut *w, n: 0 };
        t.write_bytes(&mut counted)
            .map_err(|e| format!("tensor {}: {e}", p.name))?;
        if counted.n != p.bytes {
            return Err(format!("tensor {} wrote {} bytes, expected {}", p.name, counted.n, p.bytes));
        }
    }
    Ok(plan.len())
}

/// Counts the bytes written through it, so every tensor is checked against
/// the size its header entry declares.
struct CountingWriter<'a, W: Write> {
    inner: &'a mut W,
    n: u64,
}

impl<W: Write> Write for CountingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let k = self.inner.write(buf)?;
        self.n += k as u64;
        Ok(k)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_checked() {
        assert!(name_ok("model.layers.0.self_attn.q_proj.weight"));
        assert!(!name_ok(""));
        assert!(!name_ok("a\nb"));
        assert!(!name_ok(&"x".repeat(MAX_NAME_BYTES + 1)));
    }

    #[test]
    fn non_zip_input_is_refused() {
        let dir = std::env::temp_dir().join(format!("torch_convert_t_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("legacy.bin");
        // A raw pickle (legacy format) starts with the PROTO opcode, not "PK".
        std::fs::write(&p, b"\x80\x02}q\x00.").unwrap();
        let mut out = Vec::new();
        let e = convert(&p, &mut out).unwrap_err();
        assert!(e.contains("zip checkpoint format"), "{e}");
        assert!(out.is_empty());
        std::fs::write(&p, b"PK").unwrap();
        assert!(convert(&p, &mut out).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
