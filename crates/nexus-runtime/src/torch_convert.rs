// =============================================================================
// File: crates/nexus-runtime/src/torch_convert.rs
// Purpose: The converter that runs INSIDE the S2 sandbox (`UNX-SEC-03`, mock
//          audit MA-10). `nexus-runtime --sandboxed-converter-v1` reads one
//          PyTorch checkpoint (`torch.save` zip format of PyTorch >= 1.6, or the
//          legacy pre-1.6 stream format; `pytorch_model.bin`, `*.pt`, `*.pth`) from stdin and writes the same tensors as a
//          safetensors file to stdout. Before this, no converter binary
//          shipped, so every PyTorch conversion was refused.
// Inputs:  stdin = the S2 file (a regular file the trusted runtime opened and
//          hashed; on Linux it is read again through `/proc/self/fd/0`).
// Outputs: stdout = a fresh safetensors file; stderr = short diagnostics
//          (the parent keeps a sanitised, bounded tail).
// Trust boundary: everything read here is attacker-controlled. This code runs
//          only in the child the sandbox runner spawned (seccomp: from its
//          start no network, io_uring or other processes, and before the first
//          byte an allow-list that also ends file changes, programs and
//          signals to others; NO_NEW_PRIVS; RLIMIT_AS/CPU/FSIZE/NOFILE;
//          parent-death kill), never in the serving runtime.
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
//   - CWE-354: a TorchScript archive is refused by its file names, because only
//     a part of its tensors could be read.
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
        // SECURITY: lock down the converter child post-exec before parsing a single
        // untrusted byte (UNX-SEC-03: on Linux x86_64 an allow-list; its memory, clocks and
        // open descriptors, and opening files for reading; syscall_policy.rs, CWE-250,
        // NIST SC-39).
        crate::sandboxed_converter::apply_child_hardening()
            .map_err(|e| (3, format!("child-hardening: {e}")))?;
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

/// The first pickle of the legacy (pre-1.6, "non-zip") `torch.save` format: protocol 2,
/// `LONG1` with the 10-byte magic number 0x1950a86a20f9469cfc6c, `STOP`. Older public
/// checkpoints (GPT-2, BERT, T5 era `pytorch_model.bin`) use this layout.
const LEGACY_MAGIC: &[u8] = b"\x80\x02\x8a\x0a\x6c\xfc\x9c\x46\xf9\x20\x6a\xa8\x50\x19.";

/// The protocol version the legacy format writes in its second pickle.
const LEGACY_PROTOCOL: i64 = 1001;

/// Largest strided tensor gathered in memory (bytes of the storage span it reads).
/// Contiguous tensors stream straight from the file and are not bounded by this.
const MAX_GATHER_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Converts the checkpoint at `input` into a safetensors stream on `w`.
/// Returns the number of tensors written.
///
/// Both `torch.save` layouts are read: the zip archive (PyTorch 1.6 and later)
/// and the legacy stream of pickles followed by raw storages (older checkpoints).
///
/// # Errors
/// A plain-text reason: not a PyTorch checkpoint, no tensors, too many tensors,
/// a bad name, an unsupported dtype or layout, or a read failure.
///
/// # Security
/// Every pickle is parsed by the data-only unpickler (no imports, no calls,
/// CWE-502); every size and offset taken from the file is checked against the
/// file length with checked arithmetic (CWE-190, CWE-125).
pub fn convert<W: Write>(input: &Path, w: &mut W) -> Result<usize, String> {
    let mut magic = [0u8; 4];
    {
        use std::io::Read;
        let mut f = std::fs::File::open(input).map_err(|e| format!("open: {e}"))?;
        f.read_exact(&mut magic)
            .map_err(|_| "the file is too short to be a PyTorch checkpoint".to_string())?;
    }
    if &magic == b"PK\x03\x04" {
        if is_torchscript(input)? {
            return Err(
                "this is a TorchScript file (torch.jit.save), of which only a part of the tensors could be read; \
                 save its state_dict with torch.save and convert that"
                    .into(),
            );
        }
        return convert_zip(input, w);
    }
    if magic == LEGACY_MAGIC[..4] {
        return convert_legacy(input, w);
    }
    Err(
        "the file is not a PyTorch checkpoint (neither the zip nor the legacy torch.save format); \
         re-save it with torch.save(state_dict, path)"
            .into(),
    )
}

/// How much of a zip file's end is searched for file names. One entry of a checkpoint takes about 100 bytes there, so
/// this holds far more than the tensors a model has (CWE-400).
const ZIP_NAMES_TAIL: u64 = 16 << 20;

/// Whether a zip file is a TorchScript archive. `torch.jit.save` writes `constants.pkl` and a `code` folder beside
/// `data.pkl`; `torch.save` writes neither.
///
/// Without this check such a file would be converted in part and nobody told: the reader below takes the tensors of
/// the outermost module and passes over every module inside it (CWE-354). The names of all files stand in the list at
/// the end of a zip file, so its last bytes are enough. Only names in that list count, so an ordinary checkpoint that
/// holds such a word as data is not mistaken for one.
///
/// # Errors
/// A read failure.
fn is_torchscript(input: &Path) -> Result<bool, String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(input).map_err(|e| format!("open: {e}"))?;
    let len = f.seek(SeekFrom::End(0)).map_err(|e| format!("read: {e}"))?;
    f.seek(SeekFrom::Start(len.saturating_sub(ZIP_NAMES_TAIL)))
        .map_err(|e| format!("read: {e}"))?;
    let mut tail = Vec::new();
    f.take(ZIP_NAMES_TAIL)
        .read_to_end(&mut tail)
        .map_err(|e| format!("read: {e}"))?;
    let found = listed_names(&tail).any(|name| {
        // The first part of a name is the folder that is called like the archive.
        let inner = name.split_once('/').map_or(name, |(_, rest)| rest);
        inner == "constants.pkl" || inner.starts_with("code/")
    });
    Ok(found)
}

/// The file names in the list of a zip file ("central directory"). An entry starts with `PK\x01\x02`, holds the length
/// of the name at byte 28 and the name from byte 46.
///
/// SECURITY: `get` keeps every read inside the bytes, whatever length an entry claims (CWE-125).
fn listed_names(list: &[u8]) -> impl Iterator<Item = &str> {
    list.windows(4)
        .enumerate()
        .filter(|(_, w)| w == b"PK\x01\x02")
        .filter_map(move |(at, _)| {
            let len = list.get(at + 28..at + 30)?;
            let len = usize::from(u16::from_le_bytes([len[0], len[1]]));
            std::str::from_utf8(list.get(at + 46..at + 46 + len)?).ok()
        })
}

/// Checks the tensor list a checkpoint declared and turns it into the sorted
/// write plan (names validated, sizes computed with checked arithmetic).
fn plan_tensors<'a, I>(infos: I, count: usize) -> Result<BTreeMap<String, Planned>, String>
where
    I: IntoIterator<Item = (&'a String, &'a candle_core::pickle::TensorInfo)>,
{
    if count == 0 {
        return Err("the checkpoint holds no tensors this converter can read".into());
    }
    if count > MAX_TENSORS {
        return Err(format!(
            "the checkpoint holds more than {MAX_TENSORS} tensors"
        ));
    }
    let mut plan: BTreeMap<String, Planned> = BTreeMap::new();
    for (name, ti) in infos {
        // SECURITY: allow-list check on attacker-chosen names (CWE-20, CWE-116).
        if !name_ok(name) {
            return Err("a tensor name is empty, too long or holds control characters".into());
        }
        let dtype = st_dtype(ti.dtype)
            .ok_or_else(|| format!("tensor dtype {:?} is not supported", ti.dtype))?;
        let shape: Vec<usize> = ti.layout.dims().to_vec();
        // SECURITY: checked arithmetic on attacker-declared shapes (CWE-190).
        let elems = shape
            .iter()
            .try_fold(1u64, |a, &d| a.checked_mul(d as u64))
            .ok_or("a tensor shape overflows")?;
        let bytes = elems
            .checked_mul(ti.dtype.size_in_bytes() as u64)
            .ok_or("a tensor size overflows")?;
        // SECURITY: duplicate names would make two header entries collide (CWE-694).
        if plan.contains_key(name) {
            return Err(format!("tensor {name} appears twice"));
        }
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
    Ok(plan)
}

/// Writes the safetensors header for `plan`: `{"name": {"dtype", "shape",
/// "data_offsets"}}` plus `__metadata__`, built with serde_json (CWE-116) and
/// padded to 8 bytes with spaces as the format allows.
fn write_header<W: Write>(
    w: &mut W,
    plan: &BTreeMap<String, Planned>,
    source_format: &str,
) -> Result<(), String> {
    let mut header = serde_json::Map::new();
    let mut offset = 0u64;
    for p in plan.values() {
        let end = offset
            .checked_add(p.bytes)
            .ok_or("the output size overflows")?;
        header.insert(
            p.name.clone(),
            serde_json::json!({ "dtype": p.dtype, "shape": p.shape, "data_offsets": [offset, end] }),
        );
        offset = end;
    }
    header.insert(
        "__metadata__".into(),
        serde_json::json!({
            "format": "pt",
            "source_layout": source_format,
            "converted_by": "nexus-runtime --sandboxed-converter-v1"
        }),
    );
    let mut hdr =
        serde_json::to_vec(&serde_json::Value::Object(header)).map_err(|e| e.to_string())?;
    while hdr.len() % 8 != 0 {
        hdr.push(b' ');
    }
    w.write_all(&(hdr.len() as u64).to_le_bytes())
        .and_then(|_| w.write_all(&hdr))
        .map_err(|e| format!("output: {e}"))
}

/// The zip layout (PyTorch 1.6 and later), read through candle's `PthTensors`.
fn convert_zip<W: Write>(input: &Path, w: &mut W) -> Result<usize, String> {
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
    let plan = plan_tensors(infos.iter(), infos.len())?;
    write_header(w, &plan, "zip")?;

    // Data: one tensor in memory at a time.
    for p in plan.values() {
        let t = pth
            .get(&p.name)
            .map_err(|e| format!("tensor {}: {e}", p.name))?
            .ok_or_else(|| format!("tensor {} disappeared", p.name))?;
        let mut counted = CountingWriter {
            inner: &mut *w,
            n: 0,
        };
        t.write_bytes(&mut counted)
            .map_err(|e| format!("tensor {}: {e}", p.name))?;
        // SECURITY: the bytes written must match the header entry (CWE-130).
        if counted.n != p.bytes {
            return Err(format!(
                "tensor {} wrote {} bytes, expected {}",
                p.name, counted.n, p.bytes
            ));
        }
    }
    Ok(plan.len())
}

/// Reads one pickle from `r` with candle's data-only unpickler.
fn read_pickle<R: std::io::BufRead>(r: &mut R) -> Result<candle_core::pickle::Object, String> {
    let mut st = candle_core::pickle::Stack::empty();
    st.read_loop(r)
        .map_err(|e| format!("not a readable PyTorch checkpoint: {e}"))?;
    st.finalize()
        .map_err(|e| format!("not a readable PyTorch checkpoint: {e}"))
}

/// Collects the tensors of a state dict (or of its `state_dict` / `model` /
/// `module` entry). Storage paths come back as `"/<key>"` (empty dir name).
fn legacy_tensor_infos(obj: candle_core::pickle::Object) -> Vec<candle_core::pickle::TensorInfo> {
    use candle_core::pickle::Object;
    fn collect(obj: Object) -> Vec<candle_core::pickle::TensorInfo> {
        let mut out = Vec::new();
        if let Object::Dict(kv) = obj {
            for (name, value) in kv {
                if let Ok(Some(ti)) = value.into_tensor_info(name, Path::new("")) {
                    out.push(ti);
                }
            }
        }
        out
    }
    let direct = collect(obj.clone());
    if !direct.is_empty() {
        return direct;
    }
    if let Object::Dict(kv) = obj {
        for key in ["state_dict", "model", "module"] {
            if let Some((_, v)) = kv.iter().find(|(k, _)| *k == Object::Unicode(key.into())) {
                let inner = collect(v.clone());
                if !inner.is_empty() {
                    return inner;
                }
            }
        }
    }
    Vec::new()
}

/// One raw storage of the legacy format: where its bytes start and how many
/// elements it holds.
struct Storage {
    data_offset: u64,
    numel: u64,
    elem: u64,
}

/// The legacy layout: magic pickle, protocol pickle, system-info pickle, the
/// state-dict pickle, the list of storage keys, then for each key an 8-byte
/// little-endian element count followed by the raw elements.
///
/// # Security
/// The storage table is built by walking the file once; every count and offset
/// is checked against the file length (CWE-125, CWE-190). Each tensor's highest
/// element is checked against its storage before any byte is read (CWE-787).
/// Only little-endian files are accepted (the sys-info pickle says so).
fn convert_legacy<W: Write>(input: &Path, w: &mut W) -> Result<usize, String> {
    use candle_core::pickle::Object;
    use std::io::{BufReader, Read, Seek, SeekFrom};
    let f = std::fs::File::open(input).map_err(|e| format!("open: {e}"))?;
    let file_len = f.metadata().map_err(|e| format!("open: {e}"))?.len();
    let mut r = BufReader::with_capacity(1 << 20, f);
    let mut head = vec![0u8; LEGACY_MAGIC.len()];
    r.read_exact(&mut head)
        .map_err(|_| "the file is too short to be a PyTorch checkpoint".to_string())?;
    if head != LEGACY_MAGIC {
        return Err("the legacy torch.save magic number does not match".into());
    }
    match read_pickle(&mut r)? {
        Object::Int(v) if v as i64 == LEGACY_PROTOCOL => {}
        Object::Long(v) if v == LEGACY_PROTOCOL => {}
        _ => return Err("unsupported legacy torch.save protocol version".into()),
    }
    // SECURITY: refuse big-endian files instead of silently byte-swapping (CWE-20).
    let little = match read_pickle(&mut r)? {
        Object::Dict(kv) => kv
            .into_iter()
            .find(|(k, _)| *k == Object::Unicode("little_endian".into()))
            .map(|(_, v)| v == Object::Bool(true))
            .unwrap_or(false),
        _ => false,
    };
    if !little {
        return Err("only little-endian legacy checkpoints are supported".into());
    }
    let infos = legacy_tensor_infos(read_pickle(&mut r)?);
    let mut by_name: BTreeMap<String, candle_core::pickle::TensorInfo> = BTreeMap::new();
    for ti in infos {
        if by_name.contains_key(&ti.name) {
            return Err(format!("tensor {} appears twice", ti.name));
        }
        by_name.insert(ti.name.clone(), ti);
    }
    let plan = plan_tensors(by_name.iter(), by_name.len())?;

    // The storage keys, in the order their bytes follow.
    let keys: Vec<String> = match read_pickle(&mut r)? {
        Object::List(v) | Object::Tuple(v) => v
            .into_iter()
            .map(|k| String::try_from(k).map_err(|_| "a storage key is not a string".to_string()))
            .collect::<Result<_, _>>()?,
        _ => return Err("the legacy storage key list is missing".into()),
    };
    if keys.len() > MAX_TENSORS {
        return Err(format!(
            "the checkpoint holds more than {MAX_TENSORS} storages"
        ));
    }
    // Element size of each storage, from the tensors that use it.
    let mut elem_of: BTreeMap<&str, u64> = BTreeMap::new();
    for ti in by_name.values() {
        let key = ti.path.trim_start_matches('/');
        let e = ti.dtype.size_in_bytes() as u64;
        if let Some(prev) = elem_of.insert(key, e) {
            if prev != e {
                return Err(format!("storage {key} is used with two element types"));
            }
        }
    }
    let mut storages: BTreeMap<String, Storage> = BTreeMap::new();
    for key in &keys {
        let mut n = [0u8; 8];
        r.read_exact(&mut n)
            .map_err(|_| "the legacy storage table is truncated".to_string())?;
        let numel = u64::from_le_bytes(n);
        let data_offset = r.stream_position().map_err(|e| format!("read: {e}"))?;
        let elem = *elem_of
            .get(key.as_str())
            .ok_or_else(|| format!("storage {key} is not used by any tensor"))?;
        // SECURITY: the storage must lie inside the file (CWE-125, CWE-190).
        let len = numel.checked_mul(elem).ok_or("a storage size overflows")?;
        let end = data_offset
            .checked_add(len)
            .ok_or("a storage size overflows")?;
        if end > file_len {
            return Err(format!("storage {key} runs past the end of the file"));
        }
        let skip = i64::try_from(len).map_err(|_| "a storage size overflows".to_string())?;
        r.seek(SeekFrom::Current(skip))
            .map_err(|e| format!("read: {e}"))?;
        if storages
            .insert(
                key.clone(),
                Storage {
                    data_offset,
                    numel,
                    elem,
                },
            )
            .is_some()
        {
            return Err(format!("storage {key} appears twice"));
        }
    }

    write_header(w, &plan, "legacy")?;
    let mut src = r.into_inner();
    for p in plan.values() {
        let ti = &by_name[&p.name];
        let key = ti.path.trim_start_matches('/');
        let st = storages.get(key).ok_or_else(|| {
            format!(
                "tensor {} uses storage {key}, which the file does not hold",
                p.name
            )
        })?;
        if ti.storage_size as u64 != st.numel {
            return Err(format!(
                "tensor {} declares a storage size the file does not match",
                p.name
            ));
        }
        let mut counted = CountingWriter {
            inner: &mut *w,
            n: 0,
        };
        copy_strided(&mut src, st, &ti.layout, p.bytes, &mut counted)
            .map_err(|e| format!("tensor {}: {e}", p.name))?;
        // SECURITY: the bytes written must match the header entry (CWE-130).
        if counted.n != p.bytes {
            return Err(format!(
                "tensor {} wrote {} bytes, expected {}",
                p.name, counted.n, p.bytes
            ));
        }
    }
    Ok(plan.len())
}

/// Writes the elements of one tensor in row-major order. A contiguous tensor is
/// streamed straight from the file; any other stride pattern (transposed or
/// shared views) is gathered from the storage span it touches.
///
/// # Security
/// The highest element the strides can reach is computed with checked
/// arithmetic and must lie inside the storage before anything is read
/// (CWE-787, CWE-190); the gathered span is bounded by MAX_GATHER_BYTES and the
/// sandbox's RLIMIT_AS (CWE-400).
fn copy_strided<W: Write>(
    src: &mut std::fs::File,
    st: &Storage,
    layout: &candle_core::Layout,
    bytes: u64,
    w: &mut W,
) -> Result<(), String> {
    use std::io::{Read, Seek, SeekFrom};
    let dims = layout.dims();
    let stride = layout.stride();
    let elem = st.elem;
    let start = layout.start_offset() as u64; // bytes (candle multiplies by the element size)
    if !start.is_multiple_of(elem) {
        return Err("the storage offset is not aligned to the element size".into());
    }
    let first = start / elem;
    if bytes == 0 {
        return Ok(());
    }
    // Highest element index reachable: first + sum((d - 1) * s).
    let mut last = first;
    for (&d, &s) in dims.iter().zip(stride.iter()) {
        let span = (d as u64 - 1)
            .checked_mul(s as u64)
            .ok_or("a stride overflows")?;
        last = last.checked_add(span).ok_or("a stride overflows")?;
    }
    if last >= st.numel {
        return Err("the tensor reaches past the end of its storage".into());
    }
    let contiguous = layout.is_contiguous();
    let read_from = st.data_offset + first * elem;
    src.seek(SeekFrom::Start(read_from))
        .map_err(|e| format!("read: {e}"))?;
    if contiguous {
        let n = std::io::copy(&mut src.take(bytes), w).map_err(|e| format!("read: {e}"))?;
        if n != bytes {
            return Err("the storage is truncated".into());
        }
        return Ok(());
    }
    let span_bytes = (last - first + 1)
        .checked_mul(elem)
        .ok_or("a stride overflows")?;
    if span_bytes > MAX_GATHER_BYTES {
        return Err("a strided tensor is too large to gather".into());
    }
    let mut buf = vec![0u8; span_bytes as usize];
    src.read_exact(&mut buf)
        .map_err(|_| "the storage is truncated".to_string())?;
    // Walk the multi-index in row-major order.
    let rank = dims.len();
    let mut idx = vec![0usize; rank];
    let mut out = Vec::with_capacity(1 << 16);
    let e = elem as usize;
    loop {
        let off: usize = idx.iter().zip(stride.iter()).map(|(&i, &s)| i * s).sum();
        out.extend_from_slice(&buf[off * e..off * e + e]);
        if out.len() >= (1 << 16) {
            w.write_all(&out).map_err(|e| format!("output: {e}"))?;
            out.clear();
        }
        // Increment the index from the last dimension.
        let mut k = rank;
        loop {
            if k == 0 {
                w.write_all(&out).map_err(|e| format!("output: {e}"))?;
                return Ok(());
            }
            k -= 1;
            idx[k] += 1;
            if idx[k] < dims[k] {
                break;
            }
            idx[k] = 0;
        }
    }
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
        // A bare pickle that is neither a zip nor the legacy magic number.
        std::fs::write(&p, b"\x80\x02}q\x00.").unwrap();
        let mut out = Vec::new();
        let e = convert(&p, &mut out).unwrap_err();
        assert!(e.contains("not a PyTorch checkpoint"), "{e}");
        assert!(out.is_empty());
        std::fs::write(&p, b"PK").unwrap();
        assert!(convert(&p, &mut out).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A TorchScript archive is named and refused, whatever label it came with. The bytes are only the parts that the
    /// check looks at: the first signature of a zip file and names from the list at its end.
    #[test]
    fn a_torchscript_archive_is_refused_instead_of_converted_in_part() {
        let dir = std::env::temp_dir().join(format!("torch_convert_ts_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("voice.pt");
        let mut out = Vec::new();
        let entry = |name: &str| {
            let mut e = b"PK\x01\x02".to_vec();
            e.resize(28, 0);
            e.extend((name.len() as u16).to_le_bytes());
            e.resize(46, 0);
            e.extend(name.as_bytes());
            e
        };
        for name in ["voice/constants.pkl", "voice/code/__torch__.py"] {
            let mut bytes = b"PK\x03\x04voice/data.pkl".to_vec();
            bytes.extend(entry("voice/data.pkl"));
            bytes.extend(entry(name));
            std::fs::write(&p, &bytes).unwrap();
            let e = convert(&p, &mut out).unwrap_err();
            assert!(e.contains("TorchScript"), "{name}: {e}");
        }
        // The names that torch.save writes go on to the reader, which then refuses this broken file for what it is. The
        // same words as data, and an entry whose length points past the end, change nothing.
        let mut bytes = b"PK\x03\x04a/data.pkl a/constants.pkl a/code/__torch__".to_vec();
        for name in ["a/data.pkl", "a/byteorder", "a/version"] {
            bytes.extend(entry(name));
        }
        bytes.extend(b"PK\x01\x02");
        std::fs::write(&p, &bytes).unwrap();
        let e = convert(&p, &mut out).unwrap_err();
        assert!(!e.contains("TorchScript"), "{e}");
        assert!(out.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
