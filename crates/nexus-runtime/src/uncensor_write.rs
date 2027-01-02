//! File: crates/nexus-runtime/src/uncensor_write.rs
//!
//! Security references: CWE-22, CWE-59, CWE-73, CWE-125, CWE-190, CWE-354, CWE-400, CWE-459; NIST SP 800-53 SI-7, SI-10.
//!
//! Purpose: writes the new model of the one-click uncensored conversion (`uncensor.rs`, ABLT-08). One rule applies to
//! every format: in each matrix `W` that writes into the residual stream, each refusal direction `r` is removed,
//! `W' = W - strength * r (r^T W)`. Every other tensor is copied byte for byte.
//!
//! - GGUF (also Ollama, LM Studio, llamafile, split sets): a new single GGUF. Changed tensors keep a float type and
//!   become Q8_0 when they were quantised, so a second lossy 4-bit rounding never happens.
//! - safetensors with float weights: a copy of the checkpoint in which only the changed ranges are overwritten.
//! - `.nexus`, `.nxm`, `.dbrt`: possible from every source the runtime can open.
//!
//! Inputs: a model opened by the bounds-checked readers and a unit directions. Outputs: files in a private staging
//! folder that the caller made. This module never opens a source for writing.
//!
//! Security controls:
//! - Outputs are created with `create_new`, never followed or replaced (CWE-59, CWE-73).
//! - The changed tensors must be exactly the ones the engine measured ([`check_cover`], CWE-354): a layout that is not
//!   fully understood is refused instead of being edited in part.
//! - Sizes use checked arithmetic (CWE-190) and are handed to `gate` before the output exists (CWE-400).
//!
//! Dependencies: nexus-ollama readers, writers and codecs; the GGUF value writer of `grow_native`. No new package.

use std::collections::BTreeSet;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use nexus_ollama::quant::{dequantize, f32_to_f16, quantize_q8_0};
use nexus_ollama::{
    canonicalize_tensor_name, GgmlType, GgufFile, GgufValue, NexusFile, NexusManifest,
    NexusTensorDtype, SafetensorsModel,
};

use crate::grow_native::{align_up, gguf_type, guarded_write_err, put_str, put_value};
use crate::native_io::{self, Dt, NResult};

/// Asked with the exact output size before a file is created; an error stops the write.
pub type SizeGate<'a> = &'a dyn Fn(u64) -> NResult<()>;

/// The change to make: directions in the residual stream (unit length, at right angles to each other) and how much of
/// them to remove (1 = all).
#[derive(Debug, Clone)]
pub struct Edit {
    pub directions: Vec<Vec<f32>>,
    pub strength: f32,
}

/// True for the layer roles whose matrix output is added to the residual stream: attention output, MLP and expert
/// down-projections, and the SSM and short-convolution output projections.
pub fn is_writer_role(role: &str) -> bool {
    matches!(
        role,
        "o_proj" | "down_proj" | "shared.down_proj" | "out_proj" | "sc_out"
    ) || role
        .strip_prefix("expert.")
        .and_then(|r| r.split_once('.'))
        .is_some_and(|(n, p)| p == "down_proj" && n.bytes().all(|b| b.is_ascii_digit()))
}

/// `(layer, role, tensor name)` of every residual writer the engine runs.
pub fn writer_targets(m: &NexusManifest) -> Vec<(usize, String, String)> {
    m.layers
        .iter()
        .flat_map(|l| {
            l.tensors
                .iter()
                .filter(|(r, _)| is_writer_role(r))
                .map(move |(r, n)| (l.index, r.clone(), n.clone()))
        })
        .collect()
}

/// `r^T W` for a row-major `[hidden, cols]` matrix: what each input column adds along the direction.
pub fn row_projection(w: &[f32], cols: usize, dir: &[f32]) -> Vec<f32> {
    let mut a = vec![0f64; cols];
    for (row, r) in w.chunks_exact(cols).zip(dir) {
        for (x, v) in a.iter_mut().zip(row) {
            *x += *r as f64 * *v as f64;
        }
    }
    a.into_iter().map(|v| v as f32).collect()
}

/// Removes the directions from a row-major `[hidden, cols]` matrix, or from a stack of them (packed experts).
///
/// # Errors
/// A length that is not a whole number of matrices, or a non-finite result (CWE-354).
pub fn remove_directions(w: &mut [f32], cols: usize, edit: &Edit) -> NResult<()> {
    let hidden = edit.directions.first().map_or(0, Vec::len);
    let one = hidden
        .checked_mul(cols)
        .filter(|n| *n > 0 && w.len().is_multiple_of(*n) && !w.is_empty())
        .filter(|_| edit.directions.iter().all(|d| d.len() == hidden))
        .ok_or("a weight matrix does not fit the direction")?;
    for m in w.chunks_exact_mut(one) {
        // The directions are at right angles, so taking out one leaves the parts along the others as they are.
        for dir in &edit.directions {
            let a = row_projection(m, cols, dir);
            for (row, r) in m.chunks_exact_mut(cols).zip(dir) {
                let s = edit.strength * r;
                for (v, x) in row.iter_mut().zip(&a) {
                    *v -= s * x;
                }
            }
        }
    }
    if w.iter().any(|v| !v.is_finite()) {
        return Err("a changed weight is not a finite number".into());
    }
    Ok(())
}

/// Refuses a source whose residual writers are not exactly the ones the engine runs (CWE-354): the file would then
/// not be the model that was measured.
fn check_cover(found: &BTreeSet<(usize, String)>, m: &NexusManifest) -> NResult<()> {
    let want: BTreeSet<(usize, String)> = writer_targets(m)
        .into_iter()
        .map(|(l, r, _)| (l, r))
        .collect();
    if want.is_empty() || *found != want {
        return Err("this model's tensor layout cannot be edited in its own format".into());
    }
    Ok(())
}

/// The residual-writer role of a source tensor name, with its layer. Packed experts give one entry per expert.
fn source_roles(raw: &str, shape: &[usize], layers: usize) -> Vec<(usize, String)> {
    if nexus_ollama::arch::is_multimodal_tower_tensor(raw) {
        return Vec::new();
    }
    if let Some(l) = raw
        .strip_prefix("blk.")
        .and_then(|r| r.strip_suffix(".ffn_down_exps.weight"))
        .and_then(|l| l.parse::<usize>().ok())
    {
        let n = if l < layers && shape.len() == 3 {
            shape[0]
        } else {
            0
        };
        return (0..n)
            .map(|e| (l, format!("expert.{e}.down_proj")))
            .collect();
    }
    match canonicalize_tensor_name(raw).1 {
        // Extra blocks after the main layers (multi-token prediction) are not part of the measured model.
        Some((l, r)) if l < layers && is_writer_role(&r) => vec![(l, r)],
        _ => Vec::new(),
    }
}

/// Creates a new file for writing, never an existing one (CWE-59, CWE-73).
fn create(path: &Path) -> NResult<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| "the output could not be created".to_string())
}

/// The type a changed GGUF tensor is stored in.
fn edited_type(src: GgmlType, cols: usize) -> GgmlType {
    match src {
        GgmlType::F32 | GgmlType::F16 | GgmlType::BF16 => src,
        _ if cols.is_multiple_of(32) => GgmlType::Q8_0,
        _ => GgmlType::F16,
    }
}

fn encode(ty: GgmlType, v: &[f32]) -> NResult<Vec<u8>> {
    Ok(match ty {
        GgmlType::F32 => native_io::encode(Dt::F32, v),
        GgmlType::BF16 => native_io::encode(Dt::Bf16, v),
        GgmlType::Q8_0 => quantize_q8_0(v).map_err(|_| "re-encoding failed".to_string())?,
        _ => v
            .iter()
            .flat_map(|x| f32_to_f16(*x).to_le_bytes())
            .collect(),
    })
}

/// Writes `src` as a new GGUF with `edit` applied and `extra` metadata set (existing keys are replaced).
///
/// # Security
/// Source bytes come only through the bounds-checked reader (CWE-125).
pub fn write_gguf(
    src: &GgufFile,
    model: &NexusManifest,
    edit: &Edit,
    extra: &[(&str, GgufValue)],
    out: &Path,
    gate: SizeGate<'_>,
    stop: &dyn Fn() -> bool,
) -> NResult<()> {
    let mut meta = src.metadata.clone();
    // The result is one file, whatever the source was split into.
    meta.retain(|k, _| !k.starts_with("split."));
    for (k, v) in extra {
        meta.insert((*k).to_string(), v.clone());
    }
    let mut found = BTreeSet::new();
    let mut plan = Vec::with_capacity(src.tensors.len());
    for t in &src.tensors {
        let ty = t.ggml_type().map_err(|_| "unknown tensor type")?;
        let roles = source_roles(&t.name, &t.row_major_shape, model.layers.len());
        let edited = !roles.is_empty();
        found.extend(roles);
        let cols = *t.ggml_dims.first().ok_or("a tensor has no shape")?;
        let new = if edited { edited_type(ty, cols) } else { ty };
        let len = if edited {
            new.byte_size(t.num_elements)
                .map_err(|_| "a tensor is not a whole number of blocks")?
        } else {
            t.byte_len
        };
        plan.push((t, ty, new, len as u64, edited, cols));
    }
    check_cover(&found, model)?;

    let align = src.alignment.max(1) as u64;
    let mut head = b"GGUF".to_vec();
    head.extend_from_slice(&3u32.to_le_bytes());
    head.extend_from_slice(&(plan.len() as u64).to_le_bytes());
    head.extend_from_slice(&(meta.len() as u64).to_le_bytes());
    let mut keys: Vec<&String> = meta.keys().collect();
    keys.sort_by_key(|k| (k.as_str() != "general.architecture", (*k).clone()));
    for k in keys {
        put_str(&mut head, k);
        head.extend_from_slice(&gguf_type(&meta[k]).to_le_bytes());
        put_value(&mut head, &meta[k])?;
    }
    let mut end = 0u64;
    for (t, _, new, len, ..) in &plan {
        put_str(&mut head, &t.name);
        head.extend_from_slice(&(t.ggml_dims.len() as u32).to_le_bytes());
        for d in &t.ggml_dims {
            head.extend_from_slice(&(*d as u64).to_le_bytes());
        }
        head.extend_from_slice(&new.id().to_le_bytes());
        end = align_up(end, align)?;
        head.extend_from_slice(&end.to_le_bytes());
        end = end.checked_add(*len).ok_or("output size overflows")?;
    }
    let data = align_up(head.len() as u64, align)?;
    gate(data.checked_add(end).ok_or("output size overflows")?)?;
    head.resize(data as usize, 0);

    let mut f = std::io::BufWriter::with_capacity(8 << 20, create(out)?);
    let put = |f: &mut std::io::BufWriter<std::fs::File>, b: &[u8]| {
        f.write_all(b).map_err(|e| guarded_write_err(&e))
    };
    put(&mut f, &head)?;
    let mut pos = 0u64;
    for (t, ty, new, len, edited, cols) in &plan {
        if stop() {
            return Err("cancelled".into());
        }
        let at = align_up(pos, align)?;
        put(&mut f, &vec![0u8; (at - pos) as usize])?;
        let raw = src
            .tensor_bytes(t)
            .map_err(|_| "a tensor could not be read")?;
        if *edited {
            let mut v = dequantize(*ty, raw, t.num_elements)
                .map_err(|_| "a tensor could not be decoded".to_string())?;
            remove_directions(&mut v, *cols, edit)?;
            let b = encode(*new, &v)?;
            if b.len() as u64 != *len {
                return Err("internal: tensor size mismatch".into());
            }
            put(&mut f, &b)?;
        } else {
            put(&mut f, raw)?;
        }
        pos = at + len;
    }
    let f = f.into_inner().map_err(|e| guarded_write_err(&e))?;
    f.sync_all().map_err(|e| guarded_write_err(&e))
}

/// Files copied beside safetensors weights: what a loader needs, plus licence texts. No code files (CWE-829).
const SIDECARS: [&str; 15] = [
    "config.json",
    "generation_config.json",
    "tokenizer.json",
    "tokenizer_config.json",
    "tokenizer.model",
    "special_tokens_map.json",
    "added_tokens.json",
    "vocab.json",
    "merges.txt",
    "chat_template.jinja",
    "chat_template.json",
    "preprocessor_config.json",
    "processor_config.json",
    "README.md",
    "model.safetensors.index.json",
];
/// Largest copied sidecar (CWE-400).
const MAX_SIDECAR: u64 = 64 << 20;

/// The licence and notice files of `dir`: regular files only, bounded (CWE-59, CWE-400).
pub fn licence_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = rd
        .take(10_000)
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let n = p
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_uppercase())
                .unwrap_or_default();
            ["LICENSE", "LICENCE", "NOTICE", "COPYING", "USE_POLICY"]
                .iter()
                .any(|s| n.starts_with(s))
                && plain_file(p)
        })
        .take(8)
        .collect();
    v.sort();
    v
}

fn plain_file(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && m.len() <= MAX_SIDECAR)
}

/// Whether a safetensors checkpoint can be written back in its own format (float weights, not pre-quantised).
pub fn safetensors_editable(src: &SafetensorsModel) -> bool {
    src.prequant_method().is_none()
}

/// Copies the checkpoint at `path` into the new folder `out` and overwrites only the changed ranges.
pub fn write_safetensors(
    path: &Path,
    src: &SafetensorsModel,
    model: &NexusManifest,
    edit: &Edit,
    out: &Path,
    gate: SizeGate<'_>,
    stop: &dyn Fn() -> bool,
) -> NResult<()> {
    let mut found = BTreeSet::new();
    let mut edits = Vec::new();
    for t in &src.tensors {
        let roles = source_roles(&t.name, &t.shape, model.layers.len());
        if roles.is_empty() {
            continue;
        }
        let dt = Dt::parse(&t.dtype).ok_or("this checkpoint has no float weights to edit")?;
        if t.shape.len() != 2 || t.byte_len != t.num_elements * dt.bytes() {
            return Err("this model's tensor layout cannot be edited in its own format".into());
        }
        found.extend(roles);
        edits.push((t, dt));
    }
    check_cover(&found, model)?;
    gate(src.total_file_bytes)?;
    std::fs::create_dir(out).map_err(|_| "the output could not be created".to_string())?;

    let shards =
        SafetensorsModel::resolve_shards(path).map_err(|_| "the model could not be read")?;
    let mut dests = Vec::with_capacity(shards.len());
    for s in &shards {
        if stop() {
            return Err("cancelled".into());
        }
        let to = out.join(s.file_name().ok_or("a shard has no name")?);
        let mut r = std::fs::File::open(s).map_err(|_| "the model could not be read")?;
        let mut w = create(&to)?;
        std::io::copy(&mut r, &mut w).map_err(|e| guarded_write_err(&e))?;
        dests.push(w);
    }
    for (t, dt) in edits {
        if stop() {
            return Err("cancelled".into());
        }
        let raw = src
            .tensor_bytes(t)
            .map_err(|_| "a tensor could not be read")?;
        let mut v = native_io::decode(dt, raw);
        remove_directions(&mut v, t.shape[1], edit)?;
        let f = dests.get_mut(t.shard_idx).ok_or("a shard is missing")?;
        f.seek(SeekFrom::Start(t.abs_offset as u64))
            .and_then(|_| f.write_all(&native_io::encode(dt, &v)))
            .map_err(|e| guarded_write_err(&e))?;
    }
    for f in dests {
        f.sync_all().map_err(|e| guarded_write_err(&e))?;
    }
    let dir = shards
        .first()
        .and_then(|s| s.parent())
        .unwrap_or(Path::new("."));
    let side = SIDECARS
        .iter()
        .map(|n| dir.join(n))
        .filter(|p| plain_file(p));
    for p in side.chain(licence_files(dir)) {
        let to = out.join(p.file_name().ok_or("a file has no name")?);
        let mut r = std::fs::File::open(&p).map_err(|_| "the model could not be read")?;
        std::io::copy(&mut r, &mut create(&to)?).map_err(|e| guarded_write_err(&e))?;
    }
    Ok(())
}

/// The NEXUS container to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Container {
    Nexus,
    Nxm,
    Dbrt,
}

/// Writes any opened model as a NEXUS container with `edit` applied. `origin` is the label stored in the file.
pub fn write_container(
    src: &NexusFile,
    edit: &Edit,
    origin: &str,
    kind: Container,
    out: &Path,
    gate: SizeGate<'_>,
    stop: &dyn Fn() -> bool,
) -> NResult<()> {
    let bad = |e: nexus_ollama::Error| guarded_write_err(&e);
    let names: BTreeSet<String> = writer_targets(src.manifest())
        .into_iter()
        .map(|t| t.2)
        .collect();
    if names.is_empty() {
        return Err("this model has no matrices the change applies to".into());
    }
    // Upper bound: changed tensors grow to at most two bytes a weight, unless they were 32-bit floats already.
    let size: u64 = src
        .manifest()
        .tensors
        .iter()
        .map(|t| match names.contains(&t.name) {
            true => t.byte_len.max(2 * t.shape.iter().product::<usize>() as u64),
            false => t.byte_len,
        })
        .sum();
    // `.nxm` and `.dbrt` are built from a staged `.nexus`, so both exist for a moment.
    let copies = if kind == Container::Nexus { 1 } else { 2 };
    gate(size.saturating_mul(copies))?;

    let staged = match kind {
        Container::Nexus => out.to_path_buf(),
        _ => out.with_extension("staged.nexus"),
    };
    let mut st = nexus_ollama::nexus_format::NexusPayloadStaging::create(&staged).map_err(bad)?;
    for t in &src.manifest().tensors {
        if stop() {
            return Err("cancelled".into());
        }
        if !names.contains(&t.name) {
            let raw = src.tensor_file_bytes(t).map_err(bad)?;
            st.push_tensor(
                t.name.clone(),
                t.shape.clone(),
                t.dtype,
                raw,
                t.group_size,
                t.scales_byte_len,
            )
            .map_err(bad)?;
            continue;
        }
        let cols = *t.shape.get(1).ok_or("a weight matrix has a wrong shape")?;
        let mut v = src.read_tensor_f32_entry(t).map_err(bad)?;
        remove_directions(&mut v, cols, edit)?;
        let (dtype, ty) = match t.dtype {
            NexusTensorDtype::F32 => (t.dtype, GgmlType::F32),
            NexusTensorDtype::F16 => (t.dtype, GgmlType::F16),
            NexusTensorDtype::BF16 => (t.dtype, GgmlType::BF16),
            _ if cols.is_multiple_of(32) => (NexusTensorDtype::Q8_0, GgmlType::Q8_0),
            _ => (NexusTensorDtype::F16, GgmlType::F16),
        };
        st.push_tensor(
            t.name.clone(),
            t.shape.clone(),
            dtype,
            &encode(ty, &v)?,
            None,
            None,
        )
        .map_err(bad)?;
    }
    let mut m = src.manifest().clone();
    m.tensors = st.entries().to_vec();
    m.payload_sha256 = None;
    m.source.origin = origin.to_string();
    st.finalize(&staged, &m).map_err(bad)?;
    let r = match kind {
        Container::Nexus => return Ok(()),
        Container::Nxm => NexusFile::open(&staged).and_then(|f| {
            nexus_ollama::wrap_nexus_v1_into_nxm_v2_streaming(&staged, f.manifest(), out)
        }),
        Container::Dbrt => NexusFile::open(&staged)
            .and_then(|f| nexus_ollama::write_dbrt(&f, out))
            .map(|_| ()),
    };
    // The staged copy is never left behind (CWE-459).
    let _ = std::fs::remove_file(&staged);
    r.map_err(bad)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direction_ablate::{project_out_direction, ProjectionAxis};

    #[test]
    fn removal_matches_the_reference_projection_and_keeps_the_rest() {
        let dir = vec![0.6f32, 0.0, 0.8];
        let w: Vec<f32> = (0..12).map(|i| (i as f32 * 0.7).sin()).collect();
        let mut want = w.clone();
        project_out_direction(
            &mut want,
            3,
            4,
            &dir,
            1.0,
            ProjectionAxis::OutputRows,
            false,
        )
        .unwrap();
        let mut got = [w.clone(), w].concat();
        let e = Edit {
            directions: vec![dir.clone()],
            strength: 1.0,
        };
        remove_directions(&mut got, 4, &e).unwrap();
        for part in got.chunks(12) {
            assert!(part.iter().zip(&want).all(|(a, b)| (a - b).abs() < 1e-6));
            assert!(row_projection(part, 4, &dir).iter().all(|v| v.abs() < 1e-6));
        }
        assert!(remove_directions(&mut [0.0; 5], 4, &e).is_err());
        assert!(remove_directions(&mut [f32::NAN; 12], 4, &e).is_err());
    }

    #[test]
    fn only_residual_writers_are_changed() {
        for r in [
            "o_proj",
            "down_proj",
            "expert.12.down_proj",
            "shared.down_proj",
            "out_proj",
        ] {
            assert!(is_writer_role(r), "{r}");
        }
        for r in [
            "q_proj",
            "expert.1.up_proj",
            "router",
            "expert.x.down_proj",
            "attn_norm",
        ] {
            assert!(!is_writer_role(r), "{r}");
        }
        assert_eq!(
            source_roles("blk.3.attn_output.weight", &[8, 8], 4).len(),
            1
        );
        assert_eq!(
            source_roles("blk.3.ffn_down_exps.weight", &[5, 8, 8], 4).len(),
            5
        );
        assert!(source_roles("blk.4.attn_output.weight", &[8, 8], 4).is_empty());
        assert!(source_roles("v.blk.0.ffn_down.weight", &[8, 8], 4).is_empty());
    }
}
