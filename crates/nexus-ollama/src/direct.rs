// =============================================================================
// File: crates/nexus-ollama/src/direct.rs
// Purpose: Direct loading of foreign model files (`NFL-1`): opens a GGUF file, an Ollama model, an LM Studio
//          file or a Hugging Face safetensors checkpoint and returns a `NexusFile` the native engine runs, with no
//          `.nexus` / `.nxm` file written and no external runtime (Ollama, llama.cpp) involved.
// How: the same conversion loop as the compiler (`compiler::emit_gguf` / `emit_safetensors`) runs into a sink
//      that (a) keeps tensors the engine can run as they are (F32, F16, Q8_0, Q4_0, and the types chosen by
//      `native_weights.rs`) as zero-copy views into a read-only map of the source file, and (b) holds the rest
//      (other K-quants and IQ types, BF16, MXFP4, split/fused tensors) in RAM after transcoding them with the
//      chosen policy (Q8_0 by default).
// Inputs: untrusted model files and folders chosen by the operator.
// Outputs: an in-memory `NexusFile` (see `nexus_format::NexusFile::from_direct_parts`).
// Trust boundaries: every byte of the source is untrusted. Parsing is done by the bounds-checked GGUF /
//                   safetensors readers; the sink checks every borrowed range against the mapped file length.
// Security controls:
//   - CWE-125 / CWE-190: every borrowed range is checked against its source map (checked arithmetic), and again
//     by `NexusFile::from_direct_parts` and on every `tensor_bytes` call.
//   - CWE-400: an optional cap on RAM used for transcoded tensors; refused before allocating past it.
//   - CWE-367: the source is mapped once and its length compared with what the parser saw; a file that changed
//     size between parse and map is refused.
//   - CWE-754: unknown architectures and tensors are refused exactly as the compiler refuses them.
//   - NIST SI-7: Ollama blobs can be checked against their content digest before use (`verify_digest`).
//   - CWE-200 / CWE-532: notes and errors name files, never full paths.
// Dependencies: `memmap2` (already used by every reader in this crate).
// =============================================================================

use crate::compiler::{
    build_manifest, emit_gguf, emit_safetensors, ollama_stop_sequences, CompileOptions,
    EncodedTensor, GgufTextMeta, QuantPolicy, TensorSink,
};
use crate::error::{fmt_err, Error, Result};
use crate::gguf::GgufFile;
use crate::native_weights::{CopyPlan, NativeWeights};
use crate::nexus_format::{
    DirectRegion, DirectRegionData, NexusFile, NexusSourceInfo, NexusTensorDtype, NexusTensorEntry,
};
use crate::safetensors::SafetensorsModel;
use memmap2::Mmap;
use std::collections::HashSet;
use std::fs::File;
use std::path::{Path, PathBuf};

/// Alignment of transcoded tensors in the virtual payload (matches `.nexus` payload alignment).
const OWNED_ALIGN: u64 = 64;

/// Options for a direct load.
#[derive(Debug, Clone)]
pub struct DirectLoadOptions {
    /// Policy for tensors that are not used as stored (K-quants, BF16, IQ, ...). `Q8_0` by default: near lossless
    /// against a 4-6 bit source, about 1.1 bytes per weight in RAM.
    pub transcode: QuantPolicy,
    /// Use source tensors in place when the engine can run them (default `true`). `false` transcodes everything,
    /// which makes the result equal to a compiled `.nexus` file (used by tests).
    pub zero_copy: bool,
    /// Refuse the load when transcoded tensors would need more than this many bytes of RAM (`None` = no cap).
    pub max_transcoded_bytes: Option<u64>,
    /// Check an Ollama blob against its `sha256` digest before loading it (reads the whole file once).
    pub verify_digest: bool,
    /// Keep more tensor types in place for files where that was measured to be better than a copy, and for files whose
    /// copy would not fit in memory ([`NativeWeights::for_file`]). `true` for loads that run the model; `false`
    /// (default) for conversions, whose output must keep the types older readers know (CWE-704). The two environment
    /// switches work either way.
    pub measured_defaults: bool,
    /// Most bytes a private copy may take before the tensors that can run as they are stored stay in the file
    /// (with `measured_defaults` only). Never a refusal, unlike `max_transcoded_bytes`. `None` = what the installed
    /// memory can hold. The runtime passes the budget its loaded models share.
    pub copy_limit: Option<u64>,
}

impl Default for DirectLoadOptions {
    fn default() -> Self {
        Self {
            transcode: QuantPolicy::Q8_0,
            zero_copy: true,
            max_transcoded_bytes: None,
            verify_digest: false,
            measured_defaults: false,
            copy_limit: None,
        }
    }
}

impl DirectLoadOptions {
    fn compile_opts(&self) -> CompileOptions {
        CompileOptions {
            policy: self.transcode,
            group_size: 128,
            verify_digest: false,
        }
    }

    /// The copy plan of a load that runs the model; `None` when nothing is to be chosen.
    fn copy_plan(&self) -> Option<CopyPlan> {
        // Without zero copy every tensor is copied, so there is no choice to make.
        (self.measured_defaults && self.zero_copy).then(|| {
            let limits = [self.max_transcoded_bytes, self.copy_limit];
            CopyPlan::here(self.transcode, limits.into_iter().flatten().min())
        })
    }

    /// The types of `gguf` that stay in place, decided over the tensors of all its shards.
    fn native_weights(&self, gguf: &GgufFile) -> NativeWeights {
        let run = self.copy_plan();
        self.report(NativeWeights::for_file(types_and_sizes(gguf), run), run)
    }

    /// NFL-3: the same decision for a safetensors checkpoint, over the tensors the text model uses.
    fn native_safetensors(&self, st: &SafetensorsModel) -> NativeWeights {
        let names: Vec<String> = st
            .tensors
            .iter()
            .map(|t| crate::arch::canonicalize_tensor_name(&t.name).0)
            .collect();
        let tensors = st
            .tensors
            .iter()
            .zip(&names)
            .filter(|(t, _)| !crate::arch::is_multimodal_tower_tensor(&t.name))
            .map(|(t, name)| (t.dtype.as_str(), name.as_str(), t.shape.as_slice()));
        let run = self.copy_plan();
        self.report(NativeWeights::for_safetensors(tensors, run), run)
    }

    /// Tells the person when a model runs on its stored types because a copy would not fit.
    fn report(&self, native: NativeWeights, run: Option<CopyPlan>) -> NativeWeights {
        if let (Some(copy), Some(limit)) = (native.oversized_copy, run.and_then(|r| r.limit)) {
            // Sizes only; no path or model name (CWE-532).
            let gib = |bytes: u64| bytes as f64 / (1u64 << 30) as f64;
            eprintln!(
                "note: a {} copy of this model needs {:.1} GiB of memory and the limit here is {:.1} GiB, so every \
                 tensor that can run as it is stored stays in the file",
                self.transcode,
                gib(copy),
                gib(limit)
            );
        }
        native
    }
}

/// `(GGML type id, number of weights)` of every tensor.
fn types_and_sizes(gguf: &GgufFile) -> impl Iterator<Item = (u32, u64)> + '_ {
    gguf.tensors
        .iter()
        .map(|t| (t.ggml_type_id, t.num_elements as u64))
}

/// Bytes of private memory that loading the GGUF file at `path` with `opts` would copy its weights into; `None` when
/// the header cannot be read. Reads the header only.
///
/// Security: the same bounded header reader as the load; the result is an estimate and guards nothing (CWE-20).
pub fn planned_copy_bytes(path: &Path, opts: &DirectLoadOptions) -> Option<u64> {
    let gguf = GgufFile::open(path).ok()?;
    let native = NativeWeights::for_file(types_and_sizes(&gguf), opts.copy_plan());
    Some(native.planned_copy(types_and_sizes(&gguf), opts.transcode))
}

/// What kind of foreign source a path is, decided by content and layout (never by name alone).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectSourceKind {
    /// A GGUF file (any extension; Ollama blobs have none).
    Gguf,
    /// A `.safetensors` file, a `*.safetensors.index.json`, or a Hugging Face folder with `config.json`.
    Safetensors,
    /// A `*.llamafile` whose ZIP part holds a stored GGUF member (PRC-12b). The program part is never run.
    Llamafile,
}

/// Returns the foreign source kind of `path`, or `None` when it is not a GGUF / safetensors source (for example a
/// `.nexus` or `.nxm` file, which the normal loader opens).
pub fn sniff_direct_source(path: &Path) -> Option<DirectSourceKind> {
    if path.is_dir() {
        let has_config = path.join("config.json").is_file();
        let has_weights = std::fs::read_dir(path)
            .ok()?
            .flatten()
            .take(10_000)
            .any(|e| {
                e.file_name().to_str().is_some_and(|n| {
                    n.ends_with(".safetensors") || n.ends_with(".safetensors.index.json")
                })
            });
        // NFL-7: an ONNX export of a known model, when the folder has nothing better.
        let has_onnx = !has_weights && crate::safetensors::onnx_in_folder(path).is_some();
        return (has_config && (has_weights || has_onnx)).then_some(DirectSourceKind::Safetensors);
    }
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    if name.ends_with(".safetensors")
        || name.ends_with(".safetensors.index.json")
        || crate::safetensors::is_onnx(path)
    {
        return Some(DirectSourceKind::Safetensors);
    }
    // PRC-12b: a llamafile is recognised by name first (cheap), then by its content (a stored GGUF member).
    if crate::llamafile::has_llamafile_name(path) {
        return crate::llamafile::find_gguf_member(path)
            .ok()
            .map(|_| DirectSourceKind::Llamafile);
    }
    let mut magic = [0u8; 4];
    let mut f = File::open(path).ok()?;
    std::io::Read::read_exact(&mut f, &mut magic).ok()?;
    (&magic == b"GGUF").then_some(DirectSourceKind::Gguf)
}

/// Opens any supported foreign source at `path` directly. A GGUF file picks up a vision projector named
/// `mmproj*.gguf` next to it when there is exactly one and it matches (LM Studio layout).
pub fn open_direct(path: &Path, opts: &DirectLoadOptions) -> Result<NexusFile> {
    match sniff_direct_source(path) {
        Some(DirectSourceKind::Gguf) => {
            let mmproj = sibling_mmproj(path);
            open_gguf_direct(path, mmproj.as_deref(), opts)
        }
        Some(DirectSourceKind::Safetensors) => open_safetensors_direct(path, opts),
        Some(DirectSourceKind::Llamafile) => open_llamafile_direct(path, opts),
        None => fmt_err(format!(
            "'{}' is not a GGUF or safetensors model",
            file_label(path)
        )),
    }
}

/// NFL-6: every file a direct load of `path` reads, in a fixed order: the model file (or each shard of a split
/// GGUF set / sharded safetensors checkpoint, in shard order), then the sibling `mmproj*.gguf` projector when one
/// is picked up. Used to give the model a content identity; opens headers only.
///
/// # Errors
/// The same refusals as opening the source (not a model, incomplete split set, bad safetensors index).
pub fn direct_source_files(path: &Path) -> Result<Vec<PathBuf>> {
    match sniff_direct_source(path) {
        Some(DirectSourceKind::Gguf) => {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let mut files = if crate::big_model::parse_split_name(name).is_some() {
                crate::big_model::ShardSet::open(path)?.into_parts().0
            } else {
                vec![path.to_path_buf()]
            };
            files.extend(sibling_mmproj(path));
            // PRC-21b: the Gemma 3n audio checkpoint shards are part of what the load reads.
            if let Some((src, _)) = GgufFile::open(path)
                .ok()
                .filter(|g| g.architecture() == Some("gemma3n"))
                .and_then(|_| gemma3n_audio_source(path))
            {
                files.extend(SafetensorsModel::resolve_shards(&src.root_path)?);
            }
            Ok(files)
        }
        Some(DirectSourceKind::Safetensors) => SafetensorsModel::resolve_shards(path),
        Some(DirectSourceKind::Llamafile) => Ok(vec![path.to_path_buf()]),
        None => fmt_err(format!(
            "'{}' is not a GGUF or safetensors model",
            file_label(path)
        )),
    }
}

/// NXDB-50: the parts of one NXDB model folder ready for a zero-copy load: the rebuilt GGUF header, the partition
/// files and every tensor's `(name, partition index, offset, length)` placement. Used for a vision or audio
/// projector folder stored beside the model (`<model>/projector/`).
#[derive(Debug, Clone)]
pub struct NxdbParts {
    /// The folder (used for names in messages only).
    pub dir: PathBuf,
    /// GGUF header bytes rebuilt from the folder's schema (`Model::gguf_header_bytes`).
    pub header_bytes: Vec<u8>,
    /// Partition files, in placement index order.
    pub part_paths: Vec<PathBuf>,
    /// `(tensor, partition index, offset, length)` for every tensor.
    pub placements: Vec<(String, usize, u64, u64)>,
}

/// Opens an NXDB model folder zero-copy directly from its `.nxdbp` partition files (no temp GGUF rebuild).
/// `random_ranges` (`partition index, offset, length`) are mapped without readahead (stacked MoE experts, NXDB-50).
pub fn open_nxdb_parts_direct(
    dir: &Path,
    header_bytes: &[u8],
    part_paths: &[PathBuf],
    placements: &[(String, usize, u64, u64)],
    random_ranges: &[(usize, u64, u64)],
    source_digest: String,
    opts: &DirectLoadOptions,
) -> Result<NexusFile> {
    open_nxdb_parts_direct_with_projector(
        dir,
        header_bytes,
        part_paths,
        placements,
        random_ranges,
        None,
        source_digest,
        opts,
    )
}

/// [`open_nxdb_parts_direct`] with an optional vision / audio projector stored as its own NXDB model folder
/// (NXDB-50). The projector is checked against the model exactly as a `mmproj*.gguf` beside a GGUF is
/// (`validate_mmproj`); one that does not fit is left out with a note and the model runs text-only. Its partitions
/// are mapped after the model's, and its F16 / F32 tensors are used in place.
///
/// # Security
/// The projector header is parsed with the same caps as any GGUF header and every placement is bounds-checked
/// against its mapped partition (`GgufFile::from_nxdb_parts`, CWE-125 / CWE-190 / CWE-400); the sink checks
/// every source index and range again before borrowing bytes.
#[allow(clippy::too_many_arguments)]
pub fn open_nxdb_parts_direct_with_projector(
    dir: &Path,
    header_bytes: &[u8],
    part_paths: &[PathBuf],
    placements: &[(String, usize, u64, u64)],
    random_ranges: &[(usize, u64, u64)],
    projector: Option<&NxdbParts>,
    source_digest: String,
    opts: &DirectLoadOptions,
) -> Result<NexusFile> {
    open_nxdb_parts_direct_internal(
        dir,
        header_bytes,
        part_paths,
        placements,
        random_ranges,
        projector,
        source_digest,
        opts,
        None,
    )
}

/// [`open_nxdb_parts_direct_with_projector`] with an explicit [`NativeWeights`] policy (`NXDB-80`
/// repack keeps K-quant tensors when `NEXUS_LOWBIT_NATIVE=1`).
#[allow(clippy::too_many_arguments)]
pub fn open_nxdb_parts_direct_with_native(
    dir: &Path,
    header_bytes: &[u8],
    part_paths: &[PathBuf],
    placements: &[(String, usize, u64, u64)],
    random_ranges: &[(usize, u64, u64)],
    projector: Option<&NxdbParts>,
    source_digest: String,
    opts: &DirectLoadOptions,
    native: NativeWeights,
) -> Result<NexusFile> {
    open_nxdb_parts_direct_internal(
        dir,
        header_bytes,
        part_paths,
        placements,
        random_ranges,
        projector,
        source_digest,
        opts,
        Some(native),
    )
}

#[allow(clippy::too_many_arguments)]
fn open_nxdb_parts_direct_internal(
    dir: &Path,
    header_bytes: &[u8],
    part_paths: &[PathBuf],
    placements: &[(String, usize, u64, u64)],
    random_ranges: &[(usize, u64, u64)],
    projector: Option<&NxdbParts>,
    source_digest: String,
    opts: &DirectLoadOptions,
    native_override: Option<NativeWeights>,
) -> Result<NexusFile> {
    let gguf = GgufFile::from_nxdb_parts(dir.to_path_buf(), header_bytes, part_paths, placements)?;
    let mut maps = Vec::with_capacity(part_paths.len());
    for p in part_paths {
        maps.push(map_file(p, None)?);
    }
    // A projector that does not fit is left out with a note, as for a `mmproj*.gguf` beside a GGUF.
    let mm = match projector {
        Some(pp) => {
            match GgufFile::from_nxdb_parts(
                pp.dir.clone(),
                &pp.header_bytes,
                &pp.part_paths,
                &pp.placements,
            )
            .and_then(|mm| {
                crate::arch::classify_gguf(&gguf)
                    .and_then(|(a, _)| crate::compiler::validate_mmproj(&mm, a.hidden_size))
                    .map(|_| mm)
            }) {
                Ok(mm) => Some(mm),
                Err(e) => {
                    eprintln!("note: the projector (vision or audio) is not used ({e}); the model runs text-only");
                    None
                }
            }
        }
        None => None,
    };
    if let (Some(pp), Some(_)) = (projector, mm.as_ref()) {
        for p in &pp.part_paths {
            maps.push(map_file(p, None)?);
        }
    }
    // NXDB-50: stacked MoE expert extents are read a few experts at a time (the router's top-k). Kernel read-around
    // on a page fault would pull neighbouring experts too, so those ranges are marked random access (no readahead).
    // Advice only: a failure (or a range outside the map) changes speed, never bytes; ranges are bounds-checked.
    #[cfg(unix)]
    for &(part, off, len) in random_ranges {
        if let Some(m) = maps.get(part) {
            let in_bounds = off
                .checked_add(len)
                .is_some_and(|end| end <= m.len() as u64);
            if in_bounds && len > 0 {
                let _ = m.advise_range(memmap2::Advice::Random, off as usize, len as usize);
            }
        }
    }
    #[cfg(not(unix))]
    let _ = random_ranges;
    let source = NexusSourceInfo {
        format: "nxdb-direct".into(),
        origin: file_label(dir),
        digest: Some(source_digest),
        quant_policy: opts.transcode.to_string(),
    };
    let mut sink = DirectSink::new(maps, opts);
    let (architecture, layers, tokenizer, tally) = emit_gguf(
        &gguf,
        mm.as_ref(),
        GgufTextMeta::default(),
        &opts.compile_opts(),
        native_override.unwrap_or_else(|| opts.native_weights(&gguf)),
        &mut sink,
    )?;
    let (entries, regions) = sink.finish();
    let manifest = build_manifest(
        entries,
        source,
        architecture,
        layers,
        tokenizer,
        &policy_label(opts),
        tally,
    );
    NexusFile::from_direct_parts(dir.to_path_buf(), manifest, regions)
}

/// Opens a GGUF model (optionally with its llama.cpp vision projector) directly.
pub fn open_gguf_direct(
    path: &Path,
    mmproj: Option<&Path>,
    opts: &DirectLoadOptions,
) -> Result<NexusFile> {
    let source = NexusSourceInfo {
        format: "gguf-direct".into(),
        origin: file_label(path),
        digest: None,
        quant_policy: opts.transcode.to_string(),
    };
    load_gguf_internal(path, mmproj, GgufTextMeta::default(), source, opts, None)
}

/// [`open_gguf_direct`] with an explicit [`NativeWeights`] policy (`NXDB-80` fallback path).
pub fn open_gguf_direct_with_native(
    path: &Path,
    mmproj: Option<&Path>,
    opts: &DirectLoadOptions,
    native: NativeWeights,
) -> Result<NexusFile> {
    let source = NexusSourceInfo {
        format: "gguf-direct".into(),
        origin: file_label(path),
        digest: None,
        quant_policy: opts.transcode.to_string(),
    };
    load_gguf_internal(
        path,
        mmproj,
        GgufTextMeta::default(),
        source,
        opts,
        Some(native),
    )
}

/// Opens the GGUF weights inside a llamafile (PRC-12b) without running it: the stored `.gguf` ZIP member is found
/// (`llamafile::find_gguf_member`) and mapped in place at its offset, then loaded exactly like a `.gguf` file.
/// Vision projectors inside the archive are not used (text only).
///
/// # Security
/// Only the archive records and the member range are read; nothing in the program part is executed. The member
/// range is bounds-checked before mapping and its mapped length re-checked (CWE-125, CWE-367).
pub fn open_llamafile_direct(path: &Path, opts: &DirectLoadOptions) -> Result<NexusFile> {
    let member = crate::llamafile::find_gguf_member(path)?;
    let gguf = GgufFile::open_member(path, member.offset, Some(member.len))?;
    let source = NexusSourceInfo {
        format: "llamafile-direct".into(),
        origin: file_label(path),
        digest: None,
        quant_policy: opts.transcode.to_string(),
    };
    load_parsed_gguf(
        gguf,
        path,
        None,
        GgufTextMeta::default(),
        source,
        opts,
        None,
    )
}

/// Opens an installed Ollama model (`name:tag`) directly from its blob, with the chat template, system prompt,
/// stop words and vision projector its manifest names.
pub fn open_ollama_direct(
    models_dir: &Path,
    model_ref: &str,
    opts: &DirectLoadOptions,
) -> Result<NexusFile> {
    let entry = crate::ollama::resolve_ollama_model(models_dir, model_ref)?;
    if opts.verify_digest {
        // SECURITY: content digest check before mapping (NIST SI-7, FIPS 180-4).
        crate::ollama::verify_file_sha256(&entry.model_blob_path, &entry.model_digest)?;
    }
    let meta = GgufTextMeta {
        chat_template_override: entry.chat_template.clone(),
        chat_renderer: entry.chat_renderer.clone(),
        system_prompt_override: entry.system_prompt.clone(),
        source_stops: ollama_stop_sequences(entry.parameters.as_ref())?,
    };
    let source = NexusSourceInfo {
        format: "ollama-direct".into(),
        origin: entry.full_ref.clone(),
        digest: Some(entry.model_digest.clone()),
        quant_policy: opts.transcode.to_string(),
    };
    load_gguf(
        &entry.model_blob_path,
        entry.projector_blob_path.as_deref(),
        meta,
        source,
        opts,
    )
}

/// Opens a Hugging Face safetensors checkpoint (file, sharded index, or folder) directly.
pub fn open_safetensors_direct(path: &Path, opts: &DirectLoadOptions) -> Result<NexusFile> {
    let st = SafetensorsModel::open(path)?;
    let shard_paths = SafetensorsModel::resolve_shards(path)?;
    let mut maps = Vec::with_capacity(shard_paths.len());
    for p in &shard_paths {
        maps.push(map_file(p, None)?);
    }
    let mut sink = DirectSink::new(maps, opts);
    let (architecture, layers, tokenizer, tally) = emit_safetensors(
        &st,
        &opts.compile_opts(),
        opts.native_safetensors(&st),
        &mut sink,
    )?;
    let source = NexusSourceInfo {
        format: if shard_paths
            .first()
            .is_some_and(|p| crate::safetensors::is_onnx(p))
        {
            "onnx-direct".into()
        } else {
            "safetensors-direct".into()
        },
        origin: file_label(path),
        digest: None,
        quant_policy: opts.transcode.to_string(),
    };
    let (entries, regions) = sink.finish();
    let manifest = build_manifest(
        entries,
        source,
        architecture,
        layers,
        tokenizer,
        &policy_label(opts),
        tally,
    );
    NexusFile::from_direct_parts(path.to_path_buf(), manifest, regions)
}

fn load_gguf(
    path: &Path,
    mmproj: Option<&Path>,
    meta: GgufTextMeta,
    source: NexusSourceInfo,
    opts: &DirectLoadOptions,
) -> Result<NexusFile> {
    // A split set (`*-00001-of-0000N.gguf`) is opened whole and each shard is mapped as its own source.
    let gguf = GgufFile::open_split(path)?;
    load_parsed_gguf(gguf, path, mmproj, meta, source, opts, None)
}

fn load_gguf_internal(
    path: &Path,
    mmproj: Option<&Path>,
    meta: GgufTextMeta,
    source: NexusSourceInfo,
    opts: &DirectLoadOptions,
    native_override: Option<NativeWeights>,
) -> Result<NexusFile> {
    let gguf = GgufFile::open_split(path)?;
    load_parsed_gguf(gguf, path, mmproj, meta, source, opts, native_override)
}

/// Shared tail of [`load_gguf`] and [`open_llamafile_direct`]: maps every source and runs the conversion loop.
fn load_parsed_gguf(
    gguf: GgufFile,
    path: &Path,
    mmproj: Option<&Path>,
    meta: GgufTextMeta,
    source: NexusSourceInfo,
    opts: &DirectLoadOptions,
    native_override: Option<NativeWeights>,
) -> Result<NexusFile> {
    if gguf.architecture() == Some("clip") {
        return fmt_err(format!(
            "'{}' is a vision projector (mmproj), not a language model; load the model file instead",
            file_label(path)
        ));
    }
    // A projector that does not fit is left out with a note, as the compiler does for Ollama models.
    let projector = match mmproj {
        Some(p) => {
            match GgufFile::open(p) {
                Ok(mm) => match crate::arch::classify_gguf(&gguf)
                    .and_then(|(a, _)| crate::compiler::validate_mmproj(&mm, a.hidden_size))
                {
                    Ok(_) => Some(mm),
                    Err(e) => {
                        eprintln!("note: the projector (vision or audio) is not used ({e}); the model runs text-only");
                        None
                    }
                },
                Err(e) => {
                    eprintln!("note: the vision projector could not be read ({e}); the model runs text-only");
                    None
                }
            }
        }
        None => None,
    };
    // SECURITY: every shard's mapped length must equal the length it was parsed with (CWE-367).
    let mut maps = Vec::new();
    for (i, (p, len)) in gguf.shard_files().into_iter().enumerate() {
        if i == 0 && gguf.member_offset > 0 {
            // PRC-12b: a llamafile member is mapped at its own offset, never the whole program file.
            maps.push(map_member(p, gguf.member_offset, len)?);
        } else {
            maps.push(map_file(p, Some(len))?);
        }
    }
    if let (Some(p), Some(mm)) = (mmproj, projector.as_ref()) {
        maps.push(map_file(p, Some(mm.file_size))?);
    }
    // PRC-21b: a Gemma 3n GGUF picks up its audio tower from the original safetensors checkpoint beside it (public
    // GGUF builds hold the text model only). A source that is unreadable or not a Gemma 3n tower leaves the model
    // text-only with a note, like a projector that does not fit.
    let audio_source = if gguf.architecture() == Some("gemma3n") {
        gemma3n_audio_source(path)
    } else {
        None
    };
    let audio_base = maps.len();
    if let Some((src, _)) = audio_source.as_ref() {
        for p in SafetensorsModel::resolve_shards(&src.root_path)? {
            maps.push(map_file(&p, None)?);
        }
    }
    let mut sink = DirectSink::new(maps, opts);
    let (mut architecture, layers, tokenizer, tally) = emit_gguf(
        &gguf,
        projector.as_ref(),
        meta,
        &opts.compile_opts(),
        native_override.unwrap_or_else(|| opts.native_weights(&gguf)),
        &mut sink,
    )?;
    if let Some((src, prefix)) = audio_source.as_ref() {
        match crate::gemma3n_audio::attach(
            src,
            prefix,
            audio_base,
            architecture.hidden_size,
            &mut sink,
        ) {
            Ok(spec) => architecture.variant.audio = Some(spec),
            Err(e) => eprintln!(
                "note: the Gemma 3n audio tower is not used ({e}); the model runs text-only"
            ),
        }
    }
    let (entries, regions) = sink.finish();
    let manifest = build_manifest(
        entries,
        source,
        architecture,
        layers,
        tokenizer,
        &policy_label(opts),
        tally,
    );
    NexusFile::from_direct_parts(path.to_path_buf(), manifest, regions)
}

fn policy_label(opts: &DirectLoadOptions) -> String {
    if opts.zero_copy {
        format!("direct (in place where possible, else {})", opts.transcode)
    } else {
        format!("direct (all {})", opts.transcode)
    }
}

/// Maps `len` bytes of `path` starting at `offset`, read-only (llamafile members, PRC-12b).
///
/// # Security
/// The range must lie inside the file (checked arithmetic, CWE-125/CWE-190) and the map must have exactly `len`
/// bytes (CWE-367).
fn map_member(path: &Path, offset: u64, len: u64) -> Result<Mmap> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || offset.checked_add(len).is_none_or(|e| e > meta.len()) {
        return fmt_err(format!(
            "'{}' changed while it was being opened",
            file_label(path)
        ));
    }
    // SAFETY: read-only map of a range of a regular file; every slice taken from it is bounds-checked.
    let map = unsafe {
        memmap2::MmapOptions::new()
            .offset(offset)
            .len(len as usize)
            .map(&file)?
    };
    if map.len() as u64 != len {
        return fmt_err(format!(
            "'{}' changed while it was being opened",
            file_label(path)
        ));
    }
    Ok(map)
}

/// Maps `path` read-only. When `expected_len` is given the map must have exactly that length.
fn map_file(path: &Path, expected_len: Option<u64>) -> Result<Mmap> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return fmt_err(format!("'{}' is not a regular file", file_label(path)));
    }
    // SAFETY: read-only map of a regular file; every slice taken from it is bounds-checked. As with every mapped
    // model file, the operator must not modify the file while it is loaded.
    let map = unsafe { Mmap::map(&file)? };
    if let Some(len) = expected_len {
        // SECURITY: a file that changed size between parse and map is refused (CWE-367).
        if map.len() as u64 != len {
            return fmt_err(format!(
                "'{}' changed while it was being opened",
                file_label(path)
            ));
        }
    }
    Ok(map)
}

/// A file name for messages (no directories, CWE-200).
fn file_label(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "model".into())
}

/// PRC-21b: the Gemma 3n audio tower source next to `model` ([`crate::gemma3n_audio::sibling_source`]), opened, with
/// its tensor-name prefix; `None` (with a note when a candidate was unreadable) when there is none.
fn gemma3n_audio_source(model: &Path) -> Option<(SafetensorsModel, &'static str)> {
    let p = crate::gemma3n_audio::sibling_source(model)?;
    match crate::gemma3n_audio::open_source(&p) {
        Ok(found) => found,
        Err(e) => {
            eprintln!("note: the safetensors beside the model could not be read ({e}); the model runs text-only");
            None
        }
    }
}

/// The one `mmproj*.gguf` file next to `model`, if exactly one exists.
pub fn sibling_mmproj(model: &Path) -> Option<PathBuf> {
    // A bare file name has the parent "", which `read_dir` cannot open: it means the current folder.
    let dir = match model.parent()? {
        d if d.as_os_str().is_empty() => Path::new("."),
        d => d,
    };
    let mut found = Vec::new();
    for e in std::fs::read_dir(dir).ok()?.flatten().take(10_000) {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
        if name.starts_with("mmproj") && name.ends_with(".gguf") && p != model && p.is_file() {
            found.push(p);
        }
    }
    (found.len() == 1).then(|| found.remove(0))
}

/// Collects tensors for a direct load: borrowed ranges of the source maps plus RAM buffers.
struct DirectSink {
    /// Source maps, laid out first in the virtual payload.
    sources: Vec<(u64, Mmap)>,
    /// Transcoded tensors, laid out after the sources.
    owned: Vec<DirectRegion>,
    entries: Vec<NexusTensorEntry>,
    names: HashSet<String>,
    next: u64,
    owned_total: u64,
    zero_copy: bool,
    cap: Option<u64>,
}

impl DirectSink {
    fn new(maps: Vec<Mmap>, opts: &DirectLoadOptions) -> Self {
        let mut sources = Vec::with_capacity(maps.len());
        let mut next = 0u64;
        for m in maps {
            let start = next;
            next = align_up(start + m.len() as u64);
            sources.push((start, m));
        }
        Self {
            sources,
            owned: Vec::new(),
            entries: Vec::new(),
            names: HashSet::new(),
            next,
            owned_total: 0,
            zero_copy: opts.zero_copy,
            cap: opts.max_transcoded_bytes,
        }
    }

    fn add_name(&mut self, name: &str) -> Result<()> {
        if !self.names.insert(name.to_string()) {
            return fmt_err(format!("duplicate canonical tensor name '{name}'"));
        }
        Ok(())
    }

    fn finish(self) -> (Vec<NexusTensorEntry>, Vec<DirectRegion>) {
        let mut regions: Vec<DirectRegion> = self
            .sources
            .into_iter()
            .map(|(start, m)| DirectRegion {
                start,
                data: DirectRegionData::Mapped(m),
            })
            .collect();
        regions.extend(self.owned);
        (self.entries, regions)
    }
}

fn align_up(v: u64) -> u64 {
    v.div_ceil(OWNED_ALIGN) * OWNED_ALIGN
}

impl TensorSink for DirectSink {
    fn push(&mut self, name: String, shape: Vec<usize>, enc: EncodedTensor) -> Result<()> {
        self.add_name(&name)?;
        let len = enc.bytes.len() as u64;
        let total = self.owned_total.saturating_add(len);
        // SECURITY: cap RAM used for transcoded tensors before allocating (CWE-400).
        if let Some(cap) = self.cap {
            if total > cap {
                return Err(Error::Format(format!(
                    "loading this model directly needs more than {} MiB of RAM for tensors stored in types the \
                     engine cannot run in place (limit {} MiB); convert it to .nxm or raise the limit",
                    total / (1024 * 1024),
                    cap / (1024 * 1024)
                )));
            }
        }
        let start = self.next;
        self.entries.push(NexusTensorEntry {
            name,
            shape,
            dtype: enc.dtype,
            byte_offset: start,
            byte_len: len,
            group_size: enc.group_size,
            scales_byte_len: enc.scales_byte_len,
        });
        self.owned.push(DirectRegion {
            start,
            data: DirectRegionData::from_vec(enc.bytes),
        });
        self.next = align_up(start + len);
        self.owned_total = total;
        Ok(())
    }

    fn borrows(&self) -> bool {
        self.zero_copy
    }

    fn borrow(
        &mut self,
        name: &str,
        shape: &[usize],
        dtype: NexusTensorDtype,
        source: usize,
        offset: u64,
        len: u64,
    ) -> Result<bool> {
        if !self.zero_copy {
            return Ok(false);
        }
        let Some((start, map)) = self.sources.get(source) else {
            return Ok(false);
        };
        // SECURITY: the borrowed range must lie inside the mapped source (CWE-125, CWE-190).
        let end = offset
            .checked_add(len)
            .ok_or_else(|| Error::Format(format!("tensor '{name}' range overflow")))?;
        if end > map.len() as u64 {
            return fmt_err(format!("tensor '{name}' lies outside its source file"));
        }
        // F32 views need 4-byte alignment; a misaligned source tensor is transcoded instead.
        if dtype == NexusTensorDtype::F32 && !(map.as_ptr() as u64 + offset).is_multiple_of(4) {
            return Ok(false);
        }
        let byte_offset = start + offset;
        self.add_name(name)?;
        self.entries.push(NexusTensorEntry {
            name: name.to_string(),
            shape: shape.to_vec(),
            dtype,
            byte_offset,
            byte_len: len,
            group_size: None,
            scales_byte_len: None,
        });
        Ok(true)
    }
}
