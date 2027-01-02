// =============================================================================
// File: crates/nexus-runtime/src/conversion_lineage.rs
// Purpose: A lineage entry and a fidelity report from every conversion
//          (`UNX-CMP-11`). No conversion finishes without both: the lineage
//          entry names the inputs and the output by digest, and the fidelity
//          summary says exactly what was measured and what was not.
// Security controls:
//   - Display names are file basenames only; full local paths never enter
//     the ledger (`UNX-CON-07` display-safety convention).
//   - The ledger is append-only JSONL under `models_dir`, rotated at a
//     bounded size (`CWE-400`); a failed ledger write fails the conversion
//     rather than silently finishing without its record.
// Dependencies: `serde`, `serde_json`, `sha2`, `hex`, `nexus_ollama`.
// =============================================================================

use nexus_ollama::nexus_format::{ConversionReport, NexusManifest};
use nexus_ollama::CompileOptions;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;

/// The lineage ledger grows by appends; past this size it rotates once
/// (`CWE-400`).
pub const LINEAGE_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// What the conversion measured, and - just as important - what it did not
/// (`UNX-CMP-11`: "the report says what was measured and what was not").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FidelitySummary {
    /// Measurements this conversion actually produced.
    pub measured: Vec<String>,
    /// Measurements this conversion did not produce; never guessed.
    pub not_measured: Vec<String>,
    /// Mean cosine similarity across compiled tensors (from the manifest).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mean_cosine_similarity: Option<f64>,
    /// Mean MSE across compiled tensors (from the manifest).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mean_mse: Option<f64>,
    /// Compression ratio over tensor bytes (from the manifest).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compression_ratio: Option<f64>,
    /// Tensors encoded through the ternary bridge.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ternary_tensors: Option<usize>,
    /// Tensors preserved in a higher-precision encoding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preserved_tensors: Option<usize>,
}

/// Input or output side of a lineage entry: display-safe names plus digests.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LineageArtifact {
    /// File basename only - never the full local path.
    pub name: String,
    /// Format label (`gguf` | `safetensors` | `ollama` | `nexus-v1` | `nxm-v2`).
    pub format: String,
    /// sha256 over the file's bytes.
    pub sha256: String,
    /// File size in bytes.
    pub byte_len: u64,
}

/// One conversion's lineage entry (`UNX-CMP-11`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConversionLineageEntry {
    /// `cnv-<unix micros>-<seq>`; unique per process.
    pub conversion_id: String,
    /// UTC timestamp of the record.
    pub recorded_at_utc: String,
    /// The tool that performed the conversion.
    pub tool: String,
    /// Job id when the conversion ran through the job queue.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    /// What was converted.
    pub input: LineageArtifact,
    /// What the conversion produced.
    pub output: LineageArtifact,
    /// The recipe: policy, group size, digest-verification flag.
    pub recipe: Recipe,
    /// What was measured and what was not.
    pub fidelity: FidelitySummary,
    /// The fidelity-threshold gate decision (`UNX-QA-12`): pass, an accepted
    /// hold, or not-configured. A refused hold records no lineage entry at
    /// all - the output was removed and the conversion failed. `None` on
    /// entries written before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fidelity_gate: Option<crate::fidelity_gate::FidelityGateRecord>,
}

/// The recorded recipe of a conversion (`UNX-P9` heritage: outputs traceable
/// to their inputs).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Recipe {
    /// Quantization policy (`TernaryHybrid` | `Ternary` | `Passthrough`).
    pub policy: String,
    /// Ternary group size.
    pub group_size: usize,
    /// Whether the source digest was verified during compile.
    pub verify_digest: bool,
    /// Output container (`nexus-v1` | `nxm-v2`).
    pub container: String,
}

static LINEAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn utc_now() -> String {
    nexus_detect::record::utc_timestamp(std::time::SystemTime::now())
}

fn file_sha256_and_len(path: &Path) -> std::result::Result<(String, u64), String> {
    let mut f =
        std::fs::File::open(path).map_err(|_| format!("'{}' is unreadable", path.display()))?;
    let mut hasher = Sha256::new();
    let mut len = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|_| "read failed while digesting")?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        len += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), len))
}

fn basename(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unnamed".to_string())
}

/// Classifies a container format for the ledger.
pub fn container_label(format: nexus_ollama::universal::OutputContainerFormat) -> &'static str {
    match format {
        nexus_ollama::universal::OutputContainerFormat::NexusV1 => "nexus-v1",
        nexus_ollama::universal::OutputContainerFormat::NxmV2 => "nxm-v2",
        nexus_ollama::universal::OutputContainerFormat::Auto => "auto",
    }
}

/// Builds the honest fidelity summary from the manifest's conversion report
/// (`UNX-CMP-11`): the measured list names exactly what was produced, the
/// not-measured list names what was not - nothing is inferred.
pub fn fidelity_summary(report: &ConversionReport) -> FidelitySummary {
    let mut measured = vec![
        "per-tensor cosine similarity for every compiled tensor".to_string(),
        "per-tensor MSE for every compiled tensor".to_string(),
        "compression ratio over tensor bytes".to_string(),
        "sha256 over the finished output file".to_string(),
    ];
    let mut not_measured = vec![
        "generation quality: no reference outputs were scored".to_string(),
        "end-to-end latency or throughput on any device".to_string(),
        "tokenizer round-trip fidelity beyond embedding the tokenizer unchanged".to_string(),
        "downstream task behaviour of the converted model".to_string(),
    ];
    if report.layers.is_empty() {
        not_measured.push(
            "no tensors went through the quantization bridge, so no fidelity metrics exist"
                .to_string(),
        );
        measured.retain(|m| !m.starts_with("per-tensor"));
    }
    FidelitySummary {
        measured,
        not_measured,
        mean_cosine_similarity: if report.layers.is_empty() {
            None
        } else {
            Some(report.mean_cosine_similarity)
        },
        mean_mse: if report.layers.is_empty() {
            None
        } else {
            Some(report.mean_mse)
        },
        compression_ratio: Some(report.compression_ratio),
        ternary_tensors: Some(report.ternary_tensor_count),
        preserved_tensors: Some(report.preserved_tensor_count),
    }
}

/// Builds one lineage entry after a successful conversion (`UNX-CMP-11`).
/// Both files are digested here so the entry proves the bytes that existed.
pub fn build_entry(
    source_path: &Path,
    output_path: &Path,
    manifest: &NexusManifest,
    container: nexus_ollama::universal::OutputContainerFormat,
    opts: &CompileOptions,
    job_id: Option<String>,
) -> std::result::Result<ConversionLineageEntry, String> {
    // A model folder is recorded by the file that names its weights; a folder itself cannot be hashed.
    let digest_of = ["model.safetensors.index.json", "model.safetensors"]
        .iter()
        .map(|n| source_path.join(n))
        .find(|p| source_path.is_dir() && p.is_file())
        .unwrap_or_else(|| source_path.to_path_buf());
    let (in_sha, in_len) = file_sha256_and_len(&digest_of)?;
    let (out_sha, out_len) = file_sha256_and_len(output_path)?;
    let seq = LINEAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros())
        .unwrap_or(0);
    Ok(ConversionLineageEntry {
        conversion_id: format!("cnv-{micros}-{seq}"),
        recorded_at_utc: utc_now(),
        tool: format!("nexus-runtime {}", env!("CARGO_PKG_VERSION")),
        job_id,
        input: LineageArtifact {
            name: basename(source_path),
            format: manifest.source.format.clone(),
            sha256: in_sha,
            byte_len: in_len,
        },
        output: LineageArtifact {
            name: basename(output_path),
            format: container_label(container).to_string(),
            sha256: out_sha,
            byte_len: out_len,
        },
        recipe: Recipe {
            policy: manifest.source.quant_policy.clone(),
            group_size: opts.group_size,
            verify_digest: opts.verify_digest,
            container: container_label(container).to_string(),
        },
        fidelity: fidelity_summary(&manifest.conversion_report),
        // The gate record is stamped by the conversion path after it runs
        // (`UNX-QA-12`); the builder leaves it unset.
        fidelity_gate: None,
    })
}

fn lineage_path(models_dir: &Path) -> std::path::PathBuf {
    models_dir.join(".nexus-conversion-lineage.jsonl")
}

/// Appends one entry to the lineage ledger (`UNX-CMP-11`), rotating the file
/// once when it outgrows [`LINEAGE_MAX_BYTES`]. A failure is an error: a
/// conversion does not finish without its record.
pub fn append_lineage(
    models_dir: &Path,
    entry: &ConversionLineageEntry,
) -> std::result::Result<(), String> {
    std::fs::create_dir_all(models_dir).map_err(|_| "models folder is not writable".to_string())?;
    let path = lineage_path(models_dir);
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() >= LINEAGE_MAX_BYTES {
            let rotated = models_dir.join(".nexus-conversion-lineage.1.jsonl");
            let _ = std::fs::rename(&path, &rotated);
        }
    }
    let mut line = serde_json::to_string(entry)
        .map_err(|_| "lineage entry is not serializable".to_string())?;
    line.push('\n');
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|_| "the lineage ledger could not be opened".to_string())?;
    f.write_all(line.as_bytes())
        .map_err(|_| "the lineage ledger could not be written".to_string())?;
    Ok(())
}

/// Reads the last `limit` lineage entries, oldest last.
pub fn read_lineage(models_dir: &Path, limit: usize) -> Vec<ConversionLineageEntry> {
    let mut out = Vec::new();
    let Ok(raw) = std::fs::read_to_string(lineage_path(models_dir)) else {
        return out;
    };
    for line in raw.lines() {
        if let Ok(e) = serde_json::from_str::<ConversionLineageEntry>(line) {
            out.push(e);
        }
    }
    if out.len() > limit {
        out.split_off(out.len() - limit)
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_manifest() -> NexusManifest {
        serde_json::from_value(serde_json::json!({
            "format_version": 1,
            "source": {
                "format": "gguf",
                "origin": "tiny.gguf",
                "quant_policy": "TernaryHybrid"
            },
            "architecture": {
                "kind": "dense_transformer",
                "family": "tiny",
                "vocab_size": 16,
                "hidden_size": 8,
                "num_layers": 1,
                "num_attention_heads": 1,
                "num_kv_heads": 1,
                "head_dim": 8,
                "intermediate_size": 16,
                "max_seq_len": 16,
                "rms_norm_eps": 1e-5,
                "rope_theta": 10000.0,
                "rope_interleaved": false,
                "tie_word_embeddings": false
            },
            "layers": [],
            "tokenizer": {"kind": "bpe", "vocab": [], "merges": [], "scores": [], "chat_template": "<s>"},
            "tensors": [],
            "hardware_profiles": [],
            "conversion_report": {
                "policy": "TernaryHybrid",
                "total_source_bytes": 1024,
                "total_target_bytes": 256,
                "compression_ratio": 4.0,
                "mean_cosine_similarity": 0.99,
                "mean_mse": 0.001,
                "ternary_tensor_count": 3,
                "preserved_tensor_count": 1,
                "layers": [
                    {"name": "blk.0.attn", "source_dtype": "F32", "target_dtype": "Ternary2BitGrouped",
                     "num_elements": 64, "source_bytes": 256, "target_bytes": 64,
                     "cosine_similarity": 0.99, "mse": 0.001}
                ]
            }
        }))
        .unwrap()
    }

    #[test]
    fn fidelity_summary_is_honest() {
        let m = synthetic_manifest();
        let f = fidelity_summary(&m.conversion_report);
        assert!(f.measured.iter().any(|x| x.contains("cosine similarity")));
        assert!(f.measured.iter().any(|x| x.contains("sha256")));
        assert!(f
            .not_measured
            .iter()
            .any(|x| x.contains("generation quality")));
        assert!(f.not_measured.iter().any(|x| x.contains("latency")));
        assert_eq!(f.mean_cosine_similarity, Some(0.99));
        assert_eq!(f.ternary_tensors, Some(3));

        // An empty conversion report (nothing bridged) drops the metrics and
        // says so instead of reporting numbers it never produced.
        let mut empty = m.conversion_report.clone();
        empty.layers.clear();
        let f = fidelity_summary(&empty);
        assert!(f.mean_cosine_similarity.is_none());
        assert!(f
            .not_measured
            .iter()
            .any(|x| x.contains("no tensors went through")));
        assert!(!f.measured.iter().any(|x| x.contains("cosine similarity")));
    }

    #[test]
    fn entry_build_append_read_and_rotation() {
        let tmp = std::env::temp_dir().join(format!(
            "lineage_{}_{}",
            std::process::id(),
            LINEAGE_SEQ.load(std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("tiny.gguf"), b"input-bytes").unwrap();
        std::fs::write(tmp.join("tiny.nexus"), b"output-bytes").unwrap();
        let m = synthetic_manifest();
        let opts = nexus_ollama::CompileOptions {
            policy: nexus_ollama::QuantPolicy::TernaryHybrid,
            group_size: 32,
            verify_digest: true,
        };
        let entry = build_entry(
            &tmp.join("tiny.gguf"),
            &tmp.join("tiny.nexus"),
            &m,
            nexus_ollama::universal::OutputContainerFormat::NexusV1,
            &opts,
            None,
        )
        .unwrap();
        assert_eq!(entry.input.name, "tiny.gguf");
        assert_eq!(entry.output.format, "nexus-v1");
        assert_eq!(entry.input.byte_len, 11);
        assert!(entry.input.sha256.len() == 64);
        // Display safety: no full local path anywhere in the entry JSON.
        let raw = serde_json::to_string(&entry).unwrap();
        assert!(
            !raw.contains(&tmp.to_string_lossy().to_string()),
            "entry leaks the local path"
        );

        append_lineage(&tmp, &entry).unwrap();
        let read = read_lineage(&tmp, 10);
        assert_eq!(read.len(), 1);
        assert_eq!(read[0], entry);
        // Rotation: a legacy oversized ledger rotates instead of failing.
        std::fs::write(lineage_path(&tmp), vec![b'x'; LINEAGE_MAX_BYTES as usize]).unwrap();
        append_lineage(&tmp, &entry).unwrap();
        let read = read_lineage(&tmp, 10);
        assert_eq!(read.len(), 1, "rotation preserved the fresh ledger");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
