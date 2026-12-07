// =============================================================================
// File: crates/nexus-runtime/src/bin/nexus-fit.rs
// Purpose: EXPERIMENTAL, opt-in prototype for roadmap rows `RTM-1` / `RTM-2` / `RTM-3`
//          (docs/roadmap/RUNTIME-METHODS-PLAN.md): a "fit predictor" that answers
//          "which model should I run on this machine, and how fast will it go?" from
//          ONE short memory-bandwidth probe plus the model file's header, without
//          loading or running the model.
//
//          The physics: CPU decode of a dense transformer is memory-bandwidth bound.
//          Every generated token must stream the active weights (and the KV cache)
//          through the memory bus once, so
//              decode_tok_per_s  <=  bandwidth / bytes_read_per_token          (roofline)
//              decode_tok_per_s  ~=  eta * bandwidth / bytes_read_per_token     (calibrated)
//          where `eta` (0 < eta <= 1) is a per-machine efficiency measured once on any
//          one model (`--eta`, from a real `nexus-runtime bench` run). The claim under
//          test is that one `eta` predicts every other model on the same machine.
//
//          Removal: this file is self-contained and auto-discovered by Cargo as the
//          `nexus-fit` binary. Deleting it removes the feature; nothing else imports it.
//
// Inputs:  untrusted GGUF files named on the command line (header + tensor descriptors
//          only; tensor data is never read), CLI flags.
// Outputs: a text or JSON report on stdout. Nothing is written to disk.
// Trust boundaries: model files are untrusted; parsing goes through the bounds-checked,
//          byte-budgeted `nexus_detect::gguf` reader (CWE-125, CWE-190, CWE-400).
// Security controls:
//   - CWE-400 / CWE-770: the bandwidth probe buffer is capped (16..=1024 MiB and at most
//     1/8 of available RAM); thread count capped at 64; repeats capped at 10.
//   - CWE-190: all byte arithmetic is u128/u64 checked or saturating.
//   - CWE-22: files are opened read-only by the path the operator typed; no path is
//     built from file content.
//   - CWE-209 / CWE-532: errors name the file's base name only, never full paths.
//   - NIST SA-11: every prediction prints its formula inputs so it can be audited.
// Dependencies: `nexus_detect` (workspace crate, bounded GGUF reader), `serde_json`
//          (already a workspace dependency). No new third-party crates.
// =============================================================================

use nexus_detect::acquire::Limits;
use nexus_detect::gguf::{read_gguf_header, read_gguf_tensors, GgufHeader, GgufMeta, GgufTensor};
use std::fs::File;
use std::path::Path;
use std::time::Instant;

/// Largest probe buffer (MiB). SECURITY: bounds the probe's RAM use (CWE-400).
const MAX_PROBE_MIB: u64 = 1024;
/// Smallest probe buffer (MiB): below this the buffer may sit in CPU cache and
/// overstate memory bandwidth.
const MIN_PROBE_MIB: u64 = 16;
/// Upper bound on probe threads. SECURITY: bounds thread creation (CWE-770).
const MAX_THREADS: usize = 64;

/// Bytes per block and elements per block for GGML tensor types, as stored on disk.
/// Source: ggml `ggml-common.h` block structs (MIT), mirrored by
/// `crates/nexus-detect/src/gguf.rs::ggml_type_name`. `None` = unknown type, sized
/// from tensor offsets instead.
fn ggml_block(t: u32) -> Option<(u64, u64)> {
    Some(match t {
        0 => (4, 1),      // F32
        1 => (2, 1),      // F16
        2 => (18, 32),    // Q4_0
        3 => (20, 32),    // Q4_1
        6 => (22, 32),    // Q5_0
        7 => (24, 32),    // Q5_1
        8 => (34, 32),    // Q8_0
        9 => (36, 32),    // Q8_1
        10 => (84, 256),  // Q2_K
        11 => (110, 256), // Q3_K
        12 => (144, 256), // Q4_K
        13 => (176, 256), // Q5_K
        14 => (210, 256), // Q6_K
        15 => (292, 256), // Q8_K
        16 => (66, 256),  // IQ2_XXS
        17 => (74, 256),  // IQ2_XS
        18 => (98, 256),  // IQ3_XXS
        19 => (50, 256),  // IQ1_S
        20 => (18, 32),   // IQ4_NL
        21 => (110, 256), // IQ3_S
        22 => (82, 256),  // IQ2_S
        23 => (136, 256), // IQ4_XS
        24 => (1, 1),     // I8
        25 => (2, 1),     // I16
        26 => (4, 1),     // I32
        27 => (8, 1),     // I64
        28 => (8, 1),     // F64
        29 => (56, 256),  // IQ1_M
        30 => (2, 1),     // BF16
        34 => (54, 256),  // TQ1_0
        35 => (66, 256),  // TQ2_0
        _ => return None,
    })
}

/// Which execution engine's in-memory layout to model.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RuntimeLayout {
    /// The NEXUS native engine today: F32/F16/Q8_0/Q4_0 run zero-copy from the file;
    /// every other type (K-quants, IQ, BF16, ...) is transcoded to Q8_0 at load
    /// (`crates/nexus-ollama/src/direct.rs`, NFL-1). KV cache is f32 (`KvLayerCache`).
    Nexus,
    /// A runtime that executes every GGUF type as stored (what NFL-2 native K-quant
    /// kernels would give NEXUS). KV assumed f16.
    AsStored,
}

/// Per-model facts derived from the header. All sizes in bytes.
struct ModelFacts {
    name: String,
    arch: String,
    params: u64,
    file_tensor_bytes: u64,
    /// Bytes resident in RAM for the chosen layout.
    resident_bytes: u64,
    /// Weight bytes streamed per generated token (embedding = one row; routed experts
    /// scaled by used/total).
    active_bytes_per_token: u64,
    /// KV bytes appended per token of context (all attention layers, K and V).
    kv_bytes_per_token: u64,
    moe: Option<(u64, u64)>,
    /// Stored tensor bytes per GGML type name (RTM-4 model card).
    dtype_bytes: std::collections::BTreeMap<String, u64>,
}

/// Returns a metadata value as u64 when it is an unsigned or non-negative integer.
fn meta_u64(h: &GgufHeader, key: &str) -> Option<u64> {
    match h.metadata.get(key)? {
        GgufMeta::Uint(v) => Some(*v),
        GgufMeta::Int(v) if *v >= 0 => Some(*v as u64),
        _ => None,
    }
}

/// Returns a metadata string value.
fn meta_str(h: &GgufHeader, key: &str) -> Option<String> {
    match h.metadata.get(key)? {
        GgufMeta::Str { text, .. } => Some(text.clone()),
        _ => None,
    }
}

/// Element count of a tensor. SECURITY: checked product (CWE-190); the reader already
/// refused overflowing shapes, this is defence in depth.
fn elems(t: &GgufTensor) -> u64 {
    t.shape
        .iter()
        .try_fold(1u64, |a, d| a.checked_mul(*d))
        .unwrap_or(u64::MAX)
}

/// On-disk bytes of a tensor from its type, or `None` for unknown types.
fn stored_bytes(t: &GgufTensor) -> Option<u64> {
    let (bb, be) = ggml_block(t.ggml_type)?;
    let n = elems(t);
    Some(n.div_ceil(be).saturating_mul(bb))
}

/// Bytes the tensor occupies in RAM under `layout`.
fn resident_bytes(t: &GgufTensor, stored: u64, layout: RuntimeLayout) -> u64 {
    match layout {
        RuntimeLayout::AsStored => stored,
        RuntimeLayout::Nexus => match t.ggml_type {
            // Zero-copy types (direct.rs keeps them as views into the file map).
            0 | 1 | 2 | 8 => stored,
            // Everything else is transcoded to Q8_0: 34 bytes per 32 weights.
            _ => elems(t).div_ceil(32).saturating_mul(34),
        },
    }
}

/// Reads the header and tensor table of one GGUF file and derives [`ModelFacts`].
///
/// # Errors
/// A display-safe message naming only the file's base name (CWE-209).
fn model_facts(path: &Path, layout: RuntimeLayout) -> Result<ModelFacts, String> {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let fail = |what: &str| format!("{name}: {what}");
    // SECURITY: read-only open of an operator-chosen path (CWE-22: no path built from content).
    let mut f = File::open(path).map_err(|_| fail("cannot open"))?;
    let len = f.metadata().map_err(|_| fail("cannot stat"))?.len();
    let limits = Limits::default();
    // SECURITY: bounded, byte-budgeted parsers; tensor data is never read (CWE-125, CWE-400).
    let h = read_gguf_header(&mut f, len, &limits).map_err(|_| fail("not a readable GGUF file"))?;
    let tensors =
        read_gguf_tensors(&mut f, len, &h, &limits).map_err(|_| fail("bad GGUF tensor table"))?;
    let arch = meta_str(&h, "general.architecture").unwrap_or_else(|| "unknown".into());
    let n_expert = meta_u64(&h, &format!("{arch}.expert_count")).unwrap_or(0);
    let n_used = meta_u64(&h, &format!("{arch}.expert_used_count")).unwrap_or(0);
    let moe = (n_expert > 1 && n_used > 0).then_some((n_used, n_expert));
    // Multi-token-prediction ("nextn") layers sit after the main stack (Qwen3.5, GLM-4.5,
    // DeepSeek-V3). The engine neither loads nor runs them, so they count toward the file
    // only. SECURITY: checked subtraction; absent keys mean none (CWE-190).
    let blocks = meta_u64(&h, &format!("{arch}.block_count")).unwrap_or(0);
    let nextn = meta_u64(&h, &format!("{arch}.nextn_predict_layers")).unwrap_or(0);
    let first_nextn = blocks.checked_sub(nextn).filter(|_| nextn > 0);
    let is_nextn = |name: &str| -> bool {
        let Some(first) = first_nextn else {
            return false;
        };
        name.strip_prefix("blk.")
            .and_then(|r| r.split('.').next())
            .and_then(|n| n.parse::<u64>().ok())
            .is_some_and(|n| n >= first)
    };
    let kv_elem: u64 = match layout {
        RuntimeLayout::Nexus => 4,
        RuntimeLayout::AsStored => 2,
    };

    // Query width for fused QKV tensors: head_count * head_dim (key_length when given,
    // else embedding_length / head_count). SECURITY: checked arithmetic (CWE-190).
    let heads = meta_u64(&h, &format!("{arch}.attention.head_count"));
    let embd = meta_u64(&h, &format!("{arch}.embedding_length"));
    let head_dim =
        meta_u64(&h, &format!("{arch}.attention.key_length")).or_else(|| match (embd, heads) {
            (Some(e), Some(n)) if n > 0 => Some(e / n),
            _ => None,
        });
    let q_width = heads.zip(head_dim).and_then(|(n, d)| n.checked_mul(d));

    // Unknown types: size from the gap to the next tensor offset (offsets are sorted
    // by the writer; we sort to be safe). The last tensor ends at the file end.
    let mut by_off: Vec<&GgufTensor> = tensors.iter().collect();
    by_off.sort_by_key(|t| t.offset);
    let has_output = tensors.iter().any(|t| t.name == "output.weight");

    let (mut params, mut file_b, mut res_b, mut active_b, mut kv_b) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut dtype_bytes = std::collections::BTreeMap::<String, u64>::new();
    for (i, t) in by_off.iter().enumerate() {
        let stored = stored_bytes(t).unwrap_or_else(|| {
            let next = by_off.get(i + 1).map(|n| n.offset).unwrap_or(t.offset);
            next.saturating_sub(t.offset)
        });
        let res = resident_bytes(t, stored, layout);
        let n = elems(t);
        params = params.saturating_add(n);
        file_b = file_b.saturating_add(stored);
        let e = dtype_bytes
            .entry(nexus_detect::gguf::ggml_type_name(t.ggml_type))
            .or_insert(0);
        *e = e.saturating_add(stored);
        if is_nextn(&t.name) {
            continue;
        }
        res_b = res_b.saturating_add(res);
        // Bytes streamed for one decoded token.
        let active = if t.name == "token_embd.weight" {
            // One embedding row is gathered per token; when the output head is tied to the
            // embedding, the whole matrix is also read by the final projection.
            // `nexus_detect` reports shapes outermost first: [rows, n_embd].
            let rows = t.shape.first().copied().unwrap_or(1).max(1);
            let row = res / rows;
            if has_output {
                row
            } else {
                res.saturating_add(row)
            }
        } else if t.name.contains("_exps") {
            // Routed experts: only `used / total` of them are read per token on average.
            match moe {
                Some((u, e)) => ((res as u128 * u as u128) / e as u128) as u64,
                None => res,
            }
        } else {
            res
        };
        active_b = active_b.saturating_add(active);
        // KV: K and V projections' output width per attention layer.
        if t.name.ends_with("attn_k.weight") || t.name.ends_with("attn_v.weight") {
            // Shapes are outermost first ([out, in]); the out dim is the per-token KV width.
            let out = t.shape.first().copied().unwrap_or(0);
            kv_b = kv_b.saturating_add(out.saturating_mul(kv_elem));
        } else if t.name.ends_with("attn_qkv.weight") {
            // Fused Q|K|V (Phi-3/4 and others): KV width = fused out - query width, where the
            // query width is head_count * head_dim from the metadata.
            let out = t.shape.first().copied().unwrap_or(0);
            let q = q_width.unwrap_or(out);
            kv_b = kv_b.saturating_add(out.saturating_sub(q).saturating_mul(kv_elem));
        }
    }
    Ok(ModelFacts {
        name,
        arch,
        params,
        file_tensor_bytes: file_b,
        resident_bytes: res_b,
        active_bytes_per_token: active_b,
        kv_bytes_per_token: kv_b,
        moe,
        dtype_bytes,
    })
}

/// Every value of a repeatable flag (`--bench a --bench b`).
fn opts<'a>(args: &'a [String], flag: &str) -> Vec<&'a str> {
    args.windows(2)
        .filter(|w| w[0] == flag)
        .map(|w| w[1].as_str())
        .collect()
}

/// SHA-256 of a model file. `header` scope hashes the first 16 MiB plus the file size
/// (fast for very large files); `file` hashes every byte.
///
/// # Security
/// Read-only, streamed in 1 MiB chunks (bounded memory, CWE-400); operator-chosen path.
fn model_hash(path: &Path, scope: &str) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = File::open(path).map_err(|_| "cannot open model".to_string())?;
    let len = f
        .metadata()
        .map_err(|_| "cannot stat model".to_string())?
        .len();
    let mut h = Sha256::new();
    let limit = if scope == "header" {
        16u64 << 20
    } else {
        u64::MAX
    };
    if scope == "header" {
        h.update(b"nexus-header-scope-v1\0");
        h.update(len.to_le_bytes());
    }
    let mut buf = vec![0u8; 1 << 20];
    let mut done = 0u64;
    while done < limit {
        let want = ((limit - done).min(buf.len() as u64)) as usize;
        let n = f
            .read(&mut buf[..want])
            .map_err(|_| "read error".to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        done += n as u64;
    }
    Ok(hex::encode(h.finalize()))
}

/// `nexus-fit --card machine|model|measured ...` (RTM-4). Returns the process exit code.
///
/// # Security
/// Cards hold no paths or names (validated by `fit_card`); bench files are size-capped
/// (16 MiB) before parsing; the signing key is the per-user `.nxu` key.
fn card_main(args: &[String], kind: &str) -> i32 {
    use nexus_runtime::fit_card::{self, CardBody, FitCard, MeasuredCard, ModelCard, RunSample};
    let layout = match opt(args, "--layout").unwrap_or("nexus") {
        "as-stored" => RuntimeLayout::AsStored,
        _ => RuntimeLayout::Nexus,
    };
    let scope = match opt(args, "--hash").unwrap_or("file") {
        "header" => "header",
        "file" => "file",
        _ => {
            eprintln!("--hash must be file or header");
            return 2;
        }
    };
    let key = if args.iter().any(|a| a == "--sign") {
        let Some(path) = nexus_runtime::nxu::default_key_path() else {
            eprintln!("no signing key location");
            return 1;
        };
        match nexus_runtime::media_signing::SigningKey::load_or_create_at(&path) {
            Ok(k) => Some(k),
            Err(e) => {
                eprintln!("signing key: {e}");
                return 1;
            }
        }
    } else {
        None
    };
    // Salt for the machine id: the signer's public key (stable per key), else random.
    let salt: Vec<u8> = match &key {
        Some(k) => hex::decode(k.public_key_hex()).unwrap_or_default(),
        None => {
            use ring::rand::SecureRandom;
            let mut b = [0u8; 32];
            // SECURITY: CSPRNG salt so unsigned cards are unlinkable (CWE-338).
            if ring::rand::SystemRandom::new().fill(&mut b).is_err() {
                eprintln!("no random source");
                return 1;
            }
            b.to_vec()
        }
    };
    let model_path = opt(args, "--model").map(Path::new);
    let body = match kind {
        "machine" => {
            let hw = nexus_runtime::hardware::HardwareProfile::probe();
            let hw = if args.iter().any(|a| a == "--no-bandwidth") {
                hw
            } else {
                hw.with_measured_bandwidth()
            };
            CardBody::Machine(fit_card::machine_card(&hw, &salt))
        }
        "model" => {
            let Some(p) = model_path else {
                eprintln!("--card model needs --model FILE.gguf");
                return 2;
            };
            let facts = match model_facts(p, layout) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            let hash = match model_hash(p, scope) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            CardBody::Model(ModelCard {
                model_sha256: hash,
                hash_scope: scope.into(),
                file_bytes: std::fs::metadata(p).map(|m| m.len()).unwrap_or(0),
                architecture: fit_card::clean(&facts.arch),
                params: facts.params,
                dtype_bytes: facts
                    .dtype_bytes
                    .iter()
                    .map(|(k, v)| (fit_card::clean(k), *v))
                    .collect(),
                resident_bytes: facts.resident_bytes,
                active_bytes_per_token: facts.active_bytes_per_token,
                kv_bytes_per_token: facts.kv_bytes_per_token,
                moe_experts: facts.moe,
            })
        }
        "measured" => {
            let Some(p) = model_path else {
                eprintln!("--card measured needs --model FILE.gguf and --bench REPORT.json (1-64)");
                return 2;
            };
            let benches = opts(args, "--bench");
            if benches.is_empty() || benches.len() > 64 {
                eprintln!("give 1-64 --bench reports (nexus-runtime bench MODEL --json)");
                return 2;
            }
            let mut runs = Vec::new();
            let (mut prompt_ids, mut first_tokens): (Option<Vec<u32>>, Option<Vec<u32>>) =
                (None, None);
            let (mut backend, mut quant) = (String::from("cpu"), String::from("unknown"));
            for b in &benches {
                // SECURITY: size cap before parsing (CWE-400).
                let bytes = match std::fs::metadata(b) {
                    Ok(m) if m.len() <= 16 << 20 => std::fs::read(b).unwrap_or_default(),
                    _ => {
                        eprintln!("bench report missing or larger than 16 MiB");
                        return 1;
                    }
                };
                let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                    eprintln!("bench report is not JSON");
                    return 1;
                };
                let ids = |k: &str| -> Vec<u32> {
                    v[k].as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_u64())
                                .map(|x| x as u32)
                                .collect()
                        })
                        .unwrap_or_default()
                };
                let (ttft, total) = (
                    v["ttft_ms"].as_f64().unwrap_or(-1.0),
                    v["total_ms"].as_f64().unwrap_or(-1.0),
                );
                if !(ttft >= 0.0 && total > 0.0 && ttft.is_finite() && total.is_finite()) {
                    eprintln!("bench report lacks ttft_ms / total_ms");
                    return 1;
                }
                let p_ids = ids("prompt_token_ids");
                match &prompt_ids {
                    Some(prev) if *prev != p_ids => {
                        eprintln!("bench reports use different prompts; one card is one workload");
                        return 1;
                    }
                    None => prompt_ids = Some(p_ids),
                    _ => {}
                }
                if first_tokens.is_none() {
                    first_tokens = Some(ids("generated_token_ids"));
                }
                backend = fit_card::clean(v["execution_backend"].as_str().unwrap_or("cpu"));
                quant = fit_card::clean(v["quant_policy"].as_str().unwrap_or("unknown"));
                runs.push(RunSample {
                    ttft_us: (ttft * 1000.0).round() as u64,
                    total_us: (total * 1000.0).round() as u64,
                    generated_tokens: v["generated_tokens"].as_u64().unwrap_or(0),
                });
            }
            let hash = match model_hash(p, scope) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            let hw = nexus_runtime::hardware::HardwareProfile::probe();
            let machine = fit_card::machine_card(&hw, &salt);
            let mut settings = fit_card::settings_from_env();
            for kv in opts(args, "--setting") {
                if let Some((k, v)) = kv.split_once('=') {
                    settings.insert(k.trim().to_string(), fit_card::clean(v.trim()));
                }
            }
            let p_ids = prompt_ids.unwrap_or_default();
            CardBody::Measured(MeasuredCard {
                machine_id: machine.machine_id,
                model_sha256: hash,
                runtime: fit_card::RuntimeIdentity {
                    engine: "nexus-runtime".into(),
                    engine_version: env!("CARGO_PKG_VERSION").into(),
                    git_commit: opt(args, "--commit").map(fit_card::clean),
                    settings,
                    backend,
                    quant_policy: quant,
                },
                workload: fit_card::Workload {
                    prompt_sha256: fit_card::token_ids_sha256(&p_ids),
                    prompt_tokens: p_ids.len() as u64,
                    generated_tokens: runs.iter().map(|r| r.generated_tokens).max().unwrap_or(0),
                    sampler: "greedy".into(),
                },
                runs,
                tokens_sha256: fit_card::token_ids_sha256(&first_tokens.unwrap_or_default()),
                rss_peak_bytes: None,
                quality_milli: None,
            })
        }
        _ => {
            eprintln!("--card must be machine, model or measured");
            return 2;
        }
    };
    let mut card = FitCard::new(body);
    let res = match &key {
        Some(k) => card.sign(k),
        None => card.validate(),
    };
    if let Err(e) = res {
        eprintln!("card refused: {e}");
        return 1;
    }
    let text = serde_json::to_string_pretty(&card).unwrap_or_default();
    match opt(args, "--out") {
        Some(o) => {
            if std::fs::write(o, text + "\n").is_err() {
                eprintln!("cannot write --out file");
                return 1;
            }
        }
        None => println!("{text}"),
    }
    0
}

/// `nexus-fit --verify-card FILE`: structure + signature check. Exit 0 valid, 1 invalid.
fn verify_card_main(path: &str) -> i32 {
    let bytes = match std::fs::metadata(path) {
        Ok(m) if m.len() <= nexus_runtime::fit_card::MAX_CARD_BYTES as u64 => {
            std::fs::read(path).unwrap_or_default()
        }
        _ => {
            eprintln!("card missing or too large");
            return 1;
        }
    };
    match nexus_runtime::fit_card::parse_and_verify(&bytes) {
        Ok((card, key)) => {
            let extra = match &card.card {
                nexus_runtime::fit_card::CardBody::Measured(m) => m
                    .median_decode_milli_tok_s()
                    .map(|v| {
                        format!(
                            ", median decode {:.2} tok/s over {} runs",
                            v as f64 / 1000.0,
                            m.runs.len()
                        )
                    })
                    .unwrap_or_default(),
                _ => String::new(),
            };
            println!(
                "valid {} card, {}{}",
                card.kind(),
                key.map(|k| format!("signed by key {k}"))
                    .unwrap_or_else(|| "unsigned".into()),
                extra
            );
            0
        }
        Err(e) => {
            println!("INVALID: {e}");
            1
        }
    }
}

/// Reads a fit card file with the size cap. SECURITY: size checked before reading (CWE-400);
/// errors never echo the path (CWE-209).
fn read_card_bytes(path: &str) -> Option<Vec<u8>> {
    match std::fs::metadata(path) {
        Ok(m) if m.len() <= nexus_runtime::fit_card::MAX_CARD_BYTES as u64 => {
            std::fs::read(path).ok()
        }
        _ => None,
    }
}

/// Parses a 0..=1 knob flag (default `d`). SECURITY: range-checked (CWE-20).
fn knob(args: &[String], flag: &str, d: f64) -> Option<f64> {
    match opt(args, flag) {
        None => Some(d),
        Some(v) => v
            .parse::<f64>()
            .ok()
            .filter(|x| x.is_finite() && (0.0..=1.0).contains(x)),
    }
}

/// `nexus-fit --recommend --with-card F... [--quality Q] [--speed S] [--memory M]
/// [--floor-tps X] [--ram-gb G] [--plan-baseline SHA]` (RTM-3 + AR-19).
///
/// Cards: exactly one machine card, one or more model cards (the candidates) and any number
/// of measured cards (the evidence). Prints predictions (never measurements, RTM-D1), the
/// shortlist and, with `--plan-baseline`, a frozen confirmation plan and its SHA-256.
///
/// # Security
/// Every card is size-capped, parsed and signature-checked by `fit_card::parse_and_verify`;
/// invalid cards are refused, not skipped, so a tampered card cannot sway the result.
fn recommend_value(args: &[String]) -> Result<serde_json::Value, i32> {
    use nexus_runtime::fit_card::{parse_and_verify, CardBody};
    use nexus_runtime::fit_recommend as fr;
    use sha2::{Digest, Sha256};
    let paths: Vec<&str> = args
        .iter()
        .enumerate()
        .filter(|(_, a)| a.as_str() == "--with-card")
        .filter_map(|(i, _)| args.get(i + 1).map(String::as_str))
        .collect();
    if paths.is_empty() || paths.len() > fr::MAX_OBS + fr::MAX_CANDIDATES + 1 {
        eprintln!("give one machine card, model cards and measured cards with --with-card");
        return Err(2);
    }
    let (mut machine, mut models, mut runs, mut card_hashes) = (None, vec![], vec![], vec![]);
    for (i, p) in paths.iter().enumerate() {
        let Some(bytes) = read_card_bytes(p) else {
            eprintln!("card #{} missing or too large", i + 1);
            return Err(1);
        };
        let card = match parse_and_verify(&bytes) {
            Ok((c, _)) => c,
            Err(e) => {
                eprintln!("card #{} refused: {e}", i + 1);
                return Err(1);
            }
        };
        match card.card {
            CardBody::Machine(m) => {
                if machine.replace(m).is_some() {
                    eprintln!("more than one machine card");
                    return Err(2);
                }
            }
            CardBody::Model(m) => models.push(m),
            CardBody::Measured(m) => {
                card_hashes.push(hex::encode(Sha256::digest(&bytes)));
                runs.push(m)
            }
        }
    }
    let Some(machine) = machine else {
        eprintln!("no machine card");
        return Err(2);
    };
    let obs: Vec<_> = runs
        .iter()
        .filter_map(|r| {
            models
                .iter()
                .find(|m| m.model_sha256 == r.model_sha256)
                .and_then(|m| fr::observe(&machine, m, r))
        })
        .collect();
    let (Some(q), Some(sp), Some(me)) = (
        knob(args, "--quality", 0.5),
        knob(args, "--speed", 0.5),
        knob(args, "--memory", 0.5),
    ) else {
        eprintln!("--quality, --speed and --memory take 0..1");
        return Err(2);
    };
    let floor = opt(args, "--floor-tps")
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(5.0);
    // SECURITY: RAM budget range-checked (CWE-20); default = half the card's total RAM.
    let ram = match opt(args, "--ram-gb") {
        Some(v) => match v
            .parse::<f64>()
            .ok()
            .filter(|g| g.is_finite() && *g > 0.0 && *g <= 65_536.0)
        {
            Some(g) => (g * 1e9) as u64,
            None => {
                eprintln!("--ram-gb must be 0..65536");
                return Err(2);
            }
        },
        None => (machine.ram_total_gib as u64).saturating_mul(1 << 30) / 2,
    };
    let knobs = fr::Knobs {
        quality: q,
        speed: sp,
        memory: me,
    };
    let preds = match fr::recommend(&machine, &models, &obs, knobs, floor, ram) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cannot recommend: {e}");
            return Err(1);
        }
    };
    let shortlist: Vec<&str> = preds
        .iter()
        .filter(|p| p.eligible)
        .take(3)
        .map(|p| p.model_sha256.as_str())
        .collect();
    let mut out = serde_json::json!({
        "note": "predictions, not measurements: confirm with a frozen plan before switching",
        "observations": obs.len(),
        "predictions": preds,
        "shortlist": shortlist,
    });
    if let Some(base) = opt(args, "--plan-baseline") {
        let Some(nominee) = shortlist.iter().find(|s| **s != base) else {
            eprintln!("no nominee other than the baseline");
            return Err(1);
        };
        let pairs = opt(args, "--pairs")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(5);
        let plan = fr::FrozenPlan {
            kind: fr::PLAN_KIND.into(),
            machine_id: machine.machine_id.clone(),
            baseline_sha256: base.to_string(),
            nominee_sha256: nominee.to_string(),
            discovery_card_sha256: card_hashes,
            pairs,
            margin_bps: 500,
            max_slowdown_bps: 1000,
        };
        match plan.sha256() {
            Ok(h) => {
                out["plan"] = serde_json::to_value(&plan).unwrap_or_default();
                out["plan_sha256"] = h.into();
            }
            Err(e) => {
                eprintln!("plan: {e}");
                return Err(1);
            }
        }
    }
    Ok(out)
}

/// Prints [`recommend_value`] as JSON; returns the exit code.
fn recommend_main(args: &[String]) -> i32 {
    match recommend_value(args) {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            0
        }
        Err(code) => code,
    }
}

/// `nexus-fit --auto [--quality Q] [--speed S] [--memory M] [--no-kernel-pick] [--emit json|env]
/// [--with-card F...]` (RTM-16): measures the machine (topology, bandwidth knee, kernel pick), chooses runtime
/// settings with a reason for each, and with fit cards also recommends a model.
///
/// # Security
/// Knobs range-checked (CWE-20); `--emit env` prints only allow-listed names with digit / word values
/// (`auto_plan::env_lines`, CWE-78); probes are bounded (64 MiB, 64 threads).
fn auto_main(args: &[String]) -> i32 {
    use nexus_runtime::auto_plan::{self, AutoFacts};
    let (Some(q), Some(sp), Some(me)) = (
        knob(args, "--quality", 0.5),
        knob(args, "--speed", 0.5),
        knob(args, "--memory", 0.5),
    ) else {
        eprintln!("--quality, --speed and --memory take 0..1");
        return 2;
    };
    let topo = nexus_runtime::cpu_topology::CpuTopology::probe();
    let bw = nexus_runtime::mem_bandwidth::cached();
    let (total_ram, _) = ram_available();
    let kernel_pick = if args.iter().any(|a| a == "--no-kernel-pick") {
        None
    } else {
        let t = nexus_ternary_kernels::fast_kernels::default_calibration_threads();
        Some(
            nexus_ternary_kernels::fast_kernels::calibrate_exact_hsum(t, 64)
                .choice
                .as_str()
                .to_string(),
        )
    };
    let rec = if args.iter().any(|a| a == "--with-card") {
        match recommend_value(args) {
            Ok(v) => Some(v),
            Err(code) => return code,
        }
    } else {
        None
    };
    // Decode efficiency from the recommender's posterior when it rests on measured runs (not the prior).
    let eta = rec
        .as_ref()
        .and_then(|r| r["predictions"].as_array())
        .and_then(|p| {
            p.iter()
                .find(|x| x["eta"]["level"].as_str() != Some("prior"))
        })
        .and_then(|x| x["eta"]["mean_ln"].as_f64())
        .map(f64::exp);
    let facts = AutoFacts {
        physical_cores: topo.physical_cores,
        logical_cpus: topo.logical_cpus,
        knee_threads: (bw.peak_mb_s > 0).then_some(bw.knee_threads),
        peak_mb_s: (bw.peak_mb_s > 0).then_some(bw.peak_mb_s),
        ram_total_bytes: total_ram,
        kernel_pick,
        eta,
    };
    let knobs = auto_plan::Knobs {
        quality: q,
        speed: sp,
        memory: me,
    };
    let settings = match auto_plan::plan(&facts, knobs) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cannot plan: {e}");
            return 1;
        }
    };
    match opt(args, "--emit").unwrap_or("json") {
        "env" => {
            print!("{}", auto_plan::env_lines(&settings));
            if let Some(m) = rec
                .as_ref()
                .and_then(|r| r["shortlist"].get(0))
                .and_then(|v| v.as_str())
            {
                // SECURITY: a 64-hex model hash, checked by the card validator; printed as a comment only.
                println!("# recommended model sha256: {m}");
            }
        }
        "json" => {
            let v = serde_json::json!({"knobs": knobs, "facts": facts, "settings": settings, "recommendation": rec});
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        }
        _ => {
            eprintln!("--emit takes json or env");
            return 2;
        }
    }
    0
}

/// `nexus-fit --confirm PLAN.json --plan-sha HEX --pair BASE.json,NOMINEE.json...` (AR-19).
/// Prints the decision JSON. Exit 0 = promote, 3 = keep baseline, 1/2 = error.
///
/// # Security
/// The plan hash given on the command line was recorded before the runs; `confirm` refuses
/// a changed plan, reused discovery cards, wrong counts and invalid cards (fail safe).
fn confirm_main(args: &[String], plan_path: &str) -> i32 {
    use nexus_runtime::fit_recommend as fr;
    let Some(plan_bytes) = read_card_bytes(plan_path) else {
        eprintln!("plan missing or too large");
        return 1;
    };
    let plan: fr::FrozenPlan = match serde_json::from_slice(&plan_bytes) {
        Ok(p) => p,
        Err(_) => {
            eprintln!("plan malformed");
            return 1;
        }
    };
    let Some(sha) = opt(args, "--plan-sha") else {
        eprintln!("--plan-sha is required (the hash printed when the plan was frozen)");
        return 2;
    };
    let mut pairs = vec![];
    for (i, a) in args.iter().enumerate() {
        if a != "--pair" {
            continue;
        }
        let Some((b, n)) = args.get(i + 1).and_then(|v| v.split_once(',')) else {
            eprintln!("--pair takes BASE.json,NOMINEE.json");
            return 2;
        };
        if pairs.len() >= fr::MAX_PAIRS {
            eprintln!("too many pairs");
            return 2;
        }
        let (Some(bb), Some(nb)) = (read_card_bytes(b), read_card_bytes(n)) else {
            eprintln!("pair #{} card missing or too large", pairs.len() + 1);
            return 1;
        };
        pairs.push((bb, nb));
    }
    let d = fr::confirm(&plan, sha, &pairs);
    println!("{}", serde_json::to_string_pretty(&d).unwrap_or_default());
    if d.decision == "promote" {
        0
    } else {
        3
    }
}

/// Measures sustained read bandwidth (bytes/s) with `threads` threads over a buffer
/// of `mib` MiB, best of `reps` passes.
///
/// # Security
/// Buffer and thread counts are capped by the caller (CWE-400 / CWE-770). Scoped
/// threads are joined before return (CWE-362: no shared mutable state; each thread
/// reads a disjoint chunk and returns its own sum).
fn read_bandwidth(buf: &[u64], threads: usize, reps: usize) -> f64 {
    let chunk = buf.len().div_ceil(threads.max(1));
    let mut best = 0.0f64;
    for _ in 0..reps {
        let t0 = Instant::now();
        let total: u64 = std::thread::scope(|s| {
            let hs: Vec<_> = buf
                .chunks(chunk)
                .map(|c| s.spawn(move || c.iter().fold(0u64, |a, x| a.wrapping_add(*x))))
                .collect();
            hs.into_iter()
                .map(|h| h.join().unwrap_or(0))
                .fold(0u64, u64::wrapping_add)
        });
        let dt = t0.elapsed().as_secs_f64();
        // Keep the sum observable so the optimizer cannot delete the reads.
        std::hint::black_box(total);
        if dt > 0.0 {
            best = best.max((buf.len() * 8) as f64 / dt);
        }
    }
    best
}

/// Available RAM in bytes from the shared hardware probe (Linux /proc/meminfo, with
/// the runtime's documented fallbacks elsewhere).
fn ram_available() -> (u64, u64) {
    let hw = nexus_runtime::hardware::HardwareProfile::probe_cached();
    (hw.total_ram_bytes, hw.available_ram_bytes)
}

/// Parses `--flag value` style options. Small on purpose: no new CLI dependency.
fn opt<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

fn usage() -> ! {
    eprintln!(
        "nexus-fit (EXPERIMENTAL, RTM-1..3): predict fit and decode speed from one bandwidth probe\n\
         usage: nexus-fit [--layout nexus|as-stored] [--ctx N] [--probe-mib N] [--threads N]\n\
                          [--bw-gbs X] [--eta X] [--floor-tps X] [--json] MODEL.gguf...\n\
                nexus-fit --kernel-pick [--threads N] [--json]\n\
                nexus-fit --hardware\n\
                nexus-fit --card machine|model|measured [--model F] [--bench R.json]... [--hash file|header]\n\
                          [--setting K=V]... [--commit SHA] [--sign] [--out FILE]\n\
                nexus-fit --verify-card FILE\n\
                nexus-fit --recommend --with-card F... [--quality Q] [--speed S] [--memory M]\n\
                          [--floor-tps X] [--ram-gb G] [--plan-baseline SHA [--pairs N]]\n\
                nexus-fit --auto [--quality Q] [--speed S] [--memory M] [--emit json|env] [--with-card F...]\n\
                nexus-fit --confirm PLAN.json --plan-sha HEX --pair BASE.json,NOMINEE.json...\n\
         --hardware prints the HardwareProfile JSON with CPU topology and measured bandwidth\n\
           (MDC-1 / RTM-1); about a second, 64 MiB.\n\
         --kernel-pick times the exact decode kernel variants on this machine and prints the\n\
           NEXUS_EXACT_TRANSPOSED_HSUM value to use (0, 1 or rows); about a second, 64 MiB.\n\
         --bw-gbs skips the probe and uses the given read bandwidth (GB/s).\n\
         --eta is this machine's measured efficiency (actual / roofline), from one real run."
    );
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        usage();
    }
    let json = args.iter().any(|a| a == "--json");
    // RTM-4: signed fit cards.
    if let Some(kind) = opt(&args, "--card") {
        std::process::exit(card_main(&args, kind));
    }
    if let Some(p) = opt(&args, "--verify-card") {
        std::process::exit(verify_card_main(p));
    }
    // RTM-3 + AR-19: predict-then-confirm recommender over verified fit cards.
    if args.iter().any(|a| a == "--auto") {
        std::process::exit(auto_main(&args));
    }
    if args.iter().any(|a| a == "--recommend") {
        std::process::exit(recommend_main(&args));
    }
    if let Some(p) = opt(&args, "--confirm") {
        std::process::exit(confirm_main(&args, p));
    }
    // MDC-1 / RTM-1: host profile with CPU topology and measured bandwidth (no model needed).
    if args.iter().any(|a| a == "--hardware") {
        let p = nexus_runtime::hardware::HardwareProfile::probe().with_measured_bandwidth();
        // SECURITY: the profile holds no secrets; the storage mount point is the only path
        // and is already part of the existing hardware API output.
        match serde_json::to_string_pretty(&p) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1)
            }
        }
        return;
    }
    // RTM-2: per-machine pick of the exact decode kernel variant (no model needed).
    if args.iter().any(|a| a == "--kernel-pick") {
        // SECURITY: thread count range-checked (CWE-20); calibration itself clamps to 1..=64.
        let threads = opt(&args, "--threads")
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|v| (1..=64).contains(v))
            .unwrap_or_else(nexus_ternary_kernels::fast_kernels::default_calibration_threads);
        let c = nexus_ternary_kernels::fast_kernels::calibrate_exact_hsum(threads, 64);
        if json {
            println!(
                "{{\"pick\":\"{}\",\"ms_0\":{:.3},\"ms_1\":{:.3},\"ms_rows\":{:.3},\"threads\":{},\"mib\":{},\"features_ok\":{}}}",
                c.choice.as_str(),
                c.ms_off,
                c.ms_blocks,
                c.ms_rows,
                c.threads,
                c.mib,
                nexus_ternary_kernels::fast_kernels::features_ok()
            );
        } else {
            println!(
                "exact decode kernel: 0 {:.2} ms, 1 {:.2} ms, rows {:.2} ms ({} threads, {} MiB)\nset NEXUS_EXACT_TRANSPOSED_HSUM={}",
                c.ms_off, c.ms_blocks, c.ms_rows, c.threads, c.mib, c.choice.as_str()
            );
        }
        return;
    }
    let layout = match opt(&args, "--layout").unwrap_or("nexus") {
        "nexus" => RuntimeLayout::Nexus,
        "as-stored" => RuntimeLayout::AsStored,
        _ => usage(),
    };
    // SECURITY: every numeric flag is parsed and range-checked (allow-list ranges, CWE-20).
    let ctx: u64 = opt(&args, "--ctx")
        .and_then(|v| v.parse().ok())
        .filter(|v| *v <= 1 << 22)
        .unwrap_or(2048);
    let eta: Option<f64> = opt(&args, "--eta")
        .and_then(|v| v.parse().ok())
        .filter(|v: &f64| *v > 0.0 && *v <= 1.0);
    let floor_tps: f64 = opt(&args, "--floor-tps")
        .and_then(|v| v.parse().ok())
        .filter(|v: &f64| *v > 0.0 && *v < 1e6)
        .unwrap_or(8.0);
    let (total_ram, avail_ram) = ram_available();

    // Model paths: every argument that is not a flag or a flag's value.
    let valued = [
        "--layout",
        "--ctx",
        "--probe-mib",
        "--threads",
        "--bw-gbs",
        "--eta",
        "--floor-tps",
    ];
    let mut models = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if valued.contains(&args[i].as_str()) {
            i += 2;
            continue;
        }
        if !args[i].starts_with("--") {
            models.push(args[i].clone());
        }
        i += 1;
    }

    // ---- Bandwidth: measured (default) or given. -------------------------------------
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut sweep: Vec<(usize, f64)> = Vec::new();
    let bw = if let Some(g) = opt(&args, "--bw-gbs")
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|g| *g > 0.0 && *g < 1e5)
    {
        g * 1e9
    } else {
        // SECURITY: probe buffer capped to [16, 1024] MiB and to 1/8 of available RAM (CWE-400).
        let want = opt(&args, "--probe-mib")
            .and_then(|v| v.parse().ok())
            .unwrap_or(256u64);
        let mib = want
            .clamp(MIN_PROBE_MIB, MAX_PROBE_MIB)
            .min((avail_ram / 8 / (1 << 20)).max(MIN_PROBE_MIB));
        let words = (mib << 20) as usize / 8;
        // Touch every page (non-zero fill) so the probe measures DRAM, not zero-page tricks.
        let buf: Vec<u64> = (0..words as u64)
            .map(|x| x.wrapping_mul(0x9E37_79B9_7F4A_7C15))
            .collect();
        let fixed: Option<usize> = opt(&args, "--threads")
            .and_then(|v| v.parse().ok())
            .filter(|n| (1..=MAX_THREADS).contains(n));
        let counts: Vec<usize> = match fixed {
            Some(n) => vec![n],
            None => {
                // Doubling sweep 1, 2, 4, ... up to the core count (bounded by MAX_THREADS).
                let mut v = Vec::new();
                let mut n = 1;
                while n < cores.min(MAX_THREADS) {
                    v.push(n);
                    n *= 2;
                }
                v.push(cores.min(MAX_THREADS));
                v
            }
        };
        for n in counts {
            sweep.push((n, read_bandwidth(&buf, n, 5)));
        }
        sweep.iter().map(|(_, b)| *b).fold(0.0, f64::max)
    };
    // Thread knee: fewest threads reaching 90 % of peak bandwidth. More threads than this
    // add heat and power draw without adding decode speed on a bandwidth-bound workload.
    let knee = sweep.iter().find(|(_, b)| *b >= 0.9 * bw).map(|(n, _)| *n);

    // ---- Per-model prediction. ------------------------------------------------------
    let mut rows = Vec::new();
    for m in &models {
        let facts = match model_facts(Path::new(m), layout) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("skip: {e}");
                continue;
            }
        };
        let kv_ctx = facts.kv_bytes_per_token.saturating_mul(ctx);
        // Average KV read per decoded token over a context that grows from 0 to ctx is ~ctx/2.
        let bytes_per_tok = facts.active_bytes_per_token as f64 + (kv_ctx as f64) / 2.0;
        let roofline = bw / bytes_per_tok.max(1.0);
        let predicted = eta.map(|e| e * roofline);
        // Memory fit: resident weights + full KV at ctx + 10 % + 256 MiB working headroom,
        // against 85 % of currently available RAM (leave room for the OS and the user).
        let need = facts.resident_bytes as f64 * 1.10 + kv_ctx as f64 + 256.0 * 1048576.0;
        let fits = need <= avail_ram as f64 * 0.85;
        let speed = predicted.unwrap_or(roofline);
        let verdict = if !fits {
            "does-not-fit"
        } else if speed >= floor_tps {
            "recommended"
        } else {
            "fits-but-slow"
        };
        rows.push(serde_json::json!({
            "model": facts.name,
            "arch": facts.arch,
            "params": facts.params,
            "moe_used_of_total": facts.moe.map(|(u, e)| format!("{u}/{e}")),
            "file_tensor_bytes": facts.file_tensor_bytes,
            "resident_bytes": facts.resident_bytes,
            "active_bytes_per_token": facts.active_bytes_per_token,
            "kv_bytes_per_token": facts.kv_bytes_per_token,
            "ctx": ctx,
            "bytes_read_per_token": bytes_per_tok.round() as u64,
            "roofline_tok_s": (roofline * 100.0).round() / 100.0,
            "predicted_tok_s": predicted.map(|p| (p * 100.0).round() / 100.0),
            "ram_needed_bytes": need.round() as u64,
            "fits": fits,
            "verdict": verdict,
        }));
    }
    // Recommendation rule (normative, stated): among models that fit and meet the speed
    // floor, prefer the most parameters (capacity), tie-broken by speed. A quality
    // probe (RTM-4) replaces "most parameters" once measured scores exist.
    let best = rows
        .iter()
        .filter(|r| r["verdict"] == "recommended")
        .max_by(|a, b| {
            let pa = a["params"].as_u64().unwrap_or(0);
            let pb = b["params"].as_u64().unwrap_or(0);
            pa.cmp(&pb)
        })
        .map(|r| r["model"].clone());

    let report = serde_json::json!({
        "experimental": "RTM-1..3 fit predictor; predictions are roofline estimates unless --eta is given",
        "layout": if layout == RuntimeLayout::Nexus { "nexus" } else { "as-stored" },
        "cores": cores,
        "ram_total_bytes": total_ram,
        "ram_available_bytes": avail_ram,
        "read_bandwidth_gbs": (bw / 1e7).round() / 100.0,
        "bandwidth_by_threads_gbs": sweep.iter().map(|(n, b)| serde_json::json!({"threads": n, "gbs": (b / 1e7).round() / 100.0})).collect::<Vec<_>>(),
        "thread_knee": knee,
        "eta": eta,
        "floor_tok_s": floor_tps,
        "models": rows,
        "recommended": best,
    });
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
        return;
    }
    println!(
        "read bandwidth {:.2} GB/s ({} cores, knee {:?} threads), RAM avail {:.1} GiB, eta {:?}",
        bw / 1e9,
        cores,
        knee,
        avail_ram as f64 / 1073741824.0,
        eta
    );
    for (n, b) in &sweep {
        println!("  {n:>3} threads: {:.2} GB/s", b / 1e9);
    }
    for r in report["models"].as_array().into_iter().flatten() {
        println!(
            "{:<44} params {:>6.2}B resident {:>7.0} MiB active/tok {:>7.0} MiB kv/tok {:>6} B roofline {:>7.2} tok/s predicted {:>7} {}",
            r["model"].as_str().unwrap_or(""),
            r["params"].as_u64().unwrap_or(0) as f64 / 1e9,
            r["resident_bytes"].as_u64().unwrap_or(0) as f64 / 1048576.0,
            r["active_bytes_per_token"].as_u64().unwrap_or(0) as f64 / 1048576.0,
            r["kv_bytes_per_token"],
            r["roofline_tok_s"].as_f64().unwrap_or(0.0),
            r["predicted_tok_s"].as_f64().map(|p| format!("{p:.2}")).unwrap_or_else(|| "-".into()),
            r["verdict"].as_str().unwrap_or(""),
        );
    }
    println!(
        "recommended: {}",
        best.as_ref().and_then(|b| b.as_str()).unwrap_or("none")
    );
}
