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
    for (i, t) in by_off.iter().enumerate() {
        let stored = stored_bytes(t).unwrap_or_else(|| {
            let next = by_off.get(i + 1).map(|n| n.offset).unwrap_or(t.offset);
            next.saturating_sub(t.offset)
        });
        let res = resident_bytes(t, stored, layout);
        let n = elems(t);
        params = params.saturating_add(n);
        file_b = file_b.saturating_add(stored);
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
    })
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
