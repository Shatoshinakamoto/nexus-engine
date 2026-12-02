// =============================================================================
// File: crates/nexus-gpu-backends/src/bin/nexus-gpu-bench.rs
// Purpose: `nexus-gpu-bench`: list GPUs per backend, and (with explicit consent) compare backends on the same
//          device for parity with the CPU and for speed (roadmap MDC-19 trial). Docs: docs/commands/nexus-gpu-bench.md.
// Inputs: command-line flags (allow-listed, bounded). Outputs: a human summary on stderr and JSON on stdout.
// Security:
//   - GS-1/AC-3: `run` refuses to touch a GPU without `--yes-use-gpu`; `list` creates no device.
//   - GS-8: prints a plain warning that the GPU may also draw the screen and what the tool does to protect it.
//   - CWE-20/CWE-400: every flag is parsed against an allow-list and numeric ranges; sizes come from fixed presets.
//   - Test data is synthetic (no model files are read), so no untrusted file parsing happens here.
// Dependencies: nexus-gpu-backends, serde_json.
// =============================================================================

use nexus_gpu_backends::q8::{max_rel_error, XorShift};
use nexus_gpu_backends::{
    attention_decode, cpu_attention_decode, cpu_q8_matvec, list_devices, BackendKind, DeviceInfo,
    GpuQ8, OpenOptions, Q8Matrix,
};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

/// Parity tolerance: largest error relative to the largest reference value. f32 GPU sums in a different order than
/// the CPU kernel; real errors (wrong byte, wrong scale) are orders of magnitude larger.
const TOLERANCE: f64 = 1e-3;

const USAGE: &str = "usage:
  nexus-gpu-bench list
  nexus-gpu-bench run --yes-use-gpu [--backend wgpu,cubecl-wgpu,...] [--device N | --device-name TEXT]
                      [--preset small|standard] [--iterations 1..200] [--allow-software]";

struct Args {
    backends: Vec<BackendKind>,
    device: Option<usize>,
    device_name: Option<String>,
    preset: String,
    iterations: usize,
    allow_software: bool,
    consent: bool,
}

fn parse(args: &[String]) -> Result<Args, String> {
    let mut a = Args {
        backends: BackendKind::ALL
            .into_iter()
            .filter(|k| k.compiled_in())
            .collect(),
        device: None,
        device_name: None,
        preset: "standard".into(),
        iterations: 20,
        allow_software: false,
        consent: false,
    };
    let mut it = args.iter();
    while let Some(f) = it.next() {
        let mut val = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{f} needs a value"))
        };
        match f.as_str() {
            "--backend" => {
                a.backends = val()?
                    .split(',')
                    .map(|s| BackendKind::parse(s).map_err(|e| e.to_string()))
                    .collect::<Result<_, _>>()?
            }
            "--device" => a.device = Some(val()?.parse().map_err(|_| "--device must be a number")?),
            "--device-name" => {
                let v = val()?;
                // SECURITY (CWE-20): short printable text only; used for a substring match, never a path or command.
                if v.is_empty() || v.len() > 64 || v.chars().any(|c| c.is_control()) {
                    return Err("--device-name must be 1..64 printable characters".into());
                }
                a.device_name = Some(v.to_lowercase())
            }
            "--preset" => {
                a.preset = val()?;
                if !["small", "standard"].contains(&a.preset.as_str()) {
                    return Err("--preset must be small or standard".into());
                }
            }
            "--iterations" => {
                a.iterations = val()?
                    .parse()
                    .map_err(|_| "--iterations must be a number")?;
                if !(1..=200).contains(&a.iterations) {
                    return Err("--iterations must be 1..200".into());
                }
            }
            "--allow-software" => a.allow_software = true,
            "--yes-use-gpu" => a.consent = true,
            other => return Err(format!("unknown flag {other}")),
        }
    }
    Ok(a)
}

fn stats(times: &[Duration]) -> Value {
    let mut us: Vec<f64> = times.iter().map(|t| t.as_secs_f64() * 1e6).collect();
    us.sort_by(|a, b| a.total_cmp(b));
    if us.is_empty() {
        return json!(null);
    }
    json!({ "median_us": us[us.len() / 2], "min_us": us[0], "max_us": us[us.len() - 1], "samples": us.len() })
}

fn pick(devs: &[DeviceInfo], a: &Args) -> Option<usize> {
    if let Some(name) = &a.device_name {
        return devs
            .iter()
            .find(|d| d.name.to_lowercase().contains(name))
            .map(|d| d.index);
    }
    Some(a.device.unwrap_or(0)).filter(|i| *i < devs.len())
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let code = match argv.first().map(String::as_str) {
        Some("list") => cmd_list(),
        Some("run") => match parse(&argv[1..]) {
            Ok(a) => cmd_run(a),
            Err(e) => {
                eprintln!("{e}\n{USAGE}");
                2
            }
        },
        _ => {
            eprintln!("{USAGE}");
            2
        }
    };
    std::process::exit(code);
}

fn cmd_list() -> i32 {
    let mut out = vec![];
    for k in BackendKind::ALL {
        match list_devices(k) {
            Ok(d) => out.push(json!({ "backend": k, "compiled_in": true, "devices": d })),
            Err(e) => out.push(
                json!({ "backend": k, "compiled_in": k.compiled_in(), "error": e.to_string() }),
            ),
        }
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({ "backends": out })).unwrap_or_default()
    );
    0
}

fn cmd_run(a: Args) -> i32 {
    if !a.consent {
        eprintln!(
            "refusing: this command runs work on a GPU. Add --yes-use-gpu to confirm.\n{USAGE}"
        );
        return 3;
    }
    // GS-8: honest warning.
    eprintln!(
        "WARNING: the chosen GPU may also draw your screen. Every GPU launch here is capped at {} Mi multiply-adds, \
         each wait is limited to {} ms (the first, which compiles kernels, to {} s), one NEXUS GPU job runs at a time, \
         and a GPU that does not answer is abandoned. Some drivers may still flicker.",
        nexus_gpu_backends::MAX_SUBMISSION_MACS >> 20,
        nexus_gpu_backends::SUBMISSION_TIMEOUT.as_millis(),
        nexus_gpu_backends::PREPARE_TIMEOUT.as_secs()
    );
    let shapes: &[(usize, usize)] = if a.preset == "small" {
        &[(256, 512), (1024, 1024)]
    } else {
        &[(4096, 4096), (11008, 4096), (4096, 11008), (32000, 4096)]
    };
    let attn: &[(usize, usize)] = if a.preset == "small" {
        &[(64, 64)]
    } else {
        &[(512, 128), (4096, 128)]
    };
    let mut report = vec![];
    let mut failures = 0;

    // CPU references and CPU timings, once per shape.
    let mut cases = vec![];
    for (i, &(rows, cols)) in shapes.iter().enumerate() {
        let m = match Q8Matrix::synthetic(rows, cols, 0x5EED + i as u64) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("test matrix: {e}");
                return 1;
            }
        };
        let mut rng = XorShift(99 + i as u64);
        let x: Vec<f32> = (0..cols).map(|_| rng.unit()).collect();
        let want = cpu_q8_matvec(&m, &x).expect("validated shape");
        let times: Vec<Duration> = (0..a.iterations)
            .map(|_| {
                let t = Instant::now();
                let _ = cpu_q8_matvec(&m, &x);
                t.elapsed()
            })
            .collect();
        report.push(json!({ "kind": "q8_matvec", "backend": "cpu", "rows": rows, "cols": cols, "time": stats(&times) }));
        cases.push((m, x, want));
    }

    let mut timed_out = false;
    for &kind in &a.backends {
        if timed_out {
            report.push(json!({ "backend": kind, "skipped": "an earlier GPU timed out" }));
            continue;
        }
        let mut backend_failed = false;
        let devs = match list_devices(kind) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("{kind}: {e}");
                report.push(json!({ "backend": kind, "skipped": e.to_string() }));
                continue;
            }
        };
        let Some(index) = pick(&devs, &a) else {
            eprintln!("{kind}: no matching device");
            report.push(json!({ "backend": kind, "skipped": "no matching device" }));
            continue;
        };
        let dev = &devs[index];
        eprintln!(
            "== {kind} on device {index}: {} ({}, {})",
            dev.name, dev.api, dev.device_type
        );
        let opts = OpenOptions {
            kind,
            device_index: index,
            allow_software: a.allow_software,
        };
        for (m, x, want) in &cases {
            let row = run_matvec(opts, m, x, want, a.iterations);
            if row.get("pass") != Some(&json!(true)) {
                failures += 1;
            }
            eprintln!("   q8 {}x{}: {}", m.rows(), m.cols(), short(&row));
            report.push(
                json!({ "kind": "q8_matvec", "backend": kind, "device": dev, "result": row }),
            );
            if let Some(e) = row.get("error") {
                // GS-7: no retry on a failing GPU. A timeout stops every backend; any other GPU error (for example a
                // lost device) stops this backend's remaining cases.
                if e.to_string().contains("timeout") {
                    eprintln!("   stopping all GPU work: the GPU timed out");
                    timed_out = true;
                } else {
                    eprintln!("   stopping {kind} on this device after the error");
                }
                backend_failed = true;
                break;
            }
        }
        if kind.has_attention() && !backend_failed {
            for (i, &(n, d)) in attn.iter().enumerate() {
                let mut rng = XorShift(7 + i as u64);
                let q: Vec<f32> = (0..d).map(|_| rng.unit()).collect();
                let k: Vec<f32> = (0..n * d).map(|_| rng.unit()).collect();
                let v: Vec<f32> = (0..n * d).map(|_| rng.unit()).collect();
                let want = cpu_attention_decode(&q, &k, &v, n, d).expect("valid shape");
                let row = match attention_decode(opts, &q, &k, &v, n, d, a.iterations + 3) {
                    Ok((got, times)) => {
                        let err = max_rel_error(&got, &want);
                        json!({ "pass": err < TOLERANCE, "max_rel_error": err, "time": stats(&times[3..]) })
                    }
                    Err(e) => json!({ "pass": false, "error": e.to_string() }),
                };
                if row.get("pass") != Some(&json!(true)) {
                    failures += 1;
                }
                eprintln!("   attention n={n} d={d}: {}", short(&row));
                report.push(json!({ "kind": "attention_decode", "backend": kind, "device": dev, "n": n, "d": d, "result": row }));
            }
        }
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({ "tolerance": TOLERANCE, "preset": a.preset, "failures": failures, "rows": report }))
            .unwrap_or_default()
    );
    if failures == 0 {
        0
    } else {
        1
    }
}

fn run_matvec(
    opts: OpenOptions,
    m: &Q8Matrix,
    x: &[f32],
    want: &[f32],
    iterations: usize,
) -> Value {
    let t = Instant::now();
    let mut g = match GpuQ8::open(opts, m) {
        Ok(g) => g,
        Err(e) => return json!({ "pass": false, "error": e.to_string() }),
    };
    let open_ms = t.elapsed().as_secs_f64() * 1e3;
    // Warm-up (first call compiles the kernel) and the parity check.
    let got = match g.matvec(x) {
        Ok(v) => v,
        Err(e) => return json!({ "pass": false, "error": e.to_string(), "open_ms": open_ms }),
    };
    let err = max_rel_error(&got, want);
    let mut times = vec![];
    for _ in 0..iterations + 2 {
        let t = Instant::now();
        if let Err(e) = g.matvec(x) {
            return json!({ "pass": false, "error": e.to_string(), "max_rel_error": err });
        }
        times.push(t.elapsed());
    }
    json!({ "pass": err < TOLERANCE, "max_rel_error": err, "open_ms": open_ms, "time": stats(&times[2..]) })
}

fn short(v: &Value) -> String {
    match (
        v.get("pass"),
        v.get("time").and_then(|t| t.get("median_us")),
        v.get("error"),
    ) {
        (_, _, Some(e)) => format!("FAIL {e}"),
        (Some(p), Some(us), _) => format!(
            "{} median {:.0} us, max rel err {:.2e}",
            if p == &json!(true) {
                "ok"
            } else {
                "PARITY FAIL"
            },
            us.as_f64().unwrap_or(0.0),
            v.get("max_rel_error")
                .and_then(Value::as_f64)
                .unwrap_or(f64::NAN)
        ),
        _ => v.to_string(),
    }
}
