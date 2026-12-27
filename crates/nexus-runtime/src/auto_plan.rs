// =============================================================================
// Security references in this file: CWE-20, CWE-78 (cited in the comments below).
//
// auto_plan.rs — "Auto" runtime settings from measured machine facts and three knobs (RTM-16)
// =============================================================================
//
// Purpose: the desktop "Auto" switch and `nexus-fit --auto` should pick runtime settings for the user and
//          show every choice with its reason (RTM-16, docs/roadmap/RUNTIME-METHODS-PLAN.md). This module is
//          the pure decision step: facts in (CPU topology, measured bandwidth knee, RAM, the kernel pick),
//          knobs in (quality, speed, memory, each 0..1), a list of `NAME=value` settings with reasons out.
//          Gathering the facts (probes) stays in the callers; the model pick comes from `fit_recommend`.
//
// Rules (each is a measured result, not a guess; see the plan's progress log):
//   - Threads: speed >= 0.5 -> physical cores (minus one above 4, MDC-2); otherwise the bandwidth knee
//     (RTM-14 Eco: past the knee more threads cost power, not speed).
//   - Exact decode kernel: the per-machine pick from `nexus-fit --kernel-pick` (RTM-2 part), when measured.
//   - Speculation: speed >= 0.5 AND the machine is measured memory-bound (decode efficiency eta >= 0.65 from
//     measured fit cards) -> prompt lookup, draft 4. Output is unchanged; the memory-bound PC measured
//     1.0x-1.42x, but the cloud VM (eta 0.54 by the recommender) measured 0.94x-0.97x with Auto's first rule, so
//     without that evidence drafting stays off.
//   - Memory: memory >= 0.5 -> NEXUS_RESIDENCY_BUDGET_MB = 60 % of RAM (RTM-9) so other apps keep 40 %.
//
// Inputs: numbers only (no paths, no names). Outputs: settings whose names are on a fixed allow-list and whose
//         values are integers or fixed words, so `--emit env` lines are safe to paste into a shell.
//
// Security controls:
//   - CWE-20: knobs must be finite 0..1; counts clamped (threads 1..64, budget 64 MiB..16 TiB).
//   - CWE-78: values are only digits or allow-listed words; names come from constants.
//   - Fail safe: a missing fact leaves that setting at the engine default and says so.
//
// Dependencies: serde (already in the crate).
// Removal: delete this file, its `pub mod` line in lib.rs and the `--auto` branch of nexus-fit.
// =============================================================================

use serde::{Deserialize, Serialize};

/// Facts the plan needs. Every field is optional except the core counts.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AutoFacts {
    pub physical_cores: usize,
    pub logical_cpus: usize,
    /// Fewest threads reaching 90 % of peak read bandwidth, when measured.
    pub knee_threads: Option<usize>,
    pub peak_mb_s: Option<u64>,
    pub ram_total_bytes: u64,
    /// `0`, `1` or `rows` from `fast_kernels::calibrate_exact_hsum`, when measured.
    pub kernel_pick: Option<String>,
    /// Measured decode efficiency (actual / roofline) from fit cards, when known.
    #[serde(default)]
    pub eta: Option<f64>,
}

/// One chosen setting. `value == None` means "leave the engine default" (the reason says why).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutoSetting {
    pub name: String,
    pub value: Option<String>,
    pub reason: String,
}

/// The three knobs, each 0..1.
pub use crate::fit_recommend::Knobs;

const NAMES: [&str; 6] = [
    "NEXUS_MATVEC_THREADS",
    "NEXUS_EXACT_TRANSPOSED_HSUM",
    "NEXUS_SPECULATIVE",
    "NEXUS_SPEC_DRAFT",
    "NEXUS_RESIDENCY_BUDGET_MB",
    "NEXUS_ECO",
];

fn set(name: &str, value: Option<String>, reason: String) -> AutoSetting {
    debug_assert!(NAMES.contains(&name));
    AutoSetting {
        name: name.into(),
        value,
        reason,
    }
}

/// Decides the settings. Errors are fixed strings.
pub fn plan(f: &AutoFacts, k: Knobs) -> Result<Vec<AutoSetting>, &'static str> {
    let ok = |v: f64| v.is_finite() && (0.0..=1.0).contains(&v);
    if !(ok(k.quality) && ok(k.speed) && ok(k.memory)) {
        return Err("knobs-must-be-0-to-1");
    }
    if f.physical_cores == 0 || f.logical_cpus == 0 {
        return Err("no-cpu-facts");
    }
    let mut out = Vec::new();
    // Threads (MDC-2 / RTM-14).
    // SECURITY: thread count is derived from measured hardware facts and
    // clamped (CWE-20); it never comes from untrusted request input.
    let physical = f.physical_cores.clamp(1, 64);
    // PRC-08/PRC-51 (PC A/B, 2026-12-21): CPU decode throughput plateaus by
    // ~8 threads and regresses past it — on a 12-core/24-thread machine,
    // one-thread-per-core (11) ran a dense model ~3 % slower than 8, and 24
    // threads 14-20 % slower. Cap the speed recommendation at the engine's
    // own `min(cpus, 8)` default instead of over-subscribing to physical-1.
    const SPEED_THREAD_CAP: usize = 8;
    let per_core = if physical > 4 { physical - 1 } else { physical };
    let speed_threads = per_core.min(SPEED_THREAD_CAP);
    if k.speed >= 0.5 {
        let reason = if per_core > speed_threads {
            format!(
                "speed {:.1}: {speed_threads} threads — decode throughput plateaus by ~{SPEED_THREAD_CAP} threads and regresses past it (measured), so capped at {SPEED_THREAD_CAP} of {physical} cores; hyper-threads add no decode speed",
                k.speed
            )
        } else {
            format!(
                "speed {:.1}: one thread per physical core ({physical}){}; hyper-threads add no decode speed",
                k.speed,
                if physical > 4 { ", minus one so the desktop stays responsive" } else { "" }
            )
        };
        out.push(set(
            "NEXUS_MATVEC_THREADS",
            Some(speed_threads.to_string()),
            reason,
        ));
        out.push(set("NEXUS_ECO", None, "speed first: Eco off".into()));
    } else {
        match f.knee_threads {
            Some(kn) => {
                let kn = kn.clamp(1, f.logical_cpus.min(64));
                out.push(set(
                    "NEXUS_MATVEC_THREADS",
                    Some(kn.to_string()),
                    format!(
                        "speed {:.1}: memory bandwidth saturates at {kn} threads{}; more threads cost power, not speed",
                        k.speed,
                        f.peak_mb_s.map(|p| format!(" ({:.1} GB/s)", p as f64 / 1000.0)).unwrap_or_default()
                    ),
                ));
            }
            None => out.push(set(
                "NEXUS_MATVEC_THREADS",
                None,
                "bandwidth not measured: engine default (min(cpus, 8))".into(),
            )),
        }
    }
    // Exact decode kernel (per-machine pick).
    match f.kernel_pick.as_deref() {
        Some(p @ ("0" | "1" | "rows")) => out.push(set(
            "NEXUS_EXACT_TRANSPOSED_HSUM",
            Some(p.into()),
            "fastest exact decode kernel timed on this machine (same output for every choice)"
                .into(),
        )),
        _ => out.push(set(
            "NEXUS_EXACT_TRANSPOSED_HSUM",
            None,
            "kernel not timed: engine default (1)".into(),
        )),
    }
    // Speculation (lossless): only where drafting has been measured to pay (memory-bound machines).
    let memory_bound = f.eta.filter(|e| e.is_finite()).map(|e| e >= 0.65);
    match (k.speed >= 0.5, memory_bound) {
        (true, Some(true)) => {
            out.push(set(
                "NEXUS_SPECULATIVE",
                Some("prompt-lookup".into()),
                format!(
                    "memory-bound machine (eta {:.2}): drafting measured 1.0x to 1.42x and never slower; same output; it drafts only for answers at temperature 0",
                    f.eta.unwrap_or(0.0)
                ),
            ));
            out.push(set("NEXUS_SPEC_DRAFT", Some("4".into()), "draft length 4 was the best fixed length measured".into()));
        }
        (true, Some(false)) => out.push(set(
            "NEXUS_SPECULATIVE",
            None,
            format!("compute-bound machine (eta {:.2}): drafting measured 0.94x to 0.97x here, so off", f.eta.unwrap_or(0.0)),
        )),
        (true, None) => out.push(set(
            "NEXUS_SPECULATIVE",
            None,
            "decode speed not known yet (the runtime measures it from three answers of a model of 256 MiB or more; nexus-fit uses measured cards): drafting off until it is known to pay".into(),
        )),
        (false, _) => out.push(set("NEXUS_SPECULATIVE", None, "speed below 0.5: no drafting".into())),
    }
    // Memory (RTM-9).
    if k.memory >= 0.5 && f.ram_total_bytes > 0 {
        let mb = (f.ram_total_bytes / (1024 * 1024)).saturating_mul(6) / 10;
        let mb = mb.clamp(64, 16_777_216);
        out.push(set(
            "NEXUS_RESIDENCY_BUDGET_MB",
            Some(mb.to_string()),
            format!(
                "memory {:.1}: loaded models share 60 % of RAM; idle ones unload first",
                k.memory
            ),
        ));
    } else {
        out.push(set(
            "NEXUS_RESIDENCY_BUDGET_MB",
            None,
            "memory below 0.5: no shared budget (models stay loaded)".into(),
        ));
    }
    Ok(out)
}

/// `NAME=value` lines for the settings that have a value, each preceded by `# reason`.
///
/// # Security
/// Values are digits or allow-listed words (checked here again), so the lines are shell-safe (CWE-78).
pub fn env_lines(settings: &[AutoSetting]) -> String {
    let safe = |v: &str| {
        !v.is_empty() && v.len() <= 32 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let mut s = String::new();
    for x in settings {
        if !NAMES.contains(&x.name.as_str()) {
            continue;
        }
        let reason: String = x.reason.chars().filter(|c| !c.is_control()).collect();
        match x.value.as_deref() {
            Some(v) if safe(v) => s.push_str(&format!("# {reason}\n{}={v}\n", x.name)),
            _ => s.push_str(&format!("# {} left at default: {reason}\n", x.name)),
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> AutoFacts {
        AutoFacts {
            physical_cores: 12,
            logical_cpus: 24,
            knee_threads: Some(4),
            peak_mb_s: Some(45_000),
            ram_total_bytes: 64 << 30,
            kernel_pick: Some("rows".into()),
            eta: Some(0.72),
        }
    }

    fn get<'a>(s: &'a [AutoSetting], n: &str) -> Option<&'a str> {
        s.iter()
            .find(|x| x.name == n)
            .and_then(|x| x.value.as_deref())
    }

    #[test]
    fn speed_first_uses_cores_and_lookup() {
        let s = plan(
            &facts(),
            Knobs {
                quality: 0.5,
                speed: 0.9,
                memory: 0.2,
            },
        )
        .unwrap();
        // PRC-08/PRC-51: capped at 8 even though physical-1 == 11, because
        // decode throughput regresses past ~8 threads (measured on the PC).
        assert_eq!(get(&s, "NEXUS_MATVEC_THREADS"), Some("8"));
        assert_eq!(get(&s, "NEXUS_SPECULATIVE"), Some("prompt-lookup"));
        assert_eq!(get(&s, "NEXUS_EXACT_TRANSPOSED_HSUM"), Some("rows"));
        assert_eq!(get(&s, "NEXUS_RESIDENCY_BUDGET_MB"), None);
        assert!(s.iter().all(|x| !x.reason.is_empty()));
    }

    #[test]
    fn speed_threads_capped_at_eight_but_per_core_below_cap() {
        let k = Knobs {
            quality: 0.5,
            speed: 0.9,
            memory: 0.2,
        };
        // Big machine: physical-1 == 11 is capped to 8 (PRC-08/PRC-51).
        let big = plan(
            &AutoFacts {
                physical_cores: 12,
                logical_cpus: 24,
                ..facts()
            },
            k,
        )
        .unwrap();
        assert_eq!(get(&big, "NEXUS_MATVEC_THREADS"), Some("8"));
        // Small machine: 6 cores -> 5 (per-core minus one), below the cap.
        let small = plan(
            &AutoFacts {
                physical_cores: 6,
                logical_cpus: 12,
                ..facts()
            },
            k,
        )
        .unwrap();
        assert_eq!(get(&small, "NEXUS_MATVEC_THREADS"), Some("5"));
        // Exactly-8-core machine: 7 threads, still below the cap.
        let eight = plan(
            &AutoFacts {
                physical_cores: 8,
                logical_cpus: 16,
                ..facts()
            },
            k,
        )
        .unwrap();
        assert_eq!(get(&eight, "NEXUS_MATVEC_THREADS"), Some("7"));
    }

    #[test]
    fn compute_bound_or_unknown_keeps_drafting_off() {
        let k = Knobs {
            quality: 0.5,
            speed: 0.9,
            memory: 0.2,
        };
        let s = plan(
            &AutoFacts {
                eta: Some(0.21),
                ..facts()
            },
            k,
        )
        .unwrap();
        assert_eq!(get(&s, "NEXUS_SPECULATIVE"), None);
        let s = plan(
            &AutoFacts {
                eta: None,
                ..facts()
            },
            k,
        )
        .unwrap();
        assert_eq!(get(&s, "NEXUS_SPECULATIVE"), None);
    }

    #[test]
    fn calm_uses_knee_and_budget() {
        let s = plan(
            &facts(),
            Knobs {
                quality: 0.5,
                speed: 0.2,
                memory: 0.8,
            },
        )
        .unwrap();
        assert_eq!(get(&s, "NEXUS_MATVEC_THREADS"), Some("4"));
        assert_eq!(get(&s, "NEXUS_SPECULATIVE"), None);
        assert_eq!(get(&s, "NEXUS_RESIDENCY_BUDGET_MB"), Some("39321"));
    }

    #[test]
    fn missing_facts_fall_back_and_bad_knobs_refused() {
        let f = AutoFacts {
            physical_cores: 4,
            logical_cpus: 4,
            ..Default::default()
        };
        let s = plan(
            &f,
            Knobs {
                quality: 0.5,
                speed: 0.2,
                memory: 0.2,
            },
        )
        .unwrap();
        assert_eq!(get(&s, "NEXUS_MATVEC_THREADS"), None);
        assert_eq!(get(&s, "NEXUS_EXACT_TRANSPOSED_HSUM"), None);
        assert!(plan(
            &f,
            Knobs {
                quality: f64::NAN,
                speed: 0.2,
                memory: 0.2
            }
        )
        .is_err());
        assert!(plan(
            &AutoFacts::default(),
            Knobs {
                quality: 0.5,
                speed: 0.5,
                memory: 0.5
            }
        )
        .is_err());
    }

    #[test]
    fn env_lines_are_shell_safe() {
        let mut s = plan(
            &facts(),
            Knobs {
                quality: 0.5,
                speed: 0.9,
                memory: 0.9,
            },
        )
        .unwrap();
        s.push(AutoSetting {
            name: "NEXUS_ECO".into(),
            value: Some("1; rm -rf /".into()),
            reason: "x\ny".into(),
        });
        s.push(AutoSetting {
            name: "PATH".into(),
            value: Some("1".into()),
            reason: "no".into(),
        });
        let e = env_lines(&s);
        assert!(e.contains("NEXUS_MATVEC_THREADS=8\n"));
        assert!(!e.contains("rm -rf"));
        assert!(!e.contains("PATH="));
        assert!(e
            .lines()
            .all(|l| l.starts_with('#') || l.starts_with("NEXUS_")));
    }
}
