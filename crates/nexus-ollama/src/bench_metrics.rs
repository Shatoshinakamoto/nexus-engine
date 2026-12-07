//! @security NIST SP 800-53 AU-9 / SI-10, CWE-20, CWE-73, CWE-117, CWE-400.
//! File: crates/nexus-ollama/src/bench_metrics.rs
//!
//! Purpose: BENCH-4 (docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md). One standard, machine-readable metrics file that
//! every benchmark harness can write, so `scripts/bench_archive.py` reads the numbers directly instead of guessing
//! them from text or needing a hand-written `--metrics` file. The Python twin is `scripts/bench_metrics.py`.
//!
//! Format (`schema: "nexus-bench-metrics/1"`):
//! `{"schema": "...", "harness": "serve_bench", "metrics": [{"name", "value", "unit", "context"}, ...]}`.
//! Standard names (use them when the harness measures the thing): `tokens_in`, `tokens_out`, `ttft_ms`,
//! `decode_tokens_per_s`, `total_tokens_per_s`, `itl_ms_p50`, `itl_ms_p95`, `peak_ram_bytes`, `bytes_read`,
//! `read_gib_per_s`, `wall_s`, `energy_j`, `joules_per_token`.
//!
//! Inputs: numbers from the harness itself (trusted) and short labels. Outputs: one new JSON file.
//!
//! Security:
//!  - CWE-20 / CWE-117: names and units are limited to 1..=48 characters of `[A-Za-z0-9_./%-]`, context to 160
//!    printable characters (control characters removed), so a row cannot forge lines in a report.
//!  - CWE-400: at most 500 rows; non-finite values are dropped instead of written.
//!  - CWE-73: the file is created new (`create_new`), never overwriting an earlier result (append-only test history).
//!  - Writing is opt-in: only when the caller passes a path (`--metrics-out`) or sets `NEXUS_BENCH_METRICS`.
//!
//! Dependencies: serde / serde_json (already in the crate).

use std::path::Path;

use serde::{Deserialize, Serialize};

/// Schema tag the archive recognises.
pub const SCHEMA: &str = "nexus-bench-metrics/1";
/// Environment variable naming the metrics file for harnesses without their own flag.
pub const ENV_VAR: &str = "NEXUS_BENCH_METRICS";
const MAX_ROWS: usize = 500;

/// One measurement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricRow {
    pub name: String,
    pub value: f64,
    pub unit: String,
    pub context: String,
}

/// Rows collected by one harness run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchMetrics {
    pub schema: String,
    pub harness: String,
    pub metrics: Vec<MetricRow>,
}

fn label_ok(s: &str) -> bool {
    (1..=48).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'%' | b'-'))
}

fn clean_context(s: &str) -> String {
    // SECURITY: printable text only, bounded (CWE-117 log/report forging).
    s.chars().filter(|c| !c.is_control()).take(160).collect()
}

impl BenchMetrics {
    /// An empty set for `harness` (a label; an invalid one becomes `harness`).
    pub fn new(harness: &str) -> Self {
        Self {
            schema: SCHEMA.into(),
            // A harness name never looks like a path.
            harness: if label_ok(harness) && !harness.contains('/') && !harness.contains("..") {
                harness.into()
            } else {
                "harness".into()
            },
            metrics: Vec::new(),
        }
    }

    /// Adds a row; returns false (and adds nothing) for a bad label, a non-finite value or a full set.
    pub fn push(&mut self, name: &str, value: f64, unit: &str, context: &str) -> bool {
        if !label_ok(name)
            || !(unit.is_empty() || label_ok(unit))
            || !value.is_finite()
            || self.metrics.len() >= MAX_ROWS
        {
            return false;
        }
        self.metrics.push(MetricRow {
            name: name.into(),
            value,
            unit: unit.into(),
            context: clean_context(context),
        });
        true
    }

    /// Writes the set to a new file at `path` (refuses an existing file).
    pub fn write_new(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        let text = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        f.write_all(text.as_bytes())?;
        f.write_all(b"\n")
    }

    /// Writes to the file named by `NEXUS_BENCH_METRICS` when it is set; `Ok(false)` when it is not.
    pub fn write_from_env(&self) -> std::io::Result<bool> {
        match std::env::var_os(ENV_VAR) {
            Some(p) if !p.is_empty() => self.write_new(Path::new(&p)).map(|_| true),
            _ => Ok(false),
        }
    }
}

/// Standard rows for a `slice-run` report: per sweep wall time and read speed, totals, peak RAM and what the drive
/// safeguards did.
pub fn from_slice_run(rep: &crate::big_model::RunReport) -> BenchMetrics {
    let mut m = BenchMetrics::new("slice-run");
    let base = format!(
        "{} workers, {} slices, budget {} MiB",
        rep.workers,
        rep.planned_slices,
        rep.budget_bytes >> 20
    );
    let mut bytes = 0u64;
    for s in &rep.sweeps {
        let ctx = format!("{base}, sweep {}", s.sweep);
        m.push("wall_s", s.wall_s, "s", &ctx);
        m.push("read_gib_per_s", s.gib_per_s, "GiB/s", &ctx);
        bytes = bytes.saturating_add(s.bytes_loaded);
    }
    m.push("bytes_read", bytes as f64, "B", &base);
    m.push(
        "peak_ram_bytes",
        rep.process_private_peak as f64,
        "B",
        &base,
    );
    m.push(
        "determinism_mismatched",
        rep.determinism_mismatched as f64,
        "slices",
        &base,
    );
    // DRV-16: how many disagreeing ranges a quiet re-read showed were one-off wrong reads.
    if !rep.determinism_rechecks.is_empty() {
        let transient = rep
            .determinism_rechecks
            .iter()
            .filter(|r| r.verdict == "transient")
            .count();
        m.push("determinism_transient", transient as f64, "slices", &base);
    }
    if let Some(st) = &rep.storage {
        m.push("drive_cooldowns", f64::from(st.cooldowns), "", &base);
        m.push("drive_waited_ms", st.waited_ms, "ms", &base);
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_are_checked_and_capped() {
        let mut m = BenchMetrics::new("serve_bench");
        assert!(m.push("total_tokens_per_s", 12.5, "tok/s", "4 sessions\nFAKE LINE"));
        assert_eq!(m.metrics[0].context, "4 sessionsFAKE LINE");
        assert!(!m.push("bad name", 1.0, "", ""));
        assert!(!m.push("x", f64::NAN, "", ""));
        assert!(!m.push("x", 1.0, "<b>", ""));
        assert!(!m.push(&"a".repeat(49), 1.0, "", ""));
        for i in 0..600 {
            m.push("r", i as f64, "", "");
        }
        assert_eq!(m.metrics.len(), MAX_ROWS);
        assert_eq!(BenchMetrics::new("../x").harness, "harness");
    }

    #[test]
    fn written_once_and_never_overwritten() {
        let p =
            std::env::temp_dir().join(format!("nexus_bench_metrics_{}.json", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let mut m = BenchMetrics::new("cube_bench");
        m.push("wall_s", 3.25, "s", "pipeline");
        m.write_new(&p).unwrap();
        assert!(m.write_new(&p).is_err());
        let back: BenchMetrics =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(back, m);
        assert_eq!(back.schema, SCHEMA);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn slice_run_rows() {
        let rep: crate::big_model::RunReport = serde_json::from_value(serde_json::json!({
            "architecture": "deepseek2", "total_params": 1, "total_tensor_bytes": 2048, "shards": 1,
            "mem_at_start": {"total_phys": 1, "avail_phys": 1, "process_private": 0, "process_private_peak": 0},
            "budget_bytes": 1u64 << 30, "max_slice_bytes": 1024, "planned_slices": 2, "workers": 4,
            "peak_inflight_bytes": 0, "process_private_peak": 5000, "min_avail_phys": 0,
            "budget_never_exceeded": true,
            "sweeps": [
                {"sweep": 1, "slices_loaded": 2, "bytes_loaded": 2048, "wall_s": 2.0, "gib_per_s": 1.5,
                 "full_coverage": true, "non_finite_slices": 0},
                {"sweep": 2, "slices_loaded": 2, "bytes_loaded": 2048, "wall_s": 1.0, "gib_per_s": 3.0,
                 "full_coverage": true, "non_finite_slices": 0}
            ],
            "determinism_matched": 2, "determinism_mismatched": 0, "dynamic_events": [], "slices": []
        }))
        .unwrap();
        let m = from_slice_run(&rep);
        let get = |n: &str| {
            m.metrics
                .iter()
                .filter(|r| r.name == n)
                .map(|r| r.value)
                .collect::<Vec<_>>()
        };
        assert_eq!(get("read_gib_per_s"), vec![1.5, 3.0]);
        assert_eq!(get("bytes_read"), vec![4096.0]);
        assert_eq!(get("peak_ram_bytes"), vec![5000.0]);
        assert!(get("drive_cooldowns").is_empty());
        assert_eq!(m.harness, "slice-run");
    }
}
