// =============================================================================
// File: crates/nexus-runtime/src/production_limits.rs
// Purpose: Production job limits (`UNX-RUN-33`, P9): disk for checkpoints,
//          memory, GPU memory, wall time, device temperature and dataset
//          decompression. Each limit stops a running job, and the stop
//          cause is reported to the desktop.
// Inputs:  A `CapSample` of a running job's resource usage (from
//          `UNX-RUN-27`), an optional dataset decompression sample, and the
//          `ProductionCaps` the job runs under.
// Outputs: A `LimitStop` naming the limit crossed, its cause, the sampled
//          value and the cap - what the desktop is told - and a
//          `limits_report` summarising the policy and the stops.
// Trust boundary: The sample is sampled by the supervisor; the limits are
//          enforced before the job can continue. The stop cause is a fixed,
//          path-free string.
// Security controls:
//   - UNX-SR-24 / UNX-SR-17: the caps bound disk, memory, GPU memory, wall
//     time and device temperature; a crossed cap stops the job and the stop
//     is logged with its cause.
//   - UNX-SR-21 / CWE-400: the dataset decompression bound caps the inflated
//     size, so a decompression bomb cannot exhaust memory or disk.
//   - UNX-RUN-25: the memory limit is checked against the memory arbiter's
//     reserved bytes for the device.
//   - CWE-770: the limits are bounded; a caller cannot ask for an unbounded
//     job (the caps themselves are validated in `UNX-RUN-27`).
// Dependencies: `serde`, `std::path`, the job registry (`UNX-RUN-20`), the
//          production caps (`UNX-RUN-27`) and the memory arbiter
//          (`UNX-RUN-25`).
// =============================================================================

//! Production job limits: each limit stops a job, and the desktop is told
//! why.

use serde::{Deserialize, Serialize};

use crate::jobs::{JobRecord, JobRegistry};
use crate::memory_arbiter::MemoryArbiter;
use crate::production_job::{CapSample, ProductionCaps};

/// The production limits a job runs under (`UNX-RUN-33`): the resource
/// caps of `UNX-RUN-27` plus the dataset decompression bound.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProductionLimits {
    /// The resource caps (disk, memory, GPU memory, wall time, temperature).
    pub caps: ProductionCaps,
    /// The maximum inflated bytes a dataset decompression may produce
    /// (`UNX-SR-21`, `CWE-400`).
    pub decompression_cap_bytes: u64,
}

impl Default for ProductionLimits {
    fn default() -> Self {
        Self {
            caps: ProductionCaps::default(),
            decompression_cap_bytes: default_decompression_cap_bytes(),
        }
    }
}

fn default_decompression_cap_bytes() -> u64 {
    512 * 1024 * 1024
}

impl ProductionLimits {
    /// Validates the limits: the decompression bound must be a positive,
    /// bounded value (`CWE-770`). The resource caps are validated by
    /// `UNX-RUN-27`.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.decompression_cap_bytes == 0
            || self.decompression_cap_bytes > 64 * 1024 * 1024 * 1024
        {
            return Err("decompression cap must be 1..=64 GiB");
        }
        self.caps.validate()
    }
}

/// The kind of limit that stopped a job (`UNX-RUN-33`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LimitKind {
    /// Disk for checkpoints.
    Disk,
    /// Resident memory.
    Memory,
    /// GPU memory.
    GpuMemory,
    /// Wall time.
    WallTime,
    /// Device temperature.
    GpuTemperature,
    /// Dataset decompression.
    Decompression,
}

impl LimitKind {
    /// The stable string the report uses.
    pub fn as_str(self) -> &'static str {
        match self {
            LimitKind::Disk => "disk",
            LimitKind::Memory => "memory",
            LimitKind::GpuMemory => "gpu-memory",
            LimitKind::WallTime => "wall-time",
            LimitKind::GpuTemperature => "gpu-temperature",
            LimitKind::Decompression => "decompression",
        }
    }

    /// The fixed, path-free stop cause (`UNX-SR-17`).
    pub fn cause(self) -> &'static str {
        match self {
            LimitKind::Disk => "disk-cap-exceeded",
            LimitKind::Memory => "memory-cap-exceeded",
            LimitKind::GpuMemory => "gpu-memory-cap-exceeded",
            LimitKind::WallTime => "wall-time-cap-exceeded",
            LimitKind::GpuTemperature => "gpu-temp-cap-exceeded",
            LimitKind::Decompression => "decompression-cap-exceeded",
        }
    }
}

/// The record of a limit that stopped a job (`UNX-RUN-33`): what the
/// desktop is told. The cause is fixed and path-free.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LimitStop {
    pub job_id: String,
    pub limit: String,
    pub cause: String,
    pub sampled: f64,
    pub cap: f64,
    pub unit: String,
}

impl LimitStop {
    fn new(job_id: &str, kind: LimitKind, sampled: f64, cap: f64, unit: &str) -> Self {
        Self {
            job_id: job_id.to_string(),
            limit: kind.as_str().to_string(),
            cause: kind.cause().to_string(),
            sampled,
            cap,
            unit: unit.to_string(),
        }
    }
}

/// A dataset decompression sample (`UNX-SR-21`): the compressed and the
/// inflated byte counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompressionSample {
    pub compressed_bytes: u64,
    pub inflated_bytes: u64,
}

/// True when a decompression sample exceeds its cap, with the fixed cause
/// (`UNX-SR-21`, `CWE-400`).
pub fn decompression_exceeded(
    sample: &DecompressionSample,
    cap_bytes: u64,
) -> Option<&'static str> {
    if sample.inflated_bytes > cap_bytes {
        Some(LimitKind::Decompression.cause())
    } else {
        None
    }
}

/// Evaluates a running job's sample against its limits and returns the
/// **first** limit that stops it, with the cause and the numbers
/// (`UNX-RUN-33`). The resource limits are checked in the order disk,
/// memory, GPU memory, temperature, wall time, then dataset decompression.
/// Returns `None` while every limit holds.
pub fn first_limit_stop(
    job_id: &str,
    sample: &CapSample,
    caps: &ProductionCaps,
    decompression: Option<&DecompressionSample>,
    decompression_cap_bytes: u64,
) -> Option<LimitStop> {
    if sample.disk_mb > caps.disk_mb {
        return Some(LimitStop::new(
            job_id,
            LimitKind::Disk,
            sample.disk_mb as f64,
            caps.disk_mb as f64,
            "MiB",
        ));
    }
    if sample.memory_mb > caps.memory_mb {
        return Some(LimitStop::new(
            job_id,
            LimitKind::Memory,
            sample.memory_mb as f64,
            caps.memory_mb as f64,
            "MiB",
        ));
    }
    if caps.gpu_memory_mb > 0 && sample.gpu_memory_mb > caps.gpu_memory_mb {
        return Some(LimitStop::new(
            job_id,
            LimitKind::GpuMemory,
            sample.gpu_memory_mb as f64,
            caps.gpu_memory_mb as f64,
            "MiB",
        ));
    }
    if caps.gpu_temp_c > 0 && sample.gpu_temp_c > caps.gpu_temp_c {
        return Some(LimitStop::new(
            job_id,
            LimitKind::GpuTemperature,
            sample.gpu_temp_c as f64,
            caps.gpu_temp_c as f64,
            "C",
        ));
    }
    if sample.wall_secs_elapsed > caps.wall_secs {
        return Some(LimitStop::new(
            job_id,
            LimitKind::WallTime,
            sample.wall_secs_elapsed as f64,
            caps.wall_secs as f64,
            "s",
        ));
    }
    if let Some(d) = decompression {
        if d.inflated_bytes > decompression_cap_bytes {
            return Some(LimitStop::new(
                job_id,
                LimitKind::Decompression,
                d.inflated_bytes as f64,
                decompression_cap_bytes as f64,
                "bytes",
            ));
        }
    }
    None
}

/// Checks the memory limit against the memory arbiter's reserved bytes for
/// a device (`UNX-RUN-25`): a reservation above the cap stops the job.
/// Returns the stop with the cause, or `None` while the reservation holds.
pub fn memory_limit_stop(
    job_id: &str,
    arbiter: &MemoryArbiter,
    device: &str,
    cap_mb: u64,
) -> Option<LimitStop> {
    let cap_bytes = cap_mb.saturating_mul(1024).saturating_mul(1024);
    let reserved = arbiter.reserved_bytes(device);
    if reserved > cap_bytes {
        Some(LimitStop::new(
            job_id,
            LimitKind::Memory,
            reserved as f64,
            cap_bytes as f64,
            "bytes",
        ))
    } else {
        None
    }
}

/// Stops a job for a limit (`UNX-RUN-33`): the job is finished with the
/// limit's fixed cause, so the desktop is told why. Returns the stopped
/// record.
pub fn stop_job_for_limit(
    registry: &JobRegistry,
    stop: &LimitStop,
) -> Result<JobRecord, &'static str> {
    registry.finish_failed(&stop.job_id, &stop.cause)
}

/// The report the desktop reads (`UNX-RUN-33`): the limits a job runs
/// under and the stops it has taken, each with its cause.
pub fn limits_report(limits: &ProductionLimits, stops: &[LimitStop]) -> serde_json::Value {
    serde_json::json!({
        "disk_mb": limits.caps.disk_mb,
        "memory_mb": limits.caps.memory_mb,
        "gpu_memory_mb": limits.caps.gpu_memory_mb,
        "wall_secs": limits.caps.wall_secs,
        "gpu_temp_c": limits.caps.gpu_temp_c,
        "decompression_cap_bytes": limits.decompression_cap_bytes,
        "stops": stops,
    })
}

// =============================================================================
// Tests (`UNX-RUN-33`: the production job limits)
// =============================================================================

#[cfg(test)]
mod run33_tests {
    use super::*;
    use crate::jobs::{JobKind, JobRegistry, JobSpec, JobState};

    fn sample(disk_mb: u64, memory_mb: u64, gpu_mb: u64, temp_c: u32, wall: u64) -> CapSample {
        CapSample {
            disk_mb,
            memory_mb,
            gpu_memory_mb: gpu_mb,
            gpu_temp_c: temp_c,
            wall_secs_elapsed: wall,
        }
    }

    fn within_limits() -> CapSample {
        sample(100, 100, 100, 60, 10)
    }

    #[test]
    fn each_resource_limit_stops_a_job_with_its_cause() {
        let caps = ProductionCaps::default();
        let job = "job_limits";
        // Within limits: no stop.
        assert!(first_limit_stop(
            job,
            &within_limits(),
            &caps,
            None,
            default_decompression_cap_bytes()
        )
        .is_none());
        // Disk.
        let stop = first_limit_stop(
            job,
            &sample(9_000_000, 100, 100, 60, 10),
            &caps,
            None,
            default_decompression_cap_bytes(),
        )
        .unwrap();
        assert_eq!(stop.limit, "disk");
        assert_eq!(stop.cause, "disk-cap-exceeded");
        // Memory.
        let stop = first_limit_stop(
            job,
            &sample(100, 9_000_000, 100, 60, 10),
            &caps,
            None,
            default_decompression_cap_bytes(),
        )
        .unwrap();
        assert_eq!(stop.limit, "memory");
        assert_eq!(stop.cause, "memory-cap-exceeded");
        // GPU memory.
        let stop = first_limit_stop(
            job,
            &sample(100, 100, 9_000_000, 60, 10),
            &caps,
            None,
            default_decompression_cap_bytes(),
        )
        .unwrap();
        assert_eq!(stop.limit, "gpu-memory");
        assert_eq!(stop.cause, "gpu-memory-cap-exceeded");
        // Temperature.
        let stop = first_limit_stop(
            job,
            &sample(100, 100, 100, 120, 10),
            &caps,
            None,
            default_decompression_cap_bytes(),
        )
        .unwrap();
        assert_eq!(stop.limit, "gpu-temperature");
        assert_eq!(stop.cause, "gpu-temp-cap-exceeded");
        // Wall time.
        let stop = first_limit_stop(
            job,
            &sample(100, 100, 100, 60, 9_000_000),
            &caps,
            None,
            default_decompression_cap_bytes(),
        )
        .unwrap();
        assert_eq!(stop.limit, "wall-time");
        assert_eq!(stop.cause, "wall-time-cap-exceeded");
        // The stop carries the numbers the desktop is told.
        assert_eq!(stop.sampled, 9_000_000.0);
        assert_eq!(stop.cap, 3600.0);
        assert_eq!(stop.unit, "s");
    }

    #[test]
    fn the_decompression_limit_stops_a_job() {
        let caps = ProductionCaps::default();
        let job = "job_decomp";
        // Within the decompression bound: no stop.
        let ok = DecompressionSample {
            compressed_bytes: 1024,
            inflated_bytes: 1024,
        };
        assert!(first_limit_stop(
            job,
            &within_limits(),
            &caps,
            Some(&ok),
            default_decompression_cap_bytes()
        )
        .is_none());
        // A decompression bomb: the inflated size crosses the cap.
        let bomb = DecompressionSample {
            compressed_bytes: 1024,
            inflated_bytes: 4 * 1024 * 1024 * 1024,
        };
        assert_eq!(
            decompression_exceeded(&bomb, default_decompression_cap_bytes()),
            Some("decompression-cap-exceeded")
        );
        let stop = first_limit_stop(
            job,
            &within_limits(),
            &caps,
            Some(&bomb),
            default_decompression_cap_bytes(),
        )
        .unwrap();
        assert_eq!(stop.limit, "decompression");
        assert_eq!(stop.cause, "decompression-cap-exceeded");
    }

    #[test]
    fn the_memory_limit_is_checked_against_the_arbiter() {
        let mut arbiter = MemoryArbiter::new();
        arbiter.set_budget("cpu", 16 * 1024 * 1024 * 1024).unwrap();
        // Below the cap: no stop.
        assert!(memory_limit_stop("job_mem", &arbiter, "cpu", 8192).is_none());
        // A reservation above the cap stops the job.
        arbiter
            .reserve(
                "big",
                "cpu",
                12 * 1024 * 1024 * 1024,
                false,
                crate::memory_arbiter::ArbiterPolicy::Lru,
            )
            .unwrap();
        let stop = memory_limit_stop("job_mem", &arbiter, "cpu", 8192).unwrap();
        assert_eq!(stop.limit, "memory");
        assert_eq!(stop.cause, "memory-cap-exceeded");
    }

    #[test]
    fn stopping_a_job_records_the_cause_for_the_desktop() {
        let registry = JobRegistry::new(None);
        let dir = std::env::temp_dir().join(format!("nexus_run33_stop_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let record = registry
            .create(
                JobKind::FineTune,
                "a production job",
                JobSpec::Production(crate::production_job::ProductionJobSpec {
                    job_kind: crate::production_job::ProductionJobKind::FineTune,
                    tool: crate::production::ProductionToolRef {
                        id: "trl".into(),
                        version: "0.15.0".into(),
                        spdx_license: "Apache-2.0".into(),
                        connection_mode: "user-installed-isolated".into(),
                    },
                    recipe_blob_sha256: "a".repeat(64),
                    input_digests: vec!["b".repeat(64)],
                    output_name: "out".into(),
                    resume_from: None,
                    caps: ProductionCaps::default(),
                    device: "cpu".into(),
                    native: None,
                }),
            )
            .unwrap();
        let stop = LimitStop::new(&record.id, LimitKind::Disk, 9_000_000.0, 4096.0, "MiB");
        let stopped = stop_job_for_limit(&registry, &stop).unwrap();
        assert_eq!(stopped.state, JobState::Failed);
        assert_eq!(stopped.error.as_deref(), Some("disk-cap-exceeded"));
        // The report the desktop reads names the stop and its cause.
        let report = limits_report(&ProductionLimits::default(), std::slice::from_ref(&stop));
        assert_eq!(report["stops"][0]["cause"], "disk-cap-exceeded");
        assert_eq!(report["stops"][0]["limit"], "disk");
        assert_eq!(
            report["decompression_cap_bytes"],
            (512 * 1024 * 1024) as u64
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_limits_are_bounded() {
        let limits = ProductionLimits::default();
        assert!(limits.validate().is_ok());
        let bad = ProductionLimits {
            caps: ProductionCaps::default(),
            decompression_cap_bytes: 0,
        };
        assert_eq!(
            bad.validate().unwrap_err(),
            "decompression cap must be 1..=64 GiB"
        );
    }
}
