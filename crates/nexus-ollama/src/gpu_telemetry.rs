// =============================================================================
// Security references in this file: CWE-78, CWE-88, CWE-426, CWE-400, NIST SC-5, CWE-20, CWE-200, CWE-22 (cited in the comments below).
//
// File: crates/nexus-ollama/src/gpu_telemetry.rs
// Purpose: DRV-14 (GPU source of the resource monitor) and DIAG-2 (GPU power
//          reading) of docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md.
//
//          Reads how busy the machine's GPUs are and, where the driver
//          exposes it, how much power they draw. It READS DRIVER COUNTERS
//          ONLY: it never creates a GPU device, context or queue and never
//          submits work, so it cannot stall the display (owner rule
//          2026-12-01, docs/security/gpu-safety-rules.md: "listing adapters is
//          fine, creating a device is GPU work"). It is still opt-in: nothing
//          here runs unless a caller asks for GPU readings.
//
// Sources (first that answers wins for each value):
//   - Linux amdgpu (and any DRM driver with the same files):
//     `/sys/class/drm/cardN/device/gpu_busy_percent` and
//     `/sys/class/drm/cardN/device/hwmon/hwmonM/power1_average` (or
//     `power1_input`), microwatts. World-readable on stock kernels.
//   - NVIDIA on Linux and Windows: `nvidia-smi --query-gpu=utilization.gpu,
//     power.draw --format=csv,noheader,nounits` from its fixed install path.
//   - Windows (any vendor): `typeperf` on the "GPU Engine" 3D utilisation
//     counters (the numbers Task Manager shows). Windows has no vendor-neutral
//     power counter, so power stays unknown there unless nvidia-smi answers.
//
// Inputs/Outputs: sysfs text and tool stdout in; a `GpuReading` out.
// Trust Boundaries: everything read is parsed defensively as untrusted text;
//                   bad or missing values become "unknown", never an error
//                   that stops a run.
// Security Controls:
//   - CWE-78 / CWE-88 / CWE-426: tools run by absolute path with fixed
//     arguments and no shell; nothing from a request reaches the command line.
//   - CWE-400 / NIST SC-5: every tool gets a 5 s deadline and is killed after
//     it; stdout is capped at 64 KiB; at most 16 DRM cards and 8 hwmon entries
//     are looked at; sysfs files are read with a 4 KiB cap.
//   - CWE-20: values are range-checked (busy 0..=100 %, power 0..=5000 W per
//     GPU); anything else is dropped.
//   - CWE-200: tool output can carry the host name (typeperf headers); only the
//     numbers are kept.
//   - GPU safety: no device creation, no submissions (see above).
// Dependencies: Rust standard library only.
// =============================================================================

use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Longest time a telemetry tool may run.
const TOOL_DEADLINE: Duration = Duration::from_secs(5);
/// Most tool output read.
const MAX_TOOL_OUT: u64 = 64 * 1024;
/// Most bytes read from one sysfs file.
const MAX_SYSFS: u64 = 4096;
/// Highest believable draw of one GPU, watts.
const MAX_WATTS_PER_GPU: f64 = 5000.0;

/// One reading of the machine's GPUs.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct GpuReading {
    /// Busiest GPU's utilisation share (0..=1); `None` when unknown.
    pub busy: Option<f64>,
    /// Total power drawn by all GPUs that report it, watts; `None` when unknown.
    pub power_w: Option<f64>,
    /// Where the numbers came from: `sysfs`, `nvidia-smi`, `typeperf`, or a `+`-joined mix; empty when none.
    pub source: String,
    /// GPUs that answered.
    pub gpus: u32,
}

impl GpuReading {
    fn merge(&mut self, other: GpuReading) {
        if self.busy.is_none() {
            self.busy = other.busy;
        }
        if self.power_w.is_none() {
            self.power_w = other.power_w;
        }
        if other.busy.is_some() || other.power_w.is_some() {
            if !self.source.is_empty() {
                self.source.push('+');
            }
            self.source.push_str(&other.source);
            self.gpus = self.gpus.max(other.gpus);
        }
    }

    fn complete(&self) -> bool {
        self.busy.is_some() && self.power_w.is_some()
    }
}

/// Reads all available sources once. Never fails; unknown values are `None`. May take up to a few seconds on
/// Windows (typeperf samples for about one second), so long-running callers read it on their own thread.
pub fn read() -> GpuReading {
    let mut r = GpuReading::default();
    r.merge(read_sysfs(Path::new("/sys/class/drm")));
    if !r.complete() {
        if let Some(smi) = nvidia_smi_path() {
            if let Some(out) = run_tool(
                smi,
                &[
                    "--query-gpu=utilization.gpu,power.draw",
                    "--format=csv,noheader,nounits",
                ],
            ) {
                r.merge(parse_nvidia_smi(&out));
            }
        }
    }
    if r.busy.is_none() {
        r.merge(read_typeperf());
    }
    r
}

fn read_small(p: &Path) -> Option<String> {
    let f = std::fs::File::open(p).ok()?;
    let mut s = String::new();
    f.take(MAX_SYSFS).read_to_string(&mut s).ok()?;
    Some(s)
}

/// DRM cards under `root` (normally `/sys/class/drm`): busiest `gpu_busy_percent` and summed hwmon power.
pub fn read_sysfs(root: &Path) -> GpuReading {
    let mut r = GpuReading {
        source: "sysfs".into(),
        ..Default::default()
    };
    let (mut busy, mut watts, mut gpus) = (None::<f64>, None::<f64>, 0u32);
    // SECURITY: fixed names card0..card15 only, no directory walking of untrusted entries (CWE-400, CWE-22).
    for n in 0..16 {
        let dev = root.join(format!("card{n}")).join("device");
        let mut seen = false;
        if let Some(b) =
            read_small(&dev.join("gpu_busy_percent")).and_then(|s| s.trim().parse::<f64>().ok())
        {
            if (0.0..=100.0).contains(&b) {
                busy = Some(busy.unwrap_or(0.0).max(b / 100.0));
                seen = true;
            }
        }
        for m in 0..8 {
            let hw = dev.join("hwmon").join(format!("hwmon{m}"));
            let uw = read_small(&hw.join("power1_average"))
                .or_else(|| read_small(&hw.join("power1_input")))
                .and_then(|s| s.trim().parse::<u64>().ok());
            if let Some(uw) = uw {
                let w = uw as f64 / 1e6;
                if (0.0..=MAX_WATTS_PER_GPU).contains(&w) {
                    watts = Some(watts.unwrap_or(0.0) + w);
                    seen = true;
                    break;
                }
            }
        }
        gpus += u32::from(seen);
    }
    r.busy = busy;
    r.power_w = watts;
    r.gpus = gpus;
    r
}

/// Parses `nvidia-smi` CSV lines `"<util>, <watts>"` (one per GPU; `[N/A]` allowed).
pub fn parse_nvidia_smi(out: &str) -> GpuReading {
    let mut r = GpuReading {
        source: "nvidia-smi".into(),
        ..Default::default()
    };
    for line in out.lines().take(64) {
        let mut it = line.split(',').map(str::trim);
        let (Some(u), Some(p)) = (it.next(), it.next()) else {
            continue;
        };
        let u = u.parse::<f64>().ok().filter(|v| (0.0..=100.0).contains(v));
        let p = p
            .parse::<f64>()
            .ok()
            .filter(|v| (0.0..=MAX_WATTS_PER_GPU).contains(v));
        if u.is_none() && p.is_none() {
            continue;
        }
        r.gpus += 1;
        if let Some(u) = u {
            r.busy = Some(r.busy.unwrap_or(0.0).max(u / 100.0));
        }
        if let Some(p) = p {
            r.power_w = Some(r.power_w.unwrap_or(0.0) + p);
        }
    }
    r
}

/// Parses `typeperf -sc 1` CSV: the first quoted data row after the header; the 3D engine utilisations of all
/// processes are summed (capped at 100 %), as Task Manager does per GPU. With several GPUs this is an upper
/// bound for the busiest one.
pub fn parse_typeperf(out: &str) -> GpuReading {
    let mut r = GpuReading {
        source: "typeperf".into(),
        ..Default::default()
    };
    let mut rows = out.lines().filter(|l| l.starts_with('"'));
    let _header = rows.next();
    let Some(data) = rows.next() else {
        return r;
    };
    let mut sum = 0.0;
    let mut any = false;
    // Column 0 is the time stamp; the rest are numbers (blank when an engine has no value).
    for cell in data.split(',').skip(1).take(4096) {
        let v = cell.trim().trim_matches('"');
        if let Ok(v) = v.parse::<f64>() {
            if v.is_finite() && v >= 0.0 {
                sum += v;
                any = true;
            }
        }
    }
    if any {
        r.busy = Some((sum / 100.0).clamp(0.0, 1.0));
        r.gpus = 1;
    }
    r
}

#[cfg(windows)]
fn read_typeperf() -> GpuReading {
    // SECURITY: fixed absolute path in System32, fixed counter, no shell (CWE-78, CWE-426).
    let exe = Path::new(r"C:\Windows\System32\typeperf.exe");
    if !exe.is_file() {
        return GpuReading::default();
    }
    run_tool(
        exe,
        &[
            r"\GPU Engine(*engtype_3D)\Utilization Percentage",
            "-sc",
            "1",
        ],
    )
    .map(|o| parse_typeperf(&o))
    .unwrap_or_default()
}

#[cfg(not(windows))]
fn read_typeperf() -> GpuReading {
    GpuReading::default()
}

fn nvidia_smi_path() -> Option<&'static Path> {
    // SECURITY: only the driver's own install locations, never PATH (CWE-426).
    #[cfg(windows)]
    const CANDIDATES: &[&str] = &[
        r"C:\Windows\System32\nvidia-smi.exe",
        r"C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe",
    ];
    #[cfg(not(windows))]
    const CANDIDATES: &[&str] = &["/usr/bin/nvidia-smi", "/usr/local/bin/nvidia-smi"];
    CANDIDATES.iter().map(Path::new).find(|p| p.is_file())
}

/// Runs `exe args` with no shell, a deadline and capped stdout; `None` on any failure or timeout.
fn run_tool(exe: &Path, args: &[&str]) -> Option<String> {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        // No console window flashes up on the person's screen.
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = cmd.spawn().ok()?;
    // Read on a helper thread so a chatty tool cannot block on a full pipe before the deadline.
    let mut so = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = (&mut so).take(MAX_TOOL_OUT).read_to_string(&mut s);
        // Drain the rest so the tool never blocks on a full pipe.
        let _ = std::io::copy(&mut so, &mut std::io::sink());
        s
    });
    // SECURITY: bounded wait; a hung tool is killed (CWE-400).
    let deadline = Instant::now() + TOOL_DEADLINE;
    let ok = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.success(),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    let out = reader.join().ok()?;
    ok.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-gpu-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn sysfs_takes_busiest_card_and_sums_power() {
        let root = tmp("sysfs");
        let c0 = root.join("card0/device");
        std::fs::create_dir_all(c0.join("hwmon/hwmon2")).unwrap();
        std::fs::write(c0.join("gpu_busy_percent"), "35\n").unwrap();
        std::fs::write(c0.join("hwmon/hwmon2/power1_average"), "45000000\n").unwrap();
        let c1 = root.join("card1/device");
        std::fs::create_dir_all(c1.join("hwmon/hwmon0")).unwrap();
        std::fs::write(c1.join("gpu_busy_percent"), "80").unwrap();
        std::fs::write(c1.join("hwmon/hwmon0/power1_input"), "100000000").unwrap();
        // A card with nonsense is ignored.
        let c2 = root.join("card2/device");
        std::fs::create_dir_all(c2.join("hwmon/hwmon0")).unwrap();
        std::fs::write(c2.join("gpu_busy_percent"), "250").unwrap();
        std::fs::write(c2.join("hwmon/hwmon0/power1_average"), "99999999999999").unwrap();
        let r = read_sysfs(&root);
        assert_eq!(r.busy, Some(0.8));
        assert_eq!(r.power_w, Some(145.0));
        assert_eq!(r.gpus, 2);
        let empty = read_sysfs(&root.join("missing"));
        assert_eq!((empty.busy, empty.power_w, empty.gpus), (None, None, 0));
    }

    #[test]
    fn nvidia_smi_lines_are_parsed_and_checked() {
        let r = parse_nvidia_smi("37, 85.42\n90, [N/A]\nbad line\n101, -5\n");
        assert_eq!(r.busy, Some(0.9));
        assert_eq!(r.power_w, Some(85.42));
        assert_eq!(r.gpus, 2);
        assert_eq!(parse_nvidia_smi("").busy, None);
    }

    #[test]
    fn typeperf_sums_engines_and_drops_the_header() {
        let out = "\r\n\"(PDH-CSV 4.0)\",\"\\\\HOST\\GPU Engine(pid_1_engtype_3D)\\Utilization Percentage\",\"x\"\r\n\
                   \"12/12/2026 12:00:00.000\",\"30.5\",\"12.0\",\" \"\r\nExiting, please wait...\r\n";
        let r = parse_typeperf(out);
        assert_eq!(r.busy, Some(0.425));
        assert!(
            !format!("{r:?}").contains("HOST"),
            "host name is never kept"
        );
        let over = parse_typeperf("\"h\",\"a\",\"b\"\n\"t\",\"90\",\"80\"\n");
        assert_eq!(over.busy, Some(1.0));
        assert_eq!(parse_typeperf("no rows").busy, None);
    }

    #[test]
    fn merge_keeps_first_values_and_records_sources() {
        let mut r = GpuReading::default();
        r.merge(GpuReading {
            busy: Some(0.5),
            source: "sysfs".into(),
            gpus: 1,
            ..Default::default()
        });
        r.merge(GpuReading {
            busy: Some(0.9),
            power_w: Some(10.0),
            source: "nvidia-smi".into(),
            gpus: 1,
        });
        assert_eq!((r.busy, r.power_w), (Some(0.5), Some(10.0)));
        assert_eq!(r.source, "sysfs+nvidia-smi");
        r.merge(GpuReading {
            source: "typeperf".into(),
            ..Default::default()
        });
        assert_eq!(
            r.source, "sysfs+nvidia-smi",
            "a source that gave nothing is not listed"
        );
    }

    #[test]
    fn read_never_panics_here() {
        let _ = read();
    }
}
