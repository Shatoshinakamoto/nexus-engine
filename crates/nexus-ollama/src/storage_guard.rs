// =============================================================================
// Security references in this file: CWE-400, NIST SC-5, CWE-190, CWE-20, ASVS V5.1, CWE-22, NIST AC-6, NIST SI-17 (cited in the comments below).
//
// File: crates/nexus-ollama/src/storage_guard.rs
// Purpose: Drive safeguards for sliced model loading (DRV-1..DRV-4 of
//          docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md, 2026-12-02).
//
//          Models larger than RAM are read from disk again and again: every
//          sweep of `big_model::run_slices`, and every token of a memory-mapped
//          671B model. The 2026-11-29..12-01 runs on the owner's PC measured
//          what that does to a drive: read speed far below the drive's rating,
//          speed falling within a run and between days, a collapse to about
//          0.07 GiB/s after heavy writes, and one silently flipped bit in a
//          model file. This module gives the explicit read paths four
//          switchable protections:
//
//          1. Read-rate cap (token bucket): sustained reads never exceed a set
//             MiB/s, so a long run leaves the drive cooler and leaves room for
//             the rest of the computer (DRV-1).
//          2. Slowdown cool-down: aggregate read throughput is measured in
//             windows; when it falls under a fraction of the median of the
//             first windows (the usual sign of an NVMe drive throttling for
//             heat, or an HDD thrashing), reads pause for a short, bounded
//             cool-down (DRV-2).
//          3. Read-volume budget: bytes read are counted and a warning event is
//             recorded once a run passes the budget, the number HDD workload
//             ratings are given in (DRV-3).
//          4. Rotational-drive awareness: the drive type is read from the
//             system (Linux, Windows and macOS, see `drive_kind`); on an HDD
//             the caller can drop to one ordered reader so the heads do not
//             seek between competing slices (DRV-4).
//
// Inputs/Outputs: byte counts and durations from the caller's reads in; wait
//                 durations to apply and a JSON-serialisable report out.
// Trust Boundaries: none crossed; the configuration comes from the runtime's
//                   safeguard registry or the CLI, and is range-checked here.
// Security Controls:
//   - CWE-400 / NIST SC-5, SC-6: bounded waits (every single wait is capped,
//     the caller sleeps in short steps and checks its stop flag), bounded event
//     list, bounded cool-down count; no allocation proportional to input.
//   - CWE-190: saturating and checked arithmetic on byte counters.
//   - CWE-20 / ASVS V5.1: every configuration value is range-checked by
//     `StorageGuardConfig::validate` before use (fail closed on bad values).
//   - Fail-safe direction: a poisoned lock or an unreadable sysfs entry turns a
//     safeguard into a no-op for that call, never into a crash or a hang.
// Dependencies: serde, and `windows-sys` on Windows (both already in
//               Cargo.lock).
// =============================================================================

use crate::error::{fmt_err, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Smallest and largest accepted read-rate cap (1 MiB/s .. 64 GiB/s).
pub const MIN_RATE: u64 = 1 << 20;
pub const MAX_RATE: u64 = 64 << 30;
/// Longest single wait the guard ever asks for (CWE-400: no unbounded stall).
pub const MAX_SINGLE_WAIT: Duration = Duration::from_secs(30);
/// A throughput window closes after this much time with at least `WINDOW_MIN_BYTES` read.
const WINDOW: Duration = Duration::from_secs(2);
const WINDOW_MIN_BYTES: u64 = 64 << 20;
/// The median of the first this-many windows (about 30 s) is the baseline. A median, not the best window:
/// the 2026-12-05 PC run showed that a model partly still in the page cache makes the first windows several
/// times faster than the drive, and a best-of baseline then marks most of the run as slow.
const BASELINE_WINDOWS: u32 = 15;
/// Consecutive slow windows before a cool-down starts (one slow window is noise).
const SLOW_WINDOWS_TO_ACT: u32 = 2;
/// Cool-downs per run before the guard only reports (a drive that stays slow is not helped by more pauses).
const MAX_COOLDOWNS: u32 = 20;
const MAX_EVENTS: usize = 256;

/// Settings of the drive safeguards for one run. `Default` is everything off.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct StorageGuardConfig {
    /// DRV-1: cap on sustained read bytes per second; `None` = no cap.
    #[serde(default)]
    pub read_rate_cap: Option<u64>,
    /// DRV-2: pause reads when throughput falls under `slowdown_fraction` of the baseline.
    #[serde(default)]
    pub slowdown_cooldown: bool,
    /// DRV-2: fraction of the baseline that counts as slow (0.1..=0.9; default 0.5 when 0).
    #[serde(default)]
    pub slowdown_fraction: f64,
    /// DRV-2: length of one cool-down in milliseconds (100..=30000; default 3000 when 0).
    #[serde(default)]
    pub cooldown_ms: u64,
    /// DRV-3: record a warning once this many bytes were read in the run; `None` = no budget.
    #[serde(default)]
    pub read_volume_warn: Option<u64>,
    /// DRV-4: when the model's drive is rotational, the caller should use one ordered reader.
    #[serde(default)]
    pub hdd_single_reader: bool,
    /// DRV-13: automatic throttle for long constant reads (see `auto_throttle.rs`); off unless `enabled`.
    #[serde(default)]
    pub auto_throttle: crate::auto_throttle::AutoThrottleConfig,
    /// DRV-14: short bounded pauses while the machine's free RAM stays low or its CPU stays pegged (off by default).
    #[serde(default)]
    pub resource: crate::resource_monitor::ResourceGuardConfig,
    /// DRV-8: read the drive temperature during the run and pause while it is too hot (off by default; needs
    /// [`StorageGuard::watch_drive`] with the model path to take effect).
    #[serde(default)]
    pub drive_health: crate::drive_health::DriveHealthConfig,
}

impl StorageGuardConfig {
    /// Range-checks every value; an out-of-range value is an error, never silently clamped (CWE-20).
    pub fn validate(&self) -> Result<()> {
        if let Some(r) = self.read_rate_cap {
            if !(MIN_RATE..=MAX_RATE).contains(&r) {
                return fmt_err(format!(
                    "read_rate_cap must be {MIN_RATE}..={MAX_RATE} bytes/s"
                ));
            }
        }
        if self.slowdown_fraction != 0.0 && !(0.1..=0.9).contains(&self.slowdown_fraction) {
            return fmt_err("slowdown_fraction must be 0.1..=0.9");
        }
        if self.cooldown_ms != 0 && !(100..=30_000).contains(&self.cooldown_ms) {
            return fmt_err("cooldown_ms must be 100..=30000");
        }
        if self.read_volume_warn == Some(0) {
            return fmt_err("read_volume_warn must be above 0");
        }
        self.auto_throttle.validate()?;
        self.drive_health
            .validate()
            .map_err(crate::error::Error::Format)?;
        self.resource.validate()
    }

    /// True when at least one safeguard is on.
    pub fn any_on(&self) -> bool {
        self.read_rate_cap.is_some()
            || self.slowdown_cooldown
            || self.read_volume_warn.is_some()
            || self.hdd_single_reader
            || self.auto_throttle.enabled
            || self.resource.enabled
            || self.resource.gpu
            || self.drive_health.enabled
    }

    fn fraction(&self) -> f64 {
        if self.slowdown_fraction == 0.0 {
            0.5
        } else {
            self.slowdown_fraction
        }
    }

    fn cooldown(&self) -> Duration {
        Duration::from_millis(if self.cooldown_ms == 0 {
            3000
        } else {
            self.cooldown_ms
        })
    }
}

/// Kind of drive a file lives on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriveKind {
    /// Solid state (NVMe, SATA SSD): no seek cost; heat and write volume matter.
    SolidState,
    /// Spinning disk: seeks are expensive and workload ratings count reads.
    Rotational,
    /// Could not be read on this OS or for this path.
    Unknown,
}

/// Reads the drive kind for `path`.
///
/// - Linux: `/sys/dev/block/<major>:<minor>/[..]/queue/rotational`.
/// - Windows (DRV-4b): the volume that holds `path` is asked for its seek penalty
///   (`IOCTL_STORAGE_QUERY_PROPERTY`, `StorageDeviceSeekPenaltyProperty`); a penalty means a spinning disk.
/// - macOS (DRV-4b, 2026-12-07): finds the volume's mount point by walking up while the device id stays the same,
///   then runs `/usr/sbin/diskutil info -plist <mount point>` (absolute program path, no shell, 5 s limit, output
///   capped at 1 MiB) and reads its `SolidState` key.
/// - Other systems return `Unknown`.
///
/// Security: Linux reads only fixed sysfs paths built from two integers (no path from input, CWE-22).
/// Windows opens only `\\.\<letter>:` built from the volume root that the OS returns for the path, with no
/// read or write access (a metadata query only), so no file or device data is read (least privilege, NIST AC-6).
/// Any failure gives `Unknown`, which leaves the caller's settings unchanged (fail-safe, NIST SI-17).
pub fn drive_kind(path: &Path) -> DriveKind {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(meta) = std::fs::metadata(path) else {
            return DriveKind::Unknown;
        };
        let dev = meta.dev();
        // glibc's major/minor encoding of a 64-bit dev_t.
        let major = ((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0x0000_0fff);
        let minor = ((dev >> 12) & 0xffff_ff00) | (dev & 0x0000_00ff);
        let base = format!("/sys/dev/block/{major}:{minor}");
        // A partition has no queue/ of its own; its parent device does.
        for candidate in [
            format!("{base}/queue/rotational"),
            format!("{base}/../queue/rotational"),
        ] {
            if let Ok(text) = std::fs::read_to_string(&candidate) {
                return match text.trim() {
                    "1" => DriveKind::Rotational,
                    "0" => DriveKind::SolidState,
                    _ => DriveKind::Unknown,
                };
            }
        }
        DriveKind::Unknown
    }
    #[cfg(windows)]
    {
        windows_drive::kind(path)
    }
    #[cfg(target_os = "macos")]
    {
        macos_drive::kind(path)
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = path;
        DriveKind::Unknown
    }
}

/// Reads `SolidState` from `diskutil info -plist` output (macOS, DRV-4b). Anything else, or both or neither of
/// `<true/>` / `<false/>` after the key, gives `Unknown` (allow-list parse of untrusted tool output, CWE-20).
#[cfg_attr(not(any(test, target_os = "macos")), allow(dead_code))]
fn parse_diskutil_solid_state(plist: &str) -> DriveKind {
    let Some(i) = plist.find("<key>SolidState</key>") else {
        return DriveKind::Unknown;
    };
    let rest = plist[i + "<key>SolidState</key>".len()..].trim_start();
    if rest.starts_with("<true/>") {
        DriveKind::SolidState
    } else if rest.starts_with("<false/>") {
        DriveKind::Rotational
    } else {
        DriveKind::Unknown
    }
}

/// macOS drive-type detection (DRV-4b) through `diskutil`.
#[cfg(target_os = "macos")]
mod macos_drive {
    use super::{parse_diskutil_solid_state, DriveKind};
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// Longest `diskutil` answer read (CWE-400).
    const MAX_OUT: u64 = 1 << 20;

    /// The mount point of the volume holding `path`: the highest ancestor on the same device.
    fn mount_point(path: &Path) -> Option<PathBuf> {
        let canon = std::fs::canonicalize(path).ok()?;
        let dev = std::fs::metadata(&canon).ok()?.dev();
        let mut best = canon.clone();
        for a in canon.ancestors().skip(1) {
            match std::fs::metadata(a) {
                Ok(m) if m.dev() == dev => best = a.to_path_buf(),
                _ => break,
            }
        }
        Some(best)
    }

    pub(super) fn kind(path: &Path) -> DriveKind {
        let Some(mp) = mount_point(path) else {
            return DriveKind::Unknown;
        };
        // SECURITY: a canonical absolute path always starts with '/', so it can never be read as an option; the
        // program path is absolute and no shell is involved (CWE-78, CWE-88, CWE-426).
        if !mp.is_absolute() {
            return DriveKind::Unknown;
        }
        let Ok(mut child) = Command::new("/usr/sbin/diskutil")
            .arg("info")
            .arg("-plist")
            .arg(&mp)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return DriveKind::Unknown;
        };
        // SECURITY: bounded wait; a hung tool is killed, never waited on forever (CWE-400).
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return DriveKind::Unknown;
                }
            }
        }
        let mut out = String::new();
        if let Some(so) = child.stdout.take() {
            let _ = so.take(MAX_OUT).read_to_string(&mut out);
        }
        parse_diskutil_solid_state(&out)
    }
}

/// Windows drive-type detection (DRV-4b) through the storage seek-penalty property.
#[cfg(windows)]
mod windows_drive {
    use super::DriveKind;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetVolumePathNameW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageDeviceSeekPenaltyProperty, DEVICE_SEEK_PENALTY_DESCRIPTOR,
        IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_PROPERTY_QUERY,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    /// Longest volume root we accept back from the OS, in UTF-16 units (bounded buffer, CWE-120).
    const VOLUME_BUF: usize = 260;

    /// Closes a handle when dropped, so every return path releases it (CWE-772).
    struct Handle(windows_sys::Win32::Foundation::HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle came from a successful CreateFileW and is closed exactly once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    /// Returns the drive kind of the volume holding `path`, or `Unknown` on any failure.
    pub(super) fn kind(path: &Path) -> DriveKind {
        let Some(letter) = volume_letter(path) else {
            return DriveKind::Unknown;
        };
        // SECURITY: the device name is built only from one ASCII letter the OS returned (CWE-22, CWE-73).
        let device: Vec<u16> = format!("\\\\.\\{letter}:")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SECURITY: desired access 0 = no read or write of device data; only the property query below
        // (least privilege, NIST AC-6). Sharing read and write so nothing else on the drive is blocked.
        // SAFETY: `device` is a NUL-terminated UTF-16 string that outlives the call.
        let raw = unsafe {
            CreateFileW(
                device.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return DriveKind::Unknown;
        }
        let handle = Handle(raw);
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceSeekPenaltyProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        // SAFETY: plain C struct; all-zero is a valid value and the OS fills it in.
        let mut out: DEVICE_SEEK_PENALTY_DESCRIPTOR = unsafe { std::mem::zeroed() };
        let mut returned: u32 = 0;
        // SECURITY: fixed-size input and output buffers whose sizes are passed to the OS (CWE-120).
        // SAFETY: both pointers are valid for the sizes given; the call is synchronous (no OVERLAPPED).
        let ok = unsafe {
            DeviceIoControl(
                handle.0,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &query as *const STORAGE_PROPERTY_QUERY as *const core::ffi::c_void,
                std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                &mut out as *mut DEVICE_SEEK_PENALTY_DESCRIPTOR as *mut core::ffi::c_void,
                std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        // A short answer is not trusted (fail-safe to Unknown).
        if ok == 0 || (returned as usize) < std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() {
            return DriveKind::Unknown;
        }
        if out.IncursSeekPenalty {
            DriveKind::Rotational
        } else {
            DriveKind::SolidState
        }
    }

    /// The drive letter of the volume that holds `path` (`A:\models\x.gguf` -> `'A'`).
    /// Mount folders, UNC shares and volume GUID paths give `None`: they are reported as `Unknown`.
    fn volume_letter(path: &Path) -> Option<char> {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut buf = [0u16; VOLUME_BUF];
        // SAFETY: `wide` is NUL-terminated; `buf` is valid for VOLUME_BUF units, which is the length passed.
        let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), buf.as_mut_ptr(), VOLUME_BUF as u32) };
        if ok == 0 {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(VOLUME_BUF);
        let root = String::from_utf16(&buf[..len]).ok()?;
        volume_root_letter(&root)
    }

    /// Accepts only a plain drive root such as `A:\` (allow-list, CWE-20).
    pub(super) fn volume_root_letter(root: &str) -> Option<char> {
        let b = root.as_bytes();
        (b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\')
            .then(|| (b[0] as char).to_ascii_uppercase())
    }
}

/// One thing the guard did or noticed, for the run report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StorageEvent {
    pub at_ms: f64,
    /// `rate-wait`, `slowdown`, `cooldown`, `slowdown-persistent`, `volume-warning`, `hdd-single-reader`.
    pub kind: String,
    pub detail: String,
}

/// What the guard measured and did in one run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StorageReport {
    pub config: StorageGuardConfig,
    pub drive_kind: DriveKind,
    pub bytes_read: u64,
    /// Median of the first windows (up to `BASELINE_WINDOWS`), bytes per second (0 when no window closed).
    pub baseline_bytes_per_s: f64,
    /// Slowest window seen after the baseline was set, bytes per second (0 when none).
    pub slowest_bytes_per_s: f64,
    pub windows: u32,
    pub slow_windows: u32,
    pub cooldowns: u32,
    /// Time spent in waits the guard asked for (rate cap and cool-downs), milliseconds.
    pub waited_ms: f64,
    pub volume_warning: bool,
    pub events: Vec<StorageEvent>,
    /// What the automatic throttle learned and did, with its usage timeline (absent when it was off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throttle: Option<crate::auto_throttle::ThrottleReport>,
    /// DRV-14: what the resource guard measured and did (absent when off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<crate::resource_monitor::ResourceReport>,
    /// DRV-8: drive temperature readings and heat pauses, when that switch was on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_health: Option<crate::drive_health::DriveHealthReport>,
}

#[derive(Debug)]
struct State {
    started: Instant,
    tokens: f64,
    last_refill: Instant,
    window_start: Instant,
    window_bytes: u64,
    window_paused: Duration,
    windows: u32,
    baseline: f64,
    early: Vec<f64>,
    slowest: f64,
    slow_in_a_row: u32,
    slow_windows: u32,
    cooldowns: u32,
    pending_cooldown: bool,
    persistent_noted: bool,
    bytes_read: u64,
    waited: Duration,
    volume_warned: bool,
    events: Vec<StorageEvent>,
    throttle: Option<crate::auto_throttle::AutoThrottle>,
    throttle_bucket: crate::auto_throttle::Bucket,
}

/// Shared guard for all reader threads of one run.
///
/// Usage: `let wait = guard.before_read(len); sleep(wait) in steps while checking stop; read;
/// guard.after_read(len, waited)`. The guard never sleeps itself, so a caller's stop flag stays responsive.
#[derive(Debug)]
pub struct StorageGuard {
    cfg: StorageGuardConfig,
    kind: DriveKind,
    state: Mutex<State>,
    /// DRV-14 resource guard, present when switched on.
    resource: Option<crate::resource_monitor::ResourceGuard>,
    /// DRV-8 drive temperature watch, present when switched on and given the model path.
    temp: Option<crate::drive_health::DriveTempWatch>,
}

impl StorageGuard {
    /// Builds a guard after validating `cfg`. `kind` is the drive of the model's first file.
    pub fn new(cfg: StorageGuardConfig, kind: DriveKind) -> Result<Self> {
        cfg.validate()?;
        let throttle = if cfg.auto_throttle.enabled {
            Some(crate::auto_throttle::AutoThrottle::new(
                cfg.auto_throttle.clone(),
            )?)
        } else {
            None
        };
        let resource = if cfg.resource.enabled || cfg.resource.gpu {
            Some(crate::resource_monitor::ResourceGuard::new(
                cfg.resource.clone(),
            )?)
        } else {
            None
        };
        let now = Instant::now();
        let tokens = cfg.read_rate_cap.unwrap_or(0) as f64; // start with one second of credit
        Ok(Self {
            resource,
            temp: None,
            cfg,
            kind,
            state: Mutex::new(State {
                started: now,
                tokens,
                last_refill: now,
                window_start: now,
                window_bytes: 0,
                window_paused: Duration::ZERO,
                windows: 0,
                baseline: 0.0,
                early: Vec::new(),
                slowest: 0.0,
                slow_in_a_row: 0,
                slow_windows: 0,
                cooldowns: 0,
                pending_cooldown: false,
                persistent_noted: false,
                bytes_read: 0,
                waited: Duration::ZERO,
                volume_warned: false,
                events: Vec::new(),
                throttle,
                throttle_bucket: Default::default(),
            }),
        })
    }

    /// The configuration in force.
    pub fn config(&self) -> &StorageGuardConfig {
        &self.cfg
    }

    /// Workers to use: 1 when DRV-4 is on and the drive is rotational, otherwise `requested`.
    pub fn workers_for(&self, requested: usize) -> usize {
        if self.cfg.hdd_single_reader && self.kind == DriveKind::Rotational && requested > 1 {
            self.push_event(
                "hdd-single-reader",
                format!("rotational drive: {requested} readers reduced to 1 to avoid seek thrash"),
            );
            1
        } else {
            requested
        }
    }

    fn push_event(&self, kind: &str, detail: String) {
        if let Ok(mut s) = self.state.lock() {
            Self::event(&mut s, kind, detail);
        }
    }

    fn event(s: &mut State, kind: &str, detail: String) {
        if s.events.len() < MAX_EVENTS {
            let at_ms = s.started.elapsed().as_secs_f64() * 1e3;
            s.events.push(StorageEvent {
                at_ms,
                kind: kind.into(),
                detail,
            });
        }
    }

    /// Call before reading `len` bytes. Returns how long to wait first (zero when nothing applies).
    ///
    /// Security: the result is capped at [`MAX_SINGLE_WAIT`]; a read larger than one second of the cap borrows
    /// against later reads instead of waiting longer (CWE-400: no unbounded stall).
    pub fn before_read(&self, len: u64) -> Duration {
        let Ok(mut s) = self.state.lock() else {
            return Duration::ZERO;
        };
        let mut wait = Duration::ZERO;
        if s.pending_cooldown {
            s.pending_cooldown = false;
            s.cooldowns += 1;
            wait += self.cfg.cooldown();
            let n = s.cooldowns;
            Self::event(
                &mut s,
                "cooldown",
                format!(
                    "pause {} ms (cool-down {n})",
                    self.cfg.cooldown().as_millis()
                ),
            );
        }
        if let Some(rate) = self.cfg.read_rate_cap {
            let rate = rate as f64;
            let now = Instant::now();
            let refill = now.duration_since(s.last_refill).as_secs_f64() * rate;
            s.tokens = (s.tokens + refill).min(rate); // bucket holds at most one second of credit
            s.last_refill = now;
            s.tokens -= len as f64;
            if s.tokens < 0.0 {
                let need =
                    Duration::from_secs_f64((-s.tokens / rate).min(MAX_SINGLE_WAIT.as_secs_f64()));
                wait += need;
                if need >= Duration::from_millis(250)
                    && s.events.iter().filter(|e| e.kind == "rate-wait").count() < 8
                {
                    Self::event(
                        &mut s,
                        "rate-wait",
                        format!(
                            "{} ms wait to hold {} MiB/s",
                            need.as_millis(),
                            (rate as u64) >> 20
                        ),
                    );
                }
            }
        }
        // DRV-13: the automatic throttle's current cap, through its own bucket (the rate changes over time).
        if let Some(cap) = s.throttle.as_ref().and_then(|t| t.cap()) {
            let t = s.started.elapsed().as_secs_f64();
            let need = s.throttle_bucket.take(t, len, Some(cap));
            wait = wait.max(Duration::from_secs_f64(
                need.min(MAX_SINGLE_WAIT.as_secs_f64()),
            ));
        } else {
            let t = s.started.elapsed().as_secs_f64();
            s.throttle_bucket.take(t, len, None);
        }
        drop(s);
        // DRV-8: a heat pause while the drive is at or above its temperature limit (opt-in).
        if let Some(t) = &self.temp {
            let p = t.take_pause();
            if !p.is_zero() {
                if let Ok(mut s) = self.state.lock() {
                    Self::event(
                        &mut s,
                        "drive-hot",
                        format!(
                            "pause {} ms: drive at or above its temperature limit",
                            p.as_millis()
                        ),
                    );
                }
                wait = wait.max(p);
            }
        }
        // DRV-14: a pause while the machine is short of RAM or CPU (the caller sleeps it like any other wait).
        if let Some(r) = &self.resource {
            let p = r.take_pause();
            if !p.is_zero() {
                r.paused(p);
                wait = wait.max(p);
            }
        }
        wait.min(MAX_SINGLE_WAIT)
    }

    /// DRV-8: starts the drive temperature watch for the drive holding `path` when `drive_health` is on (a no-op
    /// otherwise). Called by the slice reader with the model's first file.
    pub fn watch_drive(mut self, path: &std::path::Path) -> Self {
        if self.cfg.drive_health.enabled {
            // validate() already ran in new(), so this cannot fail on the config.
            self.temp =
                crate::drive_health::DriveTempWatch::new(self.cfg.drive_health.clone(), path).ok();
        }
        self
    }

    /// DRV-8: installs a ready temperature watch (for callers with their own sampler, and tests).
    pub fn with_temp_watch(mut self, watch: crate::drive_health::DriveTempWatch) -> Self {
        self.temp = Some(watch);
        self
    }

    /// Call after a read of `len` bytes, with `waited` = the time actually slept for this read's guard wait.
    pub fn after_read(&self, len: u64, waited: Duration) {
        let Ok(mut s) = self.state.lock() else {
            return;
        };
        s.bytes_read = s.bytes_read.saturating_add(len);
        s.waited += waited;
        s.window_bytes = s.window_bytes.saturating_add(len);
        s.window_paused += waited;
        if let Some(limit) = self.cfg.read_volume_warn {
            if !s.volume_warned && s.bytes_read >= limit {
                s.volume_warned = true;
                let gib = s.bytes_read as f64 / (1u64 << 30) as f64;
                Self::event(
                    &mut s,
                    "volume-warning",
                    format!("{gib:.1} GiB read in this run, over the read-volume budget"),
                );
            }
        }
        let elapsed = s.window_start.elapsed();
        if elapsed < WINDOW || s.window_bytes < WINDOW_MIN_BYTES {
            return;
        }
        // Throughput of the drive, not of the guard: time the guard itself paused is left out.
        let active = elapsed
            .saturating_sub(s.window_paused)
            .as_secs_f64()
            .max(1e-3);
        let bps = s.window_bytes as f64 / active;
        s.windows += 1;
        let t_now = s.started.elapsed().as_secs_f64();
        if let Some(th) = s.throttle.as_mut() {
            th.on_window(t_now, bps);
        }
        s.window_start = Instant::now();
        s.window_bytes = 0;
        s.window_paused = Duration::ZERO;
        if s.windows <= BASELINE_WINDOWS {
            s.early.push(bps);
            let mut e = s.early.clone();
            e.sort_by(|a, b| a.total_cmp(b));
            s.baseline = e[e.len() / 2];
            return;
        }
        s.slowest = if s.slowest == 0.0 {
            bps
        } else {
            s.slowest.min(bps)
        };
        if bps < s.baseline * self.cfg.fraction() {
            s.slow_windows += 1;
            s.slow_in_a_row += 1;
            if s.slow_in_a_row >= SLOW_WINDOWS_TO_ACT {
                s.slow_in_a_row = 0;
                let detail = format!(
                    "read speed {:.0} MiB/s is under {:.0} % of the early {:.0} MiB/s",
                    bps / 1048576.0,
                    self.cfg.fraction() * 100.0,
                    s.baseline / 1048576.0
                );
                Self::event(&mut s, "slowdown", detail);
                if self.cfg.slowdown_cooldown {
                    if s.cooldowns < MAX_COOLDOWNS {
                        s.pending_cooldown = true;
                    } else if !s.persistent_noted {
                        s.persistent_noted = true;
                        Self::event(
                            &mut s,
                            "slowdown-persistent",
                            format!("{MAX_COOLDOWNS} cool-downs did not restore the speed; check the drive's temperature, free space and health"),
                        );
                    }
                }
            }
        } else {
            s.slow_in_a_row = 0;
        }
    }

    /// Snapshot of what was measured and done.
    pub fn report(&self) -> StorageReport {
        let s = match self.state.lock() {
            Ok(s) => s,
            Err(p) => p.into_inner(),
        };
        StorageReport {
            config: {
                // Report the throttle values in force, not the raw `0 = default` settings.
                let mut c = self.cfg.clone();
                c.auto_throttle = c.auto_throttle.resolved();
                c
            },
            drive_kind: self.kind,
            bytes_read: s.bytes_read,
            baseline_bytes_per_s: s.baseline,
            slowest_bytes_per_s: s.slowest,
            windows: s.windows,
            slow_windows: s.slow_windows,
            cooldowns: s.cooldowns,
            waited_ms: s.waited.as_secs_f64() * 1e3,
            volume_warning: s.volume_warned,
            events: s.events.clone(),
            resource: self.resource.as_ref().map(|r| r.report()),
            drive_health: self.temp.as_ref().map(|t| t.report()),
            throttle: s
                .throttle
                .as_ref()
                .map(|t| t.report(s.started.elapsed().as_secs_f64())),
        }
    }
}

/// Sleeps `wait` in steps of at most 100 ms, returning early (with the time slept) once `stopped()` is true.
pub fn sleep_unless_stopped(wait: Duration, stopped: impl Fn() -> bool) -> Duration {
    let t0 = Instant::now();
    while t0.elapsed() < wait {
        if stopped() {
            break;
        }
        std::thread::sleep((wait - t0.elapsed()).min(Duration::from_millis(100)));
    }
    t0.elapsed()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> StorageGuardConfig {
        StorageGuardConfig::default()
    }

    #[test]
    fn default_is_off_and_never_waits() {
        let g = StorageGuard::new(cfg(), DriveKind::Unknown).unwrap();
        assert!(!g.config().any_on());
        for _ in 0..100 {
            assert_eq!(g.before_read(1 << 30), Duration::ZERO);
            g.after_read(1 << 30, Duration::ZERO);
        }
        let r = g.report();
        assert_eq!(r.bytes_read, 100 << 30);
        assert_eq!(r.cooldowns, 0);
        assert!(r.events.is_empty());
    }

    #[test]
    fn bad_values_fail_closed() {
        for bad in [
            StorageGuardConfig {
                read_rate_cap: Some(10),
                ..cfg()
            },
            StorageGuardConfig {
                read_rate_cap: Some(u64::MAX),
                ..cfg()
            },
            StorageGuardConfig {
                slowdown_fraction: 0.95,
                ..cfg()
            },
            StorageGuardConfig {
                slowdown_fraction: f64::NAN,
                ..cfg()
            },
            StorageGuardConfig {
                cooldown_ms: 10,
                ..cfg()
            },
            StorageGuardConfig {
                cooldown_ms: 60_000,
                ..cfg()
            },
            StorageGuardConfig {
                read_volume_warn: Some(0),
                ..cfg()
            },
        ] {
            assert!(
                StorageGuard::new(bad.clone(), DriveKind::Unknown).is_err(),
                "{bad:?} must be refused"
            );
        }
    }

    #[test]
    fn rate_cap_asks_for_the_right_wait_and_bounds_it() {
        let rate = 100u64 << 20; // 100 MiB/s
        let g = StorageGuard::new(
            StorageGuardConfig {
                read_rate_cap: Some(rate),
                ..cfg()
            },
            DriveKind::Unknown,
        )
        .unwrap();
        // One second of credit to start: the first 100 MiB pass without a wait.
        assert!(g.before_read(100 << 20) < Duration::from_millis(20));
        // The next 200 MiB need about two seconds.
        let w = g.before_read(200 << 20);
        assert!(
            w > Duration::from_millis(1900) && w < Duration::from_millis(2100),
            "{w:?}"
        );
        // A huge read never asks for more than the single-wait cap.
        assert_eq!(g.before_read(1 << 40), MAX_SINGLE_WAIT);
        assert!(g.report().events.iter().any(|e| e.kind == "rate-wait"));
    }

    /// Feeds one throughput window of `bytes` that took `ms` of drive time.
    fn window(g: &StorageGuard, bytes: u64, ms: u64) {
        {
            let mut s = g.state.lock().unwrap();
            s.window_start = Instant::now() - Duration::from_millis(ms);
        }
        g.after_read(bytes, Duration::ZERO);
    }

    #[test]
    fn slowdown_triggers_a_bounded_cooldown_after_two_slow_windows() {
        let g = StorageGuard::new(
            StorageGuardConfig {
                slowdown_cooldown: true,
                cooldown_ms: 500,
                ..cfg()
            },
            DriveKind::SolidState,
        )
        .unwrap();
        for _ in 0..BASELINE_WINDOWS {
            window(&g, 2 << 30, 2000); // 1 GiB/s baseline
        }
        window(&g, 256 << 20, 2000); // 128 MiB/s: slow, first
        assert_eq!(g.before_read(1), Duration::ZERO, "one slow window is noise");
        window(&g, 256 << 20, 2000); // slow, second -> cool-down armed
        assert_eq!(g.before_read(1), Duration::from_millis(500));
        assert_eq!(g.before_read(1), Duration::ZERO, "a cool-down is used once");
        let r = g.report();
        assert_eq!(r.cooldowns, 1);
        assert_eq!(r.slow_windows, 2);
        assert!(r.baseline_bytes_per_s > 1.0e9);
        assert!(r.events.iter().any(|e| e.kind == "slowdown"));
    }

    #[test]
    fn a_cached_start_does_not_inflate_the_baseline() {
        let g = StorageGuard::new(cfg(), DriveKind::SolidState).unwrap();
        for _ in 0..5 {
            window(&g, 10 << 30, 2000); // 5 GiB/s: pages still in RAM
        }
        for _ in 0..(BASELINE_WINDOWS - 5) {
            window(&g, 2 << 30, 2000); // the drive itself, 1 GiB/s
        }
        for _ in 0..4 {
            window(&g, 2 << 30, 2000);
        }
        let r = g.report();
        assert!(
            (r.baseline_bytes_per_s - (1u64 << 30) as f64).abs() < 1e6,
            "{}",
            r.baseline_bytes_per_s
        );
        assert_eq!(r.slow_windows, 0);
    }

    #[test]
    fn slowdown_without_the_switch_only_reports() {
        let g = StorageGuard::new(cfg(), DriveKind::SolidState).unwrap();
        for _ in 0..BASELINE_WINDOWS {
            window(&g, 2 << 30, 2000);
        }
        window(&g, 128 << 20, 2000);
        window(&g, 128 << 20, 2000);
        assert_eq!(g.before_read(1), Duration::ZERO);
        assert!(g.report().events.iter().any(|e| e.kind == "slowdown"));
    }

    #[test]
    fn cooldowns_stop_after_the_cap_and_say_so() {
        let g = StorageGuard::new(
            StorageGuardConfig {
                slowdown_cooldown: true,
                cooldown_ms: 100,
                ..cfg()
            },
            DriveKind::SolidState,
        )
        .unwrap();
        for _ in 0..BASELINE_WINDOWS {
            window(&g, 2 << 30, 2000);
        }
        for _ in 0..(2 * (MAX_COOLDOWNS + 5)) {
            window(&g, 128 << 20, 2000);
            let _ = g.before_read(1);
        }
        let r = g.report();
        assert_eq!(r.cooldowns, MAX_COOLDOWNS);
        assert!(r.events.iter().any(|e| e.kind == "slowdown-persistent"));
        assert!(r.events.len() <= MAX_EVENTS);
    }

    #[test]
    fn guard_pauses_are_not_counted_as_slow_drive_time() {
        let g = StorageGuard::new(
            StorageGuardConfig {
                slowdown_cooldown: true,
                ..cfg()
            },
            DriveKind::SolidState,
        )
        .unwrap();
        for _ in 0..BASELINE_WINDOWS {
            window(&g, 2 << 30, 2000);
        }
        // 2 GiB in a 4 s window of which 2 s was a guard pause: the drive still ran at 1 GiB/s.
        for _ in 0..3 {
            {
                let mut s = g.state.lock().unwrap();
                s.window_start = Instant::now() - Duration::from_millis(4000);
            }
            g.after_read(2 << 30, Duration::from_millis(2000));
        }
        assert_eq!(g.report().slow_windows, 0);
    }

    #[test]
    fn volume_budget_warns_once() {
        let g = StorageGuard::new(
            StorageGuardConfig {
                read_volume_warn: Some(10 << 30),
                ..cfg()
            },
            DriveKind::Unknown,
        )
        .unwrap();
        for _ in 0..20 {
            g.after_read(1 << 30, Duration::ZERO);
        }
        let r = g.report();
        assert!(r.volume_warning);
        assert_eq!(
            r.events
                .iter()
                .filter(|e| e.kind == "volume-warning")
                .count(),
            1
        );
    }

    #[test]
    fn hdd_single_reader_only_on_rotational_drives() {
        let on = StorageGuardConfig {
            hdd_single_reader: true,
            ..cfg()
        };
        assert_eq!(
            StorageGuard::new(on.clone(), DriveKind::Rotational)
                .unwrap()
                .workers_for(4),
            1
        );
        assert_eq!(
            StorageGuard::new(on.clone(), DriveKind::SolidState)
                .unwrap()
                .workers_for(4),
            4
        );
        assert_eq!(
            StorageGuard::new(on, DriveKind::Unknown)
                .unwrap()
                .workers_for(4),
            4
        );
        assert_eq!(
            StorageGuard::new(cfg(), DriveKind::Rotational)
                .unwrap()
                .workers_for(4),
            4
        );
    }

    #[test]
    fn sleep_returns_early_when_stopped() {
        let t = sleep_unless_stopped(Duration::from_secs(10), || true);
        assert!(t < Duration::from_millis(50));
    }

    #[test]
    fn diskutil_plist_is_parsed_by_allow_list() {
        let wrap = |v: &str| {
            format!("<dict>\n\t<key>Size</key>\n\t<integer>1</integer>\n\t<key>SolidState</key>\n\t{v}\n</dict>")
        };
        let k = |v: &str| parse_diskutil_solid_state(&wrap(v));
        assert_eq!(k("<true/>"), DriveKind::SolidState);
        assert_eq!(k("<false/>"), DriveKind::Rotational);
        assert_eq!(k("<string>yes</string>"), DriveKind::Unknown);
        assert_eq!(k("<string>no</string>"), DriveKind::Unknown);
        assert_eq!(parse_diskutil_solid_state(""), DriveKind::Unknown);
    }

    #[test]
    fn drive_kind_never_panics() {
        let _ = drive_kind(Path::new("/definitely/not/here"));
        let _ = drive_kind(Path::new("."));
    }

    #[cfg(windows)]
    #[test]
    fn windows_volume_roots_are_allow_listed() {
        use super::windows_drive::volume_root_letter;
        assert_eq!(volume_root_letter("A:\\"), Some('A'));
        assert_eq!(volume_root_letter("d:\\"), Some('D'));
        assert_eq!(volume_root_letter("C:\\mnt\\x\\"), None);
        assert_eq!(volume_root_letter("\\\\server\\share\\"), None);
        assert_eq!(volume_root_letter("\\\\?\\Volume{0}\\"), None);
    }

    #[test]
    fn drive_health_heat_pause_is_applied_and_reported() {
        use crate::drive_health::{
            DriveHealth, DriveHealthConfig, DriveTempWatch, Missing, Reading,
        };
        let dh = DriveHealthConfig {
            enabled: true,
            hot_c: 60,
            pause_ms: 700,
        };
        let cfg = StorageGuardConfig {
            drive_health: dh.clone(),
            ..Default::default()
        };
        assert!(cfg.any_on());
        assert!(StorageGuardConfig {
            drive_health: DriveHealthConfig {
                hot_c: 5,
                ..dh.clone()
            },
            ..Default::default()
        }
        .validate()
        .is_err());
        let watch = DriveTempWatch::with_sampler(
            dh,
            Box::new(|| DriveHealth {
                temperature_c: Reading::Value(65),
                warning_c: Reading::Missing(Missing::NotAvailable("none".into())),
                nvme: Reading::Missing(Missing::NotPermitted("admin".into())),
            }),
        )
        .unwrap();
        let g = StorageGuard::new(cfg, DriveKind::SolidState)
            .unwrap()
            .with_temp_watch(watch);
        assert_eq!(g.before_read(1 << 20).as_millis(), 700);
        let r = g.report();
        let dr = r.drive_health.expect("drive health in the report");
        assert_eq!((dr.hot_c, dr.max_c, dr.heat_pauses), (60, Some(65), 1));
        assert!(r.events.iter().any(|e| e.kind == "drive-hot"));
        // Off by default: no watch, no report field.
        let off = StorageGuard::new(StorageGuardConfig::default(), DriveKind::SolidState)
            .unwrap()
            .watch_drive(Path::new("."));
        assert!(off.report().drive_health.is_none());
    }
}
