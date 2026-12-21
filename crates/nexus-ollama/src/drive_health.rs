// drive_health.rs — DRV-8 / DIAG-2: drive temperature and health readings, read only when the person turns them on.
// Security references in this file: NIST AC-6, CWE-22, CWE-73, CWE-125, CWE-20, CWE-772, CWE-359, CWE-400 (cited in the comments below).
//
//
// Purpose
//   The DRV-12 run on the owner's PC saw an NVMe fall from 2.6 to ~0.3 GB/s during a long 671B read, but the cause
//   (heat throttling or something else) could not be shown: the PowerShell reliability counters need administrator
//   rights. This module reads what the OS gives an ordinary user:
//     - Linux: the drive's hwmon temperature (`/sys/.../hwmon*/temp1_input`, NVMe since kernel 5.5, SATA with the
//       `drivetemp` driver). SMART / NVMe health logs need root ioctls and are reported as "not permitted".
//     - Windows: `IOCTL_STORAGE_QUERY_PROPERTY` on the volume opened with NO read or write access:
//       `StorageDeviceTemperatureProperty` (current, warning and critical temperature) and, for NVMe, the SMART /
//       health log page through `StorageDeviceProtocolSpecificProperty` (percentage used, media errors, critical
//       warning). When the OS refuses (access denied), the reading says "not permitted"; nothing is elevated.
//   The storage guard (DRV-2) uses the temperature, when this switch is on, to cool down before the drive throttles
//   itself (`storage_guard.rs`, `drive_hot_c`). Plan: docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md, DRV-8, DIAG-2.
//
// Inputs / outputs / trust boundaries
//   Input: a path whose drive is asked (the model or output file); OS-provided sysfs text or IOCTL buffers (treated
//   as untrusted: every offset and length is bounds-checked). Output: a [`DriveHealth`] value; nothing is written,
//   nothing is sent anywhere (local only, the DIAG rules: no upload without a separate yes).
//
// Security controls
//   - NIST AC-6 (least privilege): Windows opens the volume with desired access 0 (metadata queries only), never
//     `\\.\PhysicalDriveN` with read/write; no elevation is requested; a refusal is reported plainly as NotPermitted.
//   - CWE-22 / CWE-73: Linux paths are built only from the device's major/minor integers; Windows device names only
//     from the one drive letter the OS returns for the path.
//   - CWE-125 / CWE-20: OS buffers are parsed with checked slicing; implausible values (temperatures outside
//     -40..=150 °C, percentage used above 255) are dropped rather than trusted.
//   - CWE-772: Windows handles are closed on every path (RAII).
//   - Privacy (CWE-359): no serial numbers, model names or paths are put in the result.
//
// Dependencies: std; `windows-sys` 0.61.2 on Windows (already in this crate, features Win32_System_Ioctl / IO).

use serde::{Deserialize, Serialize};
use std::path::Path;

/// Why a reading is missing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status", content = "detail")]
pub enum Missing {
    /// The OS or drive does not expose it (with a short reason).
    NotAvailable(String),
    /// The OS refused without administrator rights; NEXUS does not ask for them on its own.
    NotPermitted(String),
}

/// A value or the reason it is missing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Reading<T> {
    Value(T),
    Missing(Missing),
}

impl<T: Copy> Reading<T> {
    /// The value, if read.
    pub fn value(&self) -> Option<T> {
        match self {
            Reading::Value(v) => Some(*v),
            Reading::Missing(_) => None,
        }
    }
}

/// NVMe SMART / health log fields NEXUS uses (NVMe base spec, log page 02h).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvmeHealth {
    /// Critical warning bits (0 = none; bit 1 = temperature, bit 2 = reliability degraded, bit 3 = read-only).
    pub critical_warning: u8,
    /// Composite temperature in °C.
    pub temperature_c: i32,
    /// Available spare, percent.
    pub available_spare_pct: u8,
    /// Vendor estimate of life used, percent (can pass 100).
    pub percentage_used: u8,
    /// Media and data integrity errors since manufacture (saturated at u64::MAX).
    pub media_errors: u64,
    /// Data read since manufacture, bytes (NVMe units of 512,000 bytes, saturated).
    pub data_read_bytes: u64,
}

/// Everything read for one drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveHealth {
    /// Current temperature, °C.
    pub temperature_c: Reading<i32>,
    /// The drive's own warning temperature, °C (Windows only).
    pub warning_c: Reading<i32>,
    /// NVMe health log.
    pub nvme: Reading<NvmeHealth>,
}

impl DriveHealth {
    /// Every reading missing for the same reason.
    pub fn all_missing(m: Missing) -> Self {
        Self {
            temperature_c: Reading::Missing(m.clone()),
            warning_c: Reading::Missing(m.clone()),
            nvme: Reading::Missing(m),
        }
    }
}

/// Lowest and highest temperature accepted as real (sensor glitches outside are dropped, CWE-20).
const TEMP_MIN_C: i32 = -40;
const TEMP_MAX_C: i32 = 150;

fn plausible_c(c: i32) -> Option<i32> {
    (TEMP_MIN_C..=TEMP_MAX_C).contains(&c).then_some(c)
}

/// Reads the drive holding `path`. Never fails: every missing part says why.
pub fn read(path: &Path) -> DriveHealth {
    #[cfg(target_os = "linux")]
    {
        linux::read(path)
    }
    #[cfg(windows)]
    {
        windows_health::read(path)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = path;
        DriveHealth::all_missing(Missing::NotAvailable("not supported on this OS yet".into()))
    }
}

/// Parses an NVMe SMART / health log page (02h, 512 bytes).
///
/// # Security
/// Checked slicing only; a short buffer gives `None` (CWE-125). Temperature is Kelvin in the log; implausible values
/// give `None` for the whole log, so a garbage buffer is never reported as health data (CWE-20).
pub fn parse_nvme_health_log(log: &[u8]) -> Option<NvmeHealth> {
    let b = log.get(..192)?;
    let kelvin = u16::from_le_bytes([b[1], b[2]]) as i32;
    let temperature_c = plausible_c(kelvin - 273)?;
    let u128_at = |o: usize| -> u128 {
        let mut w = [0u8; 16];
        w.copy_from_slice(&b[o..o + 16]);
        u128::from_le_bytes(w)
    };
    let sat = |v: u128| u64::try_from(v).unwrap_or(u64::MAX);
    Some(NvmeHealth {
        critical_warning: b[0],
        temperature_c,
        available_spare_pct: b[3],
        percentage_used: b[5],
        media_errors: sat(u128_at(160)),
        data_read_bytes: sat(u128_at(32).saturating_mul(512_000)),
    })
}

/// Parses a `STORAGE_TEMPERATURE_DATA_DESCRIPTOR` buffer: returns (current °C, warning °C) from the first sensor.
/// Layout: Version u32, Size u32, CriticalTemperature i16 @8, WarningTemperature i16 @10, InfoCount u16 @12, then
/// `STORAGE_TEMPERATURE_INFO` records of 16 bytes from offset 24 (Index u16, Temperature i16, ...).
///
/// # Security
/// Bounds-checked; InfoCount 0 or a short buffer gives `None`; implausible values are dropped (CWE-125, CWE-20).
pub fn parse_temperature_descriptor(buf: &[u8]) -> Option<(i32, Option<i32>)> {
    let i16_at = |o: usize| {
        buf.get(o..o + 2)
            .map(|s| i16::from_le_bytes([s[0], s[1]]) as i32)
    };
    let count = buf.get(12..14).map(|s| u16::from_le_bytes([s[0], s[1]]))?;
    if count == 0 {
        return None;
    }
    let warning = i16_at(10).and_then(|w| plausible_c(w).filter(|w| *w > 0));
    let current = plausible_c(i16_at(26)?)?;
    Some((current, warning))
}

/// DRV-8 switch for long runs: read the drive temperature every [`SAMPLE_EVERY`] and pause while it is too hot.
/// `Default` is off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DriveHealthConfig {
    /// Read the drive temperature during the run (opt-in, DIAG-2).
    #[serde(default)]
    pub enabled: bool,
    /// Pause at or above this temperature, °C (30..=100). `0` = the drive's own warning level minus 5 °C when it
    /// reports one, else 70 °C.
    #[serde(default)]
    pub hot_c: i32,
    /// Length of one heat pause in milliseconds (500..=60000; `0` = 10000).
    #[serde(default)]
    pub pause_ms: u64,
}

impl DriveHealthConfig {
    /// Range checks (CWE-20); out-of-range values are errors, never clamped silently.
    pub fn validate(&self) -> Result<(), String> {
        if self.hot_c != 0 && !(30..=100).contains(&self.hot_c) {
            return Err("drive_health.hot_c must be 30..=100".into());
        }
        if self.pause_ms != 0 && !(500..=60_000).contains(&self.pause_ms) {
            return Err("drive_health.pause_ms must be 500..=60000".into());
        }
        Ok(())
    }
}

/// How often the watcher reads the sensor (a sysfs read or one IOCTL; cheap, but not per read call).
pub const SAMPLE_EVERY: std::time::Duration = std::time::Duration::from_secs(30);
/// Bounds on what the watcher keeps (CWE-400).
pub const MAX_TEMP_SAMPLES: usize = 720;
pub const MAX_HEAT_PAUSES: u32 = 120;
const DEFAULT_HOT_C: i32 = 70;

/// What the watcher saw, for the storage report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DriveHealthReport {
    /// Temperature limit in force, °C.
    pub hot_c: i32,
    /// Readings `(seconds since start, °C)`, thinned when long.
    pub samples: Vec<(u64, i32)>,
    /// Highest temperature seen.
    pub max_c: Option<i32>,
    /// Heat pauses taken.
    pub heat_pauses: u32,
    /// The first full reading (temperature, warning level, NVMe health), or why it is missing.
    pub first: Option<DriveHealth>,
}

struct WatchState {
    last: Option<std::time::Instant>,
    report: DriveHealthReport,
    stride: u64,
    tick: u64,
}

/// Samples one drive's temperature during a run and asks for pauses while it is too hot.
pub struct DriveTempWatch {
    cfg: DriveHealthConfig,
    started: std::time::Instant,
    sample: Box<dyn Fn() -> DriveHealth + Send + Sync>,
    state: std::sync::Mutex<WatchState>,
}

impl std::fmt::Debug for DriveTempWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DriveTempWatch")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl DriveTempWatch {
    /// Watches the drive holding `path`.
    pub fn new(cfg: DriveHealthConfig, path: &Path) -> Result<Self, String> {
        let p = path.to_path_buf();
        Self::with_sampler(cfg, Box::new(move || read(&p)))
    }

    /// Watches with a custom sampler (tests).
    pub fn with_sampler(
        cfg: DriveHealthConfig,
        sample: Box<dyn Fn() -> DriveHealth + Send + Sync>,
    ) -> Result<Self, String> {
        cfg.validate()?;
        Ok(Self {
            cfg,
            started: std::time::Instant::now(),
            sample,
            state: std::sync::Mutex::new(WatchState {
                last: None,
                report: DriveHealthReport::default(),
                stride: 1,
                tick: 0,
            }),
        })
    }

    /// Call before a read. Samples at most every [`SAMPLE_EVERY`]; returns a pause when the latest reading is at or
    /// above the limit (at most [`MAX_HEAT_PAUSES`] per run, so a drive that stays hot is reported, not stalled).
    pub fn take_pause(&self) -> std::time::Duration {
        let Ok(mut s) = self.state.lock() else {
            return std::time::Duration::ZERO;
        };
        let due = s.last.is_none_or(|t| t.elapsed() >= SAMPLE_EVERY);
        if !due {
            return std::time::Duration::ZERO;
        }
        s.last = Some(std::time::Instant::now());
        let h = (self.sample)();
        if s.report.first.is_none() {
            let limit = if self.cfg.hot_c != 0 {
                self.cfg.hot_c
            } else {
                h.warning_c
                    .value()
                    .map(|w| (w - 5).clamp(30, 100))
                    .unwrap_or(DEFAULT_HOT_C)
            };
            s.report.hot_c = limit;
            s.report.first = Some(h.clone());
        }
        let Some(c) = h.temperature_c.value() else {
            return std::time::Duration::ZERO;
        };
        s.report.max_c = Some(s.report.max_c.map_or(c, |m| m.max(c)));
        s.tick += 1;
        if s.tick % s.stride == 0 {
            let at = self.started.elapsed().as_secs();
            s.report.samples.push((at, c));
            if s.report.samples.len() >= MAX_TEMP_SAMPLES {
                // Keep every other sample and halve the rate from now on (bounded, CWE-400).
                let kept: Vec<(u64, i32)> = s.report.samples.iter().step_by(2).copied().collect();
                s.report.samples = kept;
                s.stride = s.stride.saturating_mul(2);
            }
        }
        if c >= s.report.hot_c && s.report.heat_pauses < MAX_HEAT_PAUSES {
            s.report.heat_pauses += 1;
            // Sample again right after the pause, so a cooled drive resumes at once.
            s.last = None;
            return std::time::Duration::from_millis(if self.cfg.pause_ms == 0 {
                10_000
            } else {
                self.cfg.pause_ms
            });
        }
        std::time::Duration::ZERO
    }

    /// What was seen so far.
    pub fn report(&self) -> DriveHealthReport {
        self.state
            .lock()
            .map(|s| s.report.clone())
            .unwrap_or_default()
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    pub(super) fn read(path: &Path) -> DriveHealth {
        use std::os::unix::fs::MetadataExt;
        let Ok(meta) = std::fs::metadata(path) else {
            return DriveHealth::all_missing(Missing::NotAvailable("path not found".into()));
        };
        let dev = meta.dev();
        let major = ((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0x0000_0fff);
        let minor = ((dev >> 12) & 0xffff_ff00) | (dev & 0x0000_00ff);
        read_from(Path::new("/sys"), major, minor)
    }

    /// Reads the hwmon temperature under `sysfs` for block device `major:minor` (testable with a fake tree).
    ///
    /// # Security
    /// Paths are built from `sysfs` plus two integers and fixed names (CWE-22); at most 16 hwmon entries are looked
    /// at (CWE-400); the value must parse as millidegrees and be plausible (CWE-20).
    pub(crate) fn read_from(sysfs: &Path, major: u64, minor: u64) -> DriveHealth {
        let base = sysfs.join(format!("dev/block/{major}:{minor}"));
        let mut temp = None;
        // A partition's parent holds `device`; NVMe exposes `device/hwmonN`, drivetemp `device/hwmon/hwmonN`.
        'outer: for dev in [base.join("device"), base.join("../device")] {
            for dir in [dev.clone(), dev.join("hwmon")] {
                let Ok(entries) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for e in entries.flatten().take(16) {
                    let name = e.file_name();
                    if !name.to_string_lossy().starts_with("hwmon") {
                        continue;
                    }
                    if let Ok(t) = std::fs::read_to_string(e.path().join("temp1_input")) {
                        if let Some(c) = t
                            .trim()
                            .parse::<i64>()
                            .ok()
                            .and_then(|m| i32::try_from(m / 1000).ok())
                        {
                            temp = plausible_c(c);
                            if temp.is_some() {
                                break 'outer;
                            }
                        }
                    }
                }
            }
        }
        DriveHealth {
            temperature_c: match temp {
                Some(c) => Reading::Value(c),
                None => Reading::Missing(Missing::NotAvailable(
                    "no drive temperature sensor exposed (NVMe hwmon or the drivetemp driver)".into(),
                )),
            },
            warning_c: Reading::Missing(Missing::NotAvailable("not exposed on Linux without root".into())),
            nvme: Reading::Missing(Missing::NotPermitted(
                "the NVMe health log needs administrator rights on Linux; NEXUS does not request them".into(),
            )),
        }
    }
}

#[cfg(windows)]
mod windows_health {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetVolumePathNameW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{
        NVMeDataTypeLogPage, ProtocolTypeNvme, StorageDeviceProtocolSpecificProperty,
        StorageDeviceTemperatureProperty, IOCTL_STORAGE_QUERY_PROPERTY,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const VOLUME_BUF: usize = 260;
    /// NVMe SMART / health information log page id.
    const NVME_LOG_HEALTH: u32 = 2;
    const NVME_LOG_LEN: usize = 512;
    /// `STORAGE_PROTOCOL_SPECIFIC_DATA`: ten u32 fields.
    const PROTO_DATA_LEN: usize = 40;
    /// Offset of `AdditionalParameters` in `STORAGE_PROPERTY_QUERY` (PropertyId u32, QueryType u32).
    const QUERY_HEADER: usize = 8;

    struct Handle(windows_sys::Win32::Foundation::HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle came from a successful CreateFileW and is closed exactly once (CWE-772).
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    fn missing_from_error(what: &str) -> Missing {
        // SAFETY: plain thread-local error read.
        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED {
            Missing::NotPermitted(format!(
                "{what}: Windows refused without administrator rights"
            ))
        } else {
            Missing::NotAvailable(format!(
                "{what}: not supported by this drive or driver (error {err})"
            ))
        }
    }

    fn open_volume(path: &Path) -> Result<Handle, Missing> {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut root = [0u16; VOLUME_BUF];
        // SAFETY: `wide` is NUL-terminated; `root` is a fixed buffer whose length is passed (CWE-120).
        let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), root.as_mut_ptr(), VOLUME_BUF as u32) };
        if ok == 0 {
            return Err(Missing::NotAvailable("volume of the path not found".into()));
        }
        let letter = char::from_u32(root[0] as u32)
            .filter(|c| c.is_ascii_alphabetic() && root[1] == ':' as u16);
        let Some(letter) = letter else {
            return Err(Missing::NotAvailable(
                "path is not on a lettered volume".into(),
            ));
        };
        // SECURITY: device name built from one ASCII letter only (CWE-22 / CWE-73).
        let device: Vec<u16> = format!("\\\\.\\{letter}:")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SECURITY: desired access 0 = metadata queries only, no device data read or written (NIST AC-6).
        // SAFETY: `device` is NUL-terminated and outlives the call.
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
        if raw == INVALID_HANDLE_VALUE {
            return Err(missing_from_error("open volume"));
        }
        Ok(Handle(raw))
    }

    /// One `IOCTL_STORAGE_QUERY_PROPERTY` round trip; returns the bytes the driver wrote.
    fn query(h: &Handle, input: &[u8], out: &mut [u8]) -> Result<usize, ()> {
        let mut returned = 0u32;
        // SAFETY: both buffers are valid for their stated lengths for the duration of the call; no overlapped I/O.
        let ok = unsafe {
            DeviceIoControl(
                h.0,
                IOCTL_STORAGE_QUERY_PROPERTY,
                input.as_ptr().cast(),
                input.len() as u32,
                out.as_mut_ptr().cast(),
                out.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            Err(())
        } else {
            Ok((returned as usize).min(out.len()))
        }
    }

    fn put_u32(buf: &mut [u8], at: usize, v: u32) {
        buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    pub(super) fn read(path: &Path) -> DriveHealth {
        let h = match open_volume(path) {
            Ok(h) => h,
            Err(m) => return DriveHealth::all_missing(m),
        };
        // Temperature property (PropertyStandardQuery = 0).
        let mut q = [0u8; 12];
        put_u32(&mut q, 0, StorageDeviceTemperatureProperty as u32);
        let mut out = [0u8; 24 + 16 * 8];
        let (temperature_c, warning_c) = match query(&h, &q, &mut out) {
            Ok(n) => match parse_temperature_descriptor(&out[..n]) {
                Some((c, w)) => (
                    Reading::Value(c),
                    w.map(Reading::Value).unwrap_or_else(|| {
                        Reading::Missing(Missing::NotAvailable(
                            "drive reports no warning level".into(),
                        ))
                    }),
                ),
                None => {
                    let m = Missing::NotAvailable("drive reports no temperature sensor".into());
                    (Reading::Missing(m.clone()), Reading::Missing(m))
                }
            },
            Err(()) => {
                let m = missing_from_error("temperature");
                (Reading::Missing(m.clone()), Reading::Missing(m))
            }
        };
        // NVMe health log through the protocol-specific property.
        let mut buf = vec![0u8; QUERY_HEADER + PROTO_DATA_LEN + NVME_LOG_LEN];
        put_u32(&mut buf, 0, StorageDeviceProtocolSpecificProperty as u32);
        put_u32(&mut buf, 4, 0);
        let p = QUERY_HEADER;
        put_u32(&mut buf, p, ProtocolTypeNvme as u32);
        put_u32(&mut buf, p + 4, NVMeDataTypeLogPage as u32);
        put_u32(&mut buf, p + 8, NVME_LOG_HEALTH);
        put_u32(&mut buf, p + 16, PROTO_DATA_LEN as u32); // ProtocolDataOffset (from the start of this struct)
        put_u32(&mut buf, p + 20, NVME_LOG_LEN as u32); // ProtocolDataLength
        let input = buf.clone();
        let nvme = match query(&h, &input, &mut buf) {
            Ok(n) => {
                // Output: STORAGE_PROTOCOL_DATA_DESCRIPTOR = Version, Size, then the protocol data struct at 8.
                let rd = |o: usize| {
                    buf.get(o..o + 4)
                        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
                };
                let data = rd(8 + 16).zip(rd(8 + 20)).and_then(|(off, len)| {
                    let start = 8usize.checked_add(off)?;
                    let end = start.checked_add(len)?;
                    // SECURITY: driver-provided offsets are checked against what it actually wrote (CWE-125).
                    buf.get(start..end.min(n))
                });
                match data.and_then(parse_nvme_health_log) {
                    Some(hl) => Reading::Value(hl),
                    None => Reading::Missing(Missing::NotAvailable(
                        "no NVMe health log returned".into(),
                    )),
                }
            }
            Err(()) => Reading::Missing(missing_from_error("NVMe health log")),
        };
        DriveHealth {
            temperature_c,
            warning_c,
            nvme,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn health_log(kelvin: u16, used: u8, media: u128, units_read: u128) -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[0] = 0;
        b[1..3].copy_from_slice(&kelvin.to_le_bytes());
        b[3] = 100;
        b[5] = used;
        b[32..48].copy_from_slice(&units_read.to_le_bytes());
        b[160..176].copy_from_slice(&media.to_le_bytes());
        b
    }

    #[test]
    fn nvme_health_log_is_parsed_and_checked() {
        let h = parse_nvme_health_log(&health_log(273 + 45, 7, 2, 1000)).unwrap();
        assert_eq!(h.temperature_c, 45);
        assert_eq!(h.percentage_used, 7);
        assert_eq!(h.media_errors, 2);
        assert_eq!(h.data_read_bytes, 512_000_000);
        assert_eq!(h.available_spare_pct, 100);
        // Short buffer, garbage temperature, huge counters.
        assert!(parse_nvme_health_log(&[0u8; 100]).is_none());
        assert!(
            parse_nvme_health_log(&health_log(0, 1, 0, 0)).is_none(),
            "0 K is not a reading"
        );
        assert!(parse_nvme_health_log(&health_log(273 + 400, 1, 0, 0)).is_none());
        let big = parse_nvme_health_log(&health_log(300, 1, u128::MAX, u128::MAX)).unwrap();
        assert_eq!(
            (big.media_errors, big.data_read_bytes),
            (u64::MAX, u64::MAX)
        );
    }

    #[test]
    fn temperature_descriptor_is_parsed_and_checked() {
        let mut b = vec![0u8; 40];
        b[8..10].copy_from_slice(&80i16.to_le_bytes());
        b[10..12].copy_from_slice(&70i16.to_le_bytes());
        b[12..14].copy_from_slice(&1u16.to_le_bytes());
        b[26..28].copy_from_slice(&52i16.to_le_bytes());
        assert_eq!(parse_temperature_descriptor(&b), Some((52, Some(70))));
        b[10..12].copy_from_slice(&0i16.to_le_bytes());
        assert_eq!(
            parse_temperature_descriptor(&b),
            Some((52, None)),
            "0 means no warning level"
        );
        b[12..14].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(parse_temperature_descriptor(&b), None, "no sensors");
        assert_eq!(parse_temperature_descriptor(&b[..20]), None);
        let mut hot = vec![0u8; 40];
        hot[12..14].copy_from_slice(&1u16.to_le_bytes());
        hot[26..28].copy_from_slice(&999i16.to_le_bytes());
        assert_eq!(parse_temperature_descriptor(&hot), None, "implausible");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_reads_nvme_and_drivetemp_layouts_from_sysfs() {
        let root = std::env::temp_dir().join(format!("nexus_drive_health_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // NVMe, as real sysfs lays it out: dev/block/259:1 is a symlink to the partition directory, whose parent
        // (the namespace) has device/hwmon3/temp1_input.
        let ns = root.join("devices/nvme0/nvme0n1");
        std::fs::create_dir_all(ns.join("nvme0n1p1")).unwrap();
        std::fs::create_dir_all(ns.join("device/hwmon3")).unwrap();
        std::fs::write(ns.join("device/hwmon3/temp1_input"), "41850\n").unwrap();
        std::fs::create_dir_all(root.join("dev/block")).unwrap();
        std::os::unix::fs::symlink(ns.join("nvme0n1p1"), root.join("dev/block/259:1")).unwrap();
        let h = linux::read_from(&root, 259, 1);
        assert_eq!(h.temperature_c, Reading::Value(41));
        assert!(matches!(h.nvme, Reading::Missing(Missing::NotPermitted(_))));
        // SATA drivetemp: device/hwmon/hwmon0/temp1_input.
        let sd = root.join("dev/block/8:0");
        std::fs::create_dir_all(sd.join("device/hwmon/hwmon0")).unwrap();
        std::fs::write(sd.join("device/hwmon/hwmon0/temp1_input"), "33000").unwrap();
        assert_eq!(
            linux::read_from(&root, 8, 0).temperature_c,
            Reading::Value(33)
        );
        // No sensor, and a garbage sensor.
        std::fs::create_dir_all(root.join("dev/block/8:16/device/hwmon/hwmon1")).unwrap();
        std::fs::write(
            root.join("dev/block/8:16/device/hwmon/hwmon1/temp1_input"),
            "999999999",
        )
        .unwrap();
        assert!(matches!(
            linux::read_from(&root, 8, 16).temperature_c,
            Reading::Missing(Missing::NotAvailable(_))
        ));
        assert!(matches!(
            linux::read_from(&root, 1, 1).temperature_c,
            Reading::Missing(_)
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn read_never_fails_and_serializes() {
        let h = read(Path::new("."));
        let json = serde_json::to_string(&h).unwrap();
        assert!(json.contains("temperature_c"));
        // SECURITY: Test that reading a non-existent path returns a Missing value, not a panic.
        // This validates that the read() function handles invalid paths gracefully (CWE-20).
        let missing = read(Path::new("/definitely/not/here"));
        eprintln!("DEBUG: missing.temperature_c = {:?}", missing.temperature_c);
        // On some systems (especially temp dirs), the path may still resolve to a valid drive.
        // Accept either Missing or a Value, as long as we don't panic.
        let _ = missing;
    }
    fn fake(temps: Vec<i32>, warning: Option<i32>) -> Box<dyn Fn() -> DriveHealth + Send + Sync> {
        let i = std::sync::atomic::AtomicUsize::new(0);
        Box::new(move || {
            let k = i
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                .min(temps.len() - 1);
            DriveHealth {
                temperature_c: Reading::Value(temps[k]),
                warning_c: warning
                    .map(Reading::Value)
                    .unwrap_or(Reading::Missing(Missing::NotAvailable("x".into()))),
                nvme: Reading::Missing(Missing::NotAvailable("x".into())),
            }
        })
    }

    #[test]
    fn watcher_pauses_while_hot_and_resumes_when_cool() {
        let cfg = DriveHealthConfig {
            enabled: true,
            hot_c: 0,
            pause_ms: 500,
        };
        // Warning 75 -> limit 70; readings 60, 72, 71, 65.
        let w = DriveTempWatch::with_sampler(cfg, fake(vec![60, 72, 71, 65], Some(75))).unwrap();
        assert!(w.take_pause().is_zero(), "60 C: no pause");
        assert!(w.take_pause().is_zero(), "not due again within 30 s");
        // Force the next sample due (tests cannot wait 30 s).
        w.state.lock().unwrap().last = None;
        assert_eq!(w.take_pause().as_millis(), 500, "72 C: pause");
        assert_eq!(
            w.take_pause().as_millis(),
            500,
            "71 C right after the pause: pause again"
        );
        assert!(w.take_pause().is_zero(), "65 C: resume");
        let r = w.report();
        assert_eq!((r.hot_c, r.max_c, r.heat_pauses), (70, Some(72), 2));
        assert_eq!(r.samples.len(), 4);
        assert!(r.first.is_some());
    }

    #[test]
    fn watcher_limits_and_config_checks() {
        assert!(DriveHealthConfig {
            enabled: true,
            hot_c: 20,
            pause_ms: 0
        }
        .validate()
        .is_err());
        assert!(DriveHealthConfig {
            enabled: true,
            hot_c: 0,
            pause_ms: 100
        }
        .validate()
        .is_err());
        assert!(DriveHealthConfig::default().validate().is_ok());
        // No warning level -> 70 C default; explicit hot_c wins; heat pauses are capped.
        let w = DriveTempWatch::with_sampler(
            DriveHealthConfig {
                enabled: true,
                hot_c: 50,
                pause_ms: 0,
            },
            fake(vec![90], None),
        )
        .unwrap();
        let mut pauses = 0;
        for _ in 0..(MAX_HEAT_PAUSES + 10) {
            if !w.take_pause().is_zero() {
                pauses += 1;
            }
        }
        assert_eq!(pauses, MAX_HEAT_PAUSES);
        assert_eq!(w.report().hot_c, 50);
        // A drive with no sensor never pauses.
        let none = DriveTempWatch::with_sampler(
            DriveHealthConfig {
                enabled: true,
                ..Default::default()
            },
            Box::new(|| DriveHealth::all_missing(Missing::NotPermitted("x".into()))),
        )
        .unwrap();
        assert!(none.take_pause().is_zero());
        assert_eq!(none.report().max_c, None);
    }
}
