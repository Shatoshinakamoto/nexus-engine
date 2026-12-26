// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/growth_limits.rs
// Purpose: User-settable maximum sizes for model GROWTH (owner request
//          2026-11-30: "set a maximum size to what it can grow to ... model
//          parameter wise cap sizes ... or physical storage space cap size
//          ... probably include both"). One policy, three caps:
//
//            * max_parameters      - the most parameters a grown model may
//                                    have (a count, e.g. 70_000_000_000);
//            * max_storage_bytes   - the most bytes a grown model (and, when
//                                    it is added to a `.nxm` composite, the
//                                    whole composite) may take on disk;
//            * min_free_disk_bytes - bytes that must stay free on the output
//                                    volume before AND during growth.
//
//          The same policy is enforced on every growth path that exists:
//            1. `nexus-runtime grow` (offline depth/widen/MoE growth,
//               `grow_native.rs` / `grow_nxm.rs`): parameters and bytes are
//               computed from the plan BEFORE a byte is written, and the
//               free-space floor is re-checked between tensors while writing;
//            2. live in-use growth bookkeeping on the runtime server
//               (`/v1/nexus/grow/determined-size` sweep expansion and
//               `/v1/nexus/distributed/grow`): the projected size is checked
//               before any state is changed;
//            3. Cell Allocation Table expert mitosis
//               (`nexus_ollama::safetensors_nx::CellAllocationTable::
//               trigger_expert_mitosis_within`);
//            4. production train / fine-tune jobs (the only training that
//               runs today): the job's checkpoint disk budget must fit under
//               the storage cap and above the free-space floor;
//            5. merge, fuse and LoRA-merge jobs on the bundled backend, and
//               the desktop's big-model fuse (`check_merged`): parameters and
//               tensor bytes of the result are read from the input's tensor
//               table before a byte is written.
//
// Inputs:  an optional JSON policy file (`growth-limits.json`), environment
//          variables, CLI flags and the runtime HTTP route (desktop Model
//          Workshop). All are untrusted and validated here.
// Outputs: a validated `GrowthLimits` and fixed, path-free refusals.
// Trust boundary: the policy file and HTTP body are caller-controlled; the
//          free-space figure comes from the OS (`statvfs` /
//          `GetDiskFreeSpaceExW`).
// Security controls:
//   - CWE-400 / CWE-770 (NIST SC-5 resource availability): growth and
//     training cannot exhaust the disk or grow past a user ceiling; every
//     check runs BEFORE the action (fail closed) and the free-space floor is
//     polled DURING writes.
//   - CWE-20 / ASVS V5.1: every cap is range-checked; unknown keys are
//     refused (`deny_unknown_fields`); the policy file is size-capped
//     (64 KiB) and must be a regular file (no symlink, CWE-59).
//   - CWE-636 (fail open): when the free space cannot be read and a floor is
//     set, growth is refused rather than allowed.
//   - CWE-367: the policy file is written to a temp file created with
//     `create_new` and renamed into place, so readers never see half a file.
//   - CWE-209 / CWE-200: refusals are fixed strings with numbers only, no
//     host paths.
//   - NIST AU-2: changes made through the HTTP route are recorded as
//     security events by the caller (`server.rs`).
// Dependencies: `serde`, `serde_json`, and the OS free-space call through
//          `libc` (Unix, already in the lock via tokio) or `windows-sys`
//          (Windows, already a dependency). No new crates are downloaded.
// =============================================================================

//! Growth limits: a parameter cap, a storage cap and a free-disk floor,
//! enforced before and during model growth and training.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Largest policy file read (`CWE-400`).
pub const MAX_POLICY_FILE_BYTES: u64 = 64 * 1024;
/// Largest parameter cap accepted: 1,000 trillion (`CWE-20`). Larger values
/// are almost certainly unit mistakes.
pub const MAX_PARAMETER_CAP: u64 = 1_000_000_000_000_000;
/// Largest byte figure accepted for any cap: 1 EiB (`CWE-20`).
pub const MAX_BYTES_CAP: u64 = 1 << 60;
/// Default free-disk floor: 10 GiB stay free on the output volume.
pub const DEFAULT_MIN_FREE_DISK_BYTES: u64 = 10 * (1 << 30);
/// Environment variable naming the policy file.
pub const ENV_POLICY_FILE: &str = "NEXUS_GROWTH_LIMITS";
/// Environment override: parameter cap in billions.
pub const ENV_MAX_PARAMS_B: &str = "NEXUS_GROWTH_MAX_PARAMS_B";
/// Environment override: storage cap in GiB.
pub const ENV_MAX_STORAGE_GIB: &str = "NEXUS_GROWTH_MAX_STORAGE_GIB";
/// Environment override: free-disk floor in GiB.
pub const ENV_MIN_FREE_GIB: &str = "NEXUS_GROWTH_MIN_FREE_GIB";

const GIB: f64 = (1u64 << 30) as f64;

/// The growth policy. `None` means "no cap" for that dimension; the
/// free-disk floor is always a number (0 turns it off).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrowthLimits {
    /// Most parameters (tensor elements) a grown model may have.
    #[serde(default)]
    pub max_parameters: Option<u64>,
    /// Most bytes a grown model (or the `.nxm` composite it joins) may use.
    #[serde(default)]
    pub max_storage_bytes: Option<u64>,
    /// Bytes that must remain free on the output volume.
    #[serde(default = "default_min_free")]
    pub min_free_disk_bytes: u64,
}

fn default_min_free() -> u64 {
    DEFAULT_MIN_FREE_DISK_BYTES
}

impl Default for GrowthLimits {
    fn default() -> Self {
        Self {
            max_parameters: None,
            max_storage_bytes: None,
            min_free_disk_bytes: DEFAULT_MIN_FREE_DISK_BYTES,
        }
    }
}

/// Partial overrides (CLI flags, env vars, HTTP body) on top of a policy.
/// `Some(None)` clears a cap; `None` leaves it as it was.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GrowthLimitOverrides {
    pub max_parameters: Option<Option<u64>>,
    pub max_storage_bytes: Option<Option<u64>>,
    pub min_free_disk_bytes: Option<u64>,
}

impl GrowthLimits {
    /// Validates every cap against its allowed range (`CWE-20`).
    ///
    /// # Errors
    /// A fixed message naming the key that is out of range.
    pub fn validate(&self) -> Result<(), &'static str> {
        if let Some(p) = self.max_parameters {
            if p == 0 || p > MAX_PARAMETER_CAP {
                return Err("max_parameters must be 1..=1e15 (or null for no cap)");
            }
        }
        if let Some(b) = self.max_storage_bytes {
            if b == 0 || b > MAX_BYTES_CAP {
                return Err("max_storage_bytes must be 1..=2^60 (or null for no cap)");
            }
        }
        if self.min_free_disk_bytes > MAX_BYTES_CAP {
            return Err("min_free_disk_bytes must be 0..=2^60");
        }
        Ok(())
    }

    /// Applies overrides and validates the result.
    pub fn with(mut self, o: &GrowthLimitOverrides) -> Result<Self, &'static str> {
        if let Some(v) = o.max_parameters {
            self.max_parameters = v;
        }
        if let Some(v) = o.max_storage_bytes {
            self.max_storage_bytes = v;
        }
        if let Some(v) = o.min_free_disk_bytes {
            self.min_free_disk_bytes = v;
        }
        self.validate()?;
        Ok(self)
    }

    /// A short human summary, e.g. `params <= 600.0B, storage <= 400.0 GiB, keep 10.0 GiB free`.
    pub fn summary(&self) -> String {
        let p = self
            .max_parameters
            .map(|p| format!("params <= {:.1}B", p as f64 / 1e9))
            .unwrap_or_else(|| "no parameter cap".into());
        let s = self
            .max_storage_bytes
            .map(|b| format!("storage <= {:.1} GiB", b as f64 / GIB))
            .unwrap_or_else(|| "no storage cap".into());
        format!(
            "{p}, {s}, keep {:.1} GiB free",
            self.min_free_disk_bytes as f64 / GIB
        )
    }

    /// Checks a planned grown model BEFORE it is written (fail closed) and
    /// returns the byte budget the writer may use.
    ///
    /// * `parameters` - parameters of the planned output.
    /// * `output_bytes` - exact bytes of the planned output, when known.
    /// * `existing_bytes` - bytes already used by the composite the output
    ///   joins (0 for a stand-alone file).
    /// * `free_bytes` - free bytes on the output volume (`None` = unknown).
    ///
    /// # Errors
    /// A fixed message with the numbers that crossed the cap.
    ///
    /// # Security
    /// `CWE-400`: refuses before any write; `CWE-636`: unknown free space
    /// with a floor set is a refusal, not a pass.
    pub fn check_planned(
        &self,
        parameters: u64,
        output_bytes: u64,
        existing_bytes: u64,
        free_bytes: Option<u64>,
    ) -> Result<(), String> {
        if let Some(max) = self.max_parameters {
            if parameters > max {
                return Err(format!(
                    "growth refused: the grown model would have {:.2}B parameters, over the {:.2}B parameter cap",
                    parameters as f64 / 1e9,
                    max as f64 / 1e9
                ));
            }
        }
        if let Some(max) = self.max_storage_bytes {
            let total = existing_bytes.saturating_add(output_bytes);
            if total > max {
                return Err(format!(
                    "growth refused: the grown model would use {:.2} GiB on disk (including {:.2} GiB already in the .nxm), over the {:.2} GiB storage cap",
                    total as f64 / GIB,
                    existing_bytes as f64 / GIB,
                    max as f64 / GIB
                ));
            }
        }
        self.check_free(output_bytes, free_bytes)
    }

    /// Checks the result of a merge, fuse or LoRA merge BEFORE it is written.
    ///
    /// * `parameters` - parameters of the merged model.
    /// * `output_bytes` - tensor bytes the job writes.
    /// * `free_bytes` - free bytes on the output volume (`None` = unknown).
    ///
    /// # Errors
    /// A fixed message with the numbers that crossed the cap.
    ///
    /// # Security
    /// The same rules as [`Self::check_planned`]: refused before any write
    /// (`CWE-770`), and unknown free space with a floor set is a refusal
    /// (`CWE-636`).
    pub fn check_merged(
        &self,
        parameters: u64,
        output_bytes: u64,
        free_bytes: Option<u64>,
    ) -> Result<(), String> {
        if let Some(max) = self.max_parameters {
            if parameters > max {
                return Err(format!(
                    "merge refused: the merged model would have {:.2}B parameters, over the {:.2}B parameter cap",
                    parameters as f64 / 1e9,
                    max as f64 / 1e9
                ));
            }
        }
        if let Some(max) = self.max_storage_bytes {
            if output_bytes > max {
                return Err(format!(
                    "merge refused: the merged model would use {:.2} GiB on disk, over the {:.2} GiB growth storage cap",
                    output_bytes as f64 / GIB,
                    max as f64 / GIB
                ));
            }
        }
        self.check_free(output_bytes, free_bytes)
            .map_err(|e| e.replacen("growth refused", "merge refused", 1))
    }

    /// Checks that `need` more bytes fit while keeping the floor free.
    pub fn check_free(&self, need: u64, free_bytes: Option<u64>) -> Result<(), String> {
        if self.min_free_disk_bytes == 0 && need == 0 {
            return Ok(());
        }
        match free_bytes {
            // SECURITY: fail closed when the OS cannot tell us (CWE-636).
            None if self.min_free_disk_bytes > 0 => Err(
                "growth refused: free disk space could not be read (set min_free_disk_bytes to 0 to skip this check)".into(),
            ),
            None => Ok(()),
            Some(free) => {
                let want = need.saturating_add(self.min_free_disk_bytes);
                if free < want {
                    Err(format!(
                        "growth refused: needs {:.2} GiB plus {:.2} GiB kept free, but only {:.2} GiB is free on the output drive",
                        need as f64 / GIB,
                        self.min_free_disk_bytes as f64 / GIB,
                        free as f64 / GIB
                    ))
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Checks live in-use growth in billions of parameters (the Fourth Mode
    /// sweep / distributed bookkeeping, which has no byte figure).
    pub fn check_live_b(&self, current_b: f64, added_b: f64) -> Result<(), String> {
        if !current_b.is_finite() || !added_b.is_finite() || added_b < 0.0 {
            return Err("growth refused: growth deltas must be finite and non-negative".into());
        }
        if let Some(max) = self.max_parameters {
            let max_b = max as f64 / 1e9;
            let next = current_b + added_b;
            // A tiny epsilon keeps float rounding from refusing an exact fit.
            if next > max_b + 1e-9 {
                return Err(format!(
                    "growth refused: the model would grow to {next:.2}B parameters, over the {max_b:.2}B parameter cap"
                ));
            }
        }
        Ok(())
    }

    /// Checks a train / fine-tune job's checkpoint disk budget before it
    /// starts: it must fit under the storage cap and above the floor.
    pub fn check_training_disk(
        &self,
        disk_budget_bytes: u64,
        free_bytes: Option<u64>,
    ) -> Result<(), String> {
        if let Some(max) = self.max_storage_bytes {
            if disk_budget_bytes > max {
                return Err(format!(
                    "training refused: the job's {:.2} GiB disk budget is over the {:.2} GiB growth storage cap",
                    disk_budget_bytes as f64 / GIB,
                    max as f64 / GIB
                ));
            }
        }
        self.check_free(disk_budget_bytes, free_bytes)
            .map_err(|e| e.replacen("growth refused", "training refused", 1))
    }
}

/// Converts a GiB figure (CLI / env / UI) to bytes, refusing negatives,
/// NaN and absurd values (`CWE-20`).
pub fn gib_to_bytes(gib: f64) -> Result<u64, &'static str> {
    if !gib.is_finite() || gib < 0.0 || gib * GIB > MAX_BYTES_CAP as f64 {
        return Err("a GiB figure must be a finite number between 0 and 2^30");
    }
    Ok((gib * GIB).round() as u64)
}

/// Converts a billions-of-parameters figure to a count (`CWE-20`).
pub fn billions_to_params(b: f64) -> Result<u64, &'static str> {
    if !b.is_finite() || b <= 0.0 || b * 1e9 > MAX_PARAMETER_CAP as f64 {
        return Err("a parameter cap in billions must be a finite number above 0 and at most 1e6");
    }
    Ok((b * 1e9).round() as u64)
}

/// The policy file location: `NEXUS_GROWTH_LIMITS` when set, otherwise
/// `%APPDATA%\nexus\growth-limits.json` on Windows and
/// `$XDG_CONFIG_HOME/nexus/growth-limits.json` (or `~/.config/...`)
/// elsewhere. `None` when no location can be derived.
pub fn default_policy_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(ENV_POLICY_FILE) {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    }?;
    Some(base.join("nexus").join("growth-limits.json"))
}

/// Reads a policy file. A missing file is the default policy; anything else
/// that is not a small, regular, valid JSON file is an error (fail closed:
/// a broken policy never silently becomes "no caps").
///
/// # Security
/// `CWE-59`: symlinks are refused; `CWE-400`: 64 KiB cap; `CWE-20`:
/// `deny_unknown_fields` plus `validate`.
pub fn load_policy(path: &Path) -> Result<GrowthLimits, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(GrowthLimits::default()),
        Err(_) => return Err("the growth limits file could not be read".into()),
    };
    if !meta.file_type().is_file() {
        return Err("the growth limits file must be a regular file (not a link or folder)".into());
    }
    if meta.len() > MAX_POLICY_FILE_BYTES {
        return Err("the growth limits file is larger than 64 KiB".into());
    }
    let text = std::fs::read_to_string(path)
        .map_err(|_| "the growth limits file could not be read".to_string())?;
    let limits: GrowthLimits = serde_json::from_str(&text)
        .map_err(|e| format!("the growth limits file is not valid: {e}"))?;
    limits.validate().map_err(str::to_string)?;
    Ok(limits)
}

/// Writes a policy file atomically: `<path>.tmp-<pid>` created with
/// `create_new`, then renamed over `path` (`CWE-367`). The parent folder is
/// created when missing.
pub fn save_policy(path: &Path, limits: &GrowthLimits) -> Result<(), String> {
    use std::io::Write;
    limits.validate().map_err(str::to_string)?;
    if let Ok(m) = std::fs::symlink_metadata(path) {
        // SECURITY: never write through a link planted at the policy path (CWE-59).
        if !m.file_type().is_file() {
            return Err("the growth limits path is not a regular file".into());
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| "the growth limits path has no folder".to_string())?;
    std::fs::create_dir_all(parent)
        .map_err(|_| "the growth limits folder could not be created".to_string())?;
    let tmp = path.with_extension(format!("json.tmp-{}", std::process::id()));
    let body = serde_json::to_string_pretty(limits).map_err(|_| "internal: encode".to_string())?;
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err("the growth limits file could not be written".into());
    }
    Ok(())
}

/// Reads environment overrides (`NEXUS_GROWTH_MAX_PARAMS_B`,
/// `NEXUS_GROWTH_MAX_STORAGE_GIB`, `NEXUS_GROWTH_MIN_FREE_GIB`). The value
/// `none` (or `0` for the two caps) clears a cap. A malformed value is an
/// error, never ignored (fail closed).
pub fn env_overrides() -> Result<GrowthLimitOverrides, String> {
    let read = |k: &str| {
        std::env::var(k)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let mut o = GrowthLimitOverrides::default();
    if let Some(v) = read(ENV_MAX_PARAMS_B) {
        o.max_parameters = Some(
            parse_cap(&v, billions_to_params).map_err(|e| format!("{ENV_MAX_PARAMS_B}: {e}"))?,
        );
    }
    if let Some(v) = read(ENV_MAX_STORAGE_GIB) {
        o.max_storage_bytes =
            Some(storage_cap(&v).map_err(|e| format!("{ENV_MAX_STORAGE_GIB}: {e}"))?);
    }
    if let Some(v) = read(ENV_MIN_FREE_GIB) {
        o.min_free_disk_bytes =
            Some(size_setting(&v).map_err(|e| format!("{ENV_MIN_FREE_GIB}: {e}"))?);
    }
    Ok(o)
}

/// Reads a size setting: a bare number is GiB as before, `500MB` or `2TiB` is read with its unit (OMS-E4).
///
/// # Errors
/// Not a size, or above the cap.
/// SECURITY: a time or a rate where a size belongs is refused, never taken as GiB (CWE-1284).
fn size_setting(v: &str) -> Result<u64, String> {
    nexus_sheet::quantity::whole(v, "GiB", "B", 0, MAX_BYTES_CAP)
}

/// [`size_setting`] for a cap: `none` or `0` clears it.
fn storage_cap(v: &str) -> Result<Option<u64>, String> {
    if v.eq_ignore_ascii_case("none") || v == "0" {
        return Ok(None);
    }
    match size_setting(v)? {
        0 => Err("use none to clear the cap".into()),
        b => Ok(Some(b)),
    }
}

fn parse_cap(
    v: &str,
    conv: impl Fn(f64) -> Result<u64, &'static str>,
) -> Result<Option<u64>, &'static str> {
    if v.eq_ignore_ascii_case("none") || v == "0" {
        return Ok(None);
    }
    let n: f64 = v.parse().map_err(|_| "not a number (or none)")?;
    conv(n).map(Some)
}

/// Resolves the effective policy: defaults < policy file < environment <
/// explicit overrides (CLI flags). Returns the policy and the file used.
pub fn resolve(
    file: Option<&Path>,
    cli: &GrowthLimitOverrides,
) -> Result<(GrowthLimits, Option<PathBuf>), String> {
    let path = file.map(Path::to_path_buf).or_else(default_policy_path);
    let base = match &path {
        Some(p) => load_policy(p)?,
        None => GrowthLimits::default(),
    };
    let limits = base
        .with(&env_overrides()?)
        .map_err(str::to_string)?
        .with(cli)
        .map_err(str::to_string)?;
    Ok((limits, path))
}

/// Free bytes available to this (non-root) user on the volume holding
/// `path`. `None` when the OS call fails or the platform is unsupported.
pub fn free_disk_bytes(path: &Path) -> Option<u64> {
    imp::free_disk_bytes(path)
}

#[cfg(unix)]
mod imp {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    pub fn free_disk_bytes(path: &Path) -> Option<u64> {
        let c = CString::new(path.as_os_str().as_bytes()).ok()?;
        // SAFETY: `c` is a valid NUL-terminated string for the whole call and
        // `st` is a zeroed, correctly sized out-parameter that statvfs fills.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c.as_ptr(), &mut st) };
        if rc != 0 {
            return None;
        }
        // f_bavail = blocks available to unprivileged users (not f_bfree,
        // which includes the root reserve the user cannot use).
        (st.f_bavail as u64).checked_mul(st.f_frsize as u64)
    }
}

#[cfg(windows)]
mod imp {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    pub fn free_disk_bytes(path: &Path) -> Option<u64> {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut avail: u64 = 0;
        // SAFETY: `wide` is NUL-terminated and outlives the call; the two
        // unused out-parameters may be null per the API contract.
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut avail,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            None
        } else {
            Some(avail)
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    pub fn free_disk_bytes(_path: &Path) -> Option<u64> {
        None
    }
}

/// The folder whose volume an output lands on: the output's parent, or
/// the path itself when it is a folder.
pub fn volume_probe_dir(out: &Path) -> PathBuf {
    if out.is_dir() {
        return out.to_path_buf();
    }
    out.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Polls the free-space floor DURING a long write. Rate-limited so the OS
/// call runs at most once per `interval`.
pub struct DiskWatch {
    dir: PathBuf,
    floor: u64,
    interval: Duration,
    last: std::cell::Cell<Option<Instant>>,
}

impl DiskWatch {
    /// A watch on the volume of `dir` that trips below `floor` free bytes.
    pub fn new(dir: PathBuf, floor: u64) -> Self {
        Self {
            dir,
            floor,
            interval: Duration::from_millis(500),
            last: std::cell::Cell::new(None),
        }
    }

    /// `Some(cause)` when the floor was crossed (or free space became
    /// unreadable while a floor is set); `None` to keep going.
    pub fn check(&self) -> Option<&'static str> {
        if self.floor == 0 {
            return None;
        }
        let now = Instant::now();
        if let Some(t) = self.last.get() {
            if now.duration_since(t) < self.interval {
                return None;
            }
        }
        self.last.set(Some(now));
        match free_disk_bytes(&self.dir) {
            Some(f) if f >= self.floor => None,
            Some(_) => Some("growth stopped: free disk space fell below the growth limit floor"),
            // SECURITY: fail closed (CWE-636).
            None => Some("growth stopped: free disk space could not be read"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(p: Option<u64>, s: Option<u64>, f: u64) -> GrowthLimits {
        GrowthLimits {
            max_parameters: p,
            max_storage_bytes: s,
            min_free_disk_bytes: f,
        }
    }

    #[test]
    fn sizes_carry_their_unit_and_other_kinds_are_refused() {
        assert_eq!(size_setting("10"), Ok(10 << 30));
        assert_eq!(size_setting("500MB"), Ok(500_000_000));
        assert_eq!(storage_cap("2TiB"), Ok(Some(2 << 40)));
        assert_eq!(storage_cap("none"), Ok(None));
        assert_eq!(storage_cap("0"), Ok(None));
        for bad in ["10min", "10tok", "10GB/s", "-1", "lots", "0MB"] {
            assert!(storage_cap(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn default_has_only_the_free_floor() {
        let d = GrowthLimits::default();
        assert_eq!(d.max_parameters, None);
        assert_eq!(d.max_storage_bytes, None);
        assert_eq!(d.min_free_disk_bytes, DEFAULT_MIN_FREE_DISK_BYTES);
        d.validate().unwrap();
    }

    #[test]
    fn parameter_cap_refuses_over_and_allows_exact() {
        let l = caps(Some(600_000_000_000), None, 0);
        assert!(l
            .check_planned(600_000_000_000, 1, 0, Some(u64::MAX))
            .is_ok());
        let e = l
            .check_planned(600_000_000_001, 1, 0, Some(u64::MAX))
            .unwrap_err();
        assert!(e.contains("parameter cap"), "{e}");
    }

    #[test]
    fn storage_cap_counts_the_existing_composite() {
        let l = caps(None, Some(100), 0);
        assert!(l.check_planned(1, 60, 40, Some(u64::MAX)).is_ok());
        let e = l.check_planned(1, 61, 40, Some(u64::MAX)).unwrap_err();
        assert!(e.contains("storage cap"), "{e}");
    }

    #[test]
    fn merged_models_obey_both_caps_and_the_floor() {
        let l = caps(Some(100), Some(400), 10);
        assert!(l.check_merged(100, 400, Some(410)).is_ok());
        let e = l.check_merged(101, 400, Some(410)).unwrap_err();
        assert!(e.starts_with("merge refused") && e.contains("parameter cap"));
        let e = l.check_merged(100, 401, Some(u64::MAX)).unwrap_err();
        assert!(e.starts_with("merge refused") && e.contains("storage cap"));
        // The floor stays free, and an unreadable free figure is a refusal.
        assert!(l.check_merged(100, 400, Some(409)).is_err());
        let e = l.check_merged(100, 400, None).unwrap_err();
        assert!(e.starts_with("merge refused"), "{e}");
    }

    #[test]
    fn free_floor_fails_closed_when_unknown() {
        let l = caps(None, None, 10);
        assert!(l.check_planned(1, 5, 0, None).is_err());
        assert!(l.check_planned(1, 5, 0, Some(14)).is_err());
        assert!(l.check_planned(1, 5, 0, Some(15)).is_ok());
        // Floor 0 and unknown free space: allowed (the user turned it off).
        assert!(caps(None, None, 0).check_planned(1, 5, 0, None).is_ok());
    }

    #[test]
    fn live_growth_cap_in_billions() {
        let l = caps(Some(700_000_000_000), None, 0);
        assert!(l.check_live_b(600.0, 100.0).is_ok());
        assert!(l.check_live_b(600.0, 100.1).is_err());
        assert!(l.check_live_b(600.0, f64::NAN).is_err());
        assert!(l.check_live_b(600.0, -1.0).is_err());
        assert!(GrowthLimits::default().check_live_b(1e6, 1e6).is_ok());
    }

    #[test]
    fn training_disk_budget() {
        let l = caps(None, Some(4 << 30), 1 << 30);
        assert!(l.check_training_disk(4 << 30, Some(6 << 30)).is_ok());
        assert!(l
            .check_training_disk(5 << 30, Some(100 << 30))
            .unwrap_err()
            .starts_with("training refused"));
        assert!(l
            .check_training_disk(4 << 30, Some(4 << 30))
            .unwrap_err()
            .starts_with("training refused"));
    }

    #[test]
    fn validation_rejects_zero_and_huge() {
        assert!(caps(Some(0), None, 0).validate().is_err());
        assert!(caps(Some(MAX_PARAMETER_CAP + 1), None, 0)
            .validate()
            .is_err());
        // The messages name the real ceilings: 1e15 parameters, which is 1e6 billions.
        assert_eq!(MAX_PARAMETER_CAP, 10u64.pow(15));
        assert!(caps(Some(0), None, 0)
            .validate()
            .unwrap_err()
            .contains("1e15"));
        assert!(billions_to_params(1e6).is_ok());
        assert!(billions_to_params(1.1e6).unwrap_err().contains("1e6"));
        assert!(caps(None, Some(0), 0).validate().is_err());
        assert!(caps(None, None, MAX_BYTES_CAP + 1).validate().is_err());
        assert!(gib_to_bytes(-1.0).is_err());
        assert!(gib_to_bytes(f64::NAN).is_err());
        assert_eq!(gib_to_bytes(1.0).unwrap(), 1 << 30);
        assert_eq!(billions_to_params(1.5).unwrap(), 1_500_000_000);
        assert!(billions_to_params(0.0).is_err());
    }

    #[test]
    fn overrides_set_and_clear() {
        let l = GrowthLimits::default()
            .with(&GrowthLimitOverrides {
                max_parameters: Some(Some(7)),
                max_storage_bytes: Some(Some(9)),
                min_free_disk_bytes: Some(0),
            })
            .unwrap();
        assert_eq!(l, caps(Some(7), Some(9), 0));
        let c = l
            .with(&GrowthLimitOverrides {
                max_parameters: Some(None),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(c.max_parameters, None);
        assert_eq!(c.max_storage_bytes, Some(9));
    }

    #[test]
    fn policy_file_round_trip_and_rejects_bad_files() {
        let dir = std::env::temp_dir().join(format!("nexus-growth-limits-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = dir.join("sub").join("growth-limits.json");
        // Missing file = defaults.
        assert_eq!(load_policy(&p).unwrap(), GrowthLimits::default());
        let l = caps(Some(600_000_000_000), Some(400 << 30), 5 << 30);
        save_policy(&p, &l).unwrap();
        assert_eq!(load_policy(&p).unwrap(), l);
        // Overwrite works and leaves no temp file behind.
        save_policy(&p, &GrowthLimits::default()).unwrap();
        assert_eq!(std::fs::read_dir(p.parent().unwrap()).unwrap().count(), 1);
        // Unknown keys are refused (deny_unknown_fields).
        std::fs::write(&p, r#"{"max_parameters": 5, "max_paramters": 9}"#).unwrap();
        assert!(load_policy(&p).is_err());
        // Out-of-range values are refused.
        std::fs::write(&p, r#"{"max_parameters": 0}"#).unwrap();
        assert!(load_policy(&p).is_err());
        // Oversized files are refused.
        std::fs::write(&p, vec![b' '; (MAX_POLICY_FILE_BYTES + 1) as usize]).unwrap();
        assert!(load_policy(&p).is_err());
        #[cfg(unix)]
        {
            let t = dir.join("target.json");
            std::fs::write(&t, "{}").unwrap();
            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&t, &link).unwrap();
            assert!(load_policy(&link).is_err());
            assert!(save_policy(&link, &GrowthLimits::default()).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn free_space_is_readable_here() {
        let f = free_disk_bytes(&std::env::temp_dir());
        assert!(f.is_some_and(|b| b > 0));
        let w = DiskWatch::new(std::env::temp_dir(), u64::MAX);
        assert!(w.check().is_some());
        // Rate-limited: an immediate second poll does not call the OS again.
        assert!(w.check().is_none());
        assert!(DiskWatch::new(std::env::temp_dir(), 0).check().is_none());
    }
}
