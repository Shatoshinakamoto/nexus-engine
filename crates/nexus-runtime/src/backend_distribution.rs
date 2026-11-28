//! Backend distribution (`UNX-RUN-23`).
//!
//! Security: NIST SP 800-53 CM-14, SI-7, CWE-345, CWE-200 (explicit install approval, SHA-256 pinning, quarantine on mismatch).
//!
//! Purpose: the catalogue of installable backend packages with version,
//! platform, accelerator, digest and signature; install on demand **with
//! approval**; pinning and rollback; one platform support table that
//! gates and tests cite.
//!
//! # What is implemented here
//! - [`BackendPackage`] — one catalogue entry: which backend, which
//!   version, which platform (`linux-x86_64`, `windows-x86_64`,
//!   `macos-aarch64`, ...), which accelerator (`cpu`, `cuda`, `vulkan`,
//!   `metal`), the SHA-256 of the package artefact, the SHA-256 of its
//!   detached signature, and the size.
//! - [`plan_install`] — builds an [`InstallPlan`] for a request: the
//!   package must exist in the catalogue, the request must carry the
//!   user's approval (`UNX-D6`: install on demand **with approval**), the
//!   caller must present the downloaded artefact's digest **before**
//!   anything is executed, and the digest must match the catalogue pin.
//!   Every refusal names its reason.
//! - [`InstalledRegistry`] — the pinned install records
//!   (`installed.json` next to the backend root): id, version, platform,
//!   accelerator, digest, install time and the state
//!   (`active`/`quarantined`/`rolled-back`/`removed`). One install per
//!   (backend, platform, accelerator); a new install of the same slot
//!   keeps the previous record as the rollback pin.
//! - [`verify_installed`] — re-digests the installed artefact; a
//!   mismatch **quarantines** the record (the binary is not trusted until
//!   re-installed) instead of failing open.
//! - [`rollback`] — swaps the slot back to the previous pin (the
//!   previous artefact must still digest to its recorded value);
//!   refuses when there is no previous pin.
//! - [`platform_support_table`] — one row per (backend, platform,
//!   accelerator) in the catalogue: the single table the gates and tests
//!   cite, computed from the catalogue so it cannot drift from it.
//!
//! # Security
//! - Nothing here downloads or executes: the caller fetches the artefact
//!   out of band, presents its digest, and the plan verifies the pin.
//!   Execution happens through the backend catalog's
//!   `user-installed-isolated` connection mode only (`UNX-D6`), never by
//!   this module.
//! - Digest mismatches quarantine, never delete (evidence survives).
//! - The registry never stores absolute paths (CWE-200): it stores the
//!   artefact digest and the relative slot name.
//! - The signature digest is carried so the verifier can check the
//!   detached signature against it at install time; a package without a
//!   signature is installable only in `allow_unsigned` mode, which the
//!   desktop never sets by default.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The installed-registry file name, relative to the backend root.
pub const REGISTRY_FILE: &str = "installed-backends.json";

/// One catalogue entry: a published backend package descriptor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackendPackage {
    /// The backend id this package installs (must match a backend
    /// catalog entry's `id`).
    pub backend_id: String,
    /// The package version (semver-ish, no spaces).
    pub version: String,
    /// `linux-x86_64`, `linux-aarch64`, `windows-x86_64`, `macos-x86_64`,
    /// `macos-aarch64`.
    pub platform: String,
    /// `cpu`, `cuda`, `vulkan`, `metal`, `rocm`.
    pub accelerator: String,
    /// SHA-256 of the package artefact (the pin).
    pub sha256: String,
    /// SHA-256 of the detached signature over the artefact.
    pub signature_sha256: Option<String>,
    /// Artefact size in bytes (the download's honesty check).
    pub size_bytes: u64,
    /// Minimum runtime version this package needs.
    #[serde(default)]
    pub min_runtime_version: Option<String>,
}

/// The catalogue: every published package, plus the declared backends
/// that have no package yet (honesty: `UNX-D6` - declared, not bundled,
/// and the descriptor is pending the first release).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct BackendPackageCatalog {
    /// Packages that are actually published (digests present).
    #[serde(default)]
    pub packages: Vec<BackendPackage>,
    /// Backend ids declared in the backend catalog that have no package
    /// descriptor yet.
    #[serde(default)]
    pub declared_without_package: Vec<String>,
}

impl BackendPackageCatalog {
    /// Finds the exact package for (id, version, platform, accelerator).
    pub fn find(
        &self,
        backend_id: &str,
        version: &str,
        platform: &str,
        accelerator: &str,
    ) -> Option<&BackendPackage> {
        self.packages.iter().find(|p| {
            p.backend_id == backend_id
                && p.version == version
                && p.platform == platform
                && p.accelerator == accelerator
        })
    }

    /// The platform support table: one row per package, plus one honest
    /// row per declared backend without a package. This is the table the
    /// gates and tests cite.
    pub fn platform_support_table(&self) -> Vec<SupportRow> {
        let mut rows: Vec<SupportRow> = self
            .packages
            .iter()
            .map(|p| SupportRow {
                backend_id: p.backend_id.clone(),
                platform: p.platform.clone(),
                accelerator: p.accelerator.clone(),
                version: Some(p.version.clone()),
                digest_present: !p.sha256.is_empty(),
                signature_present: p.signature_sha256.is_some(),
                status: "packaged".into(),
            })
            .collect();
        for id in &self.declared_without_package {
            rows.push(SupportRow {
                backend_id: id.clone(),
                platform: "declared".into(),
                accelerator: "declared".into(),
                version: None,
                digest_present: false,
                signature_present: false,
                status: "descriptor-pending".into(),
            });
        }
        rows.sort_by(|a, b| {
            (&a.backend_id, &a.platform, &a.accelerator).cmp(&(
                &b.backend_id,
                &b.platform,
                &b.accelerator,
            ))
        });
        rows
    }
}

/// One row of the platform support table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SupportRow {
    pub backend_id: String,
    pub platform: String,
    pub accelerator: String,
    pub version: Option<String>,
    pub digest_present: bool,
    pub signature_present: bool,
    /// `packaged` or `descriptor-pending`.
    pub status: String,
}

/// An install request from the desktop or CLI.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct InstallRequest {
    pub backend_id: String,
    pub version: String,
    pub platform: String,
    pub accelerator: String,
    /// The user approved this install (`UNX-D6`). `false` refuses.
    pub approved_by_user: bool,
    /// The SHA-256 of the artefact the caller downloaded (presented
    /// before anything is executed).
    pub artefact_sha256: String,
    /// The artefact size as downloaded.
    pub artefact_size_bytes: u64,
    /// Unsigned installs are refused unless explicitly allowed (the
    /// desktop never sets this by default).
    #[serde(default)]
    pub allow_unsigned: bool,
}

/// An install plan: what will be recorded, where, and under which pin.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct InstallPlan {
    pub package: BackendPackage,
    /// The relative slot name (never an absolute path; CWE-200).
    pub slot: String,
    /// The digest the installed artefact will be verified against.
    pub pinned_sha256: String,
    /// The registry record that will be written on
    /// [`InstalledRegistry::commit`].
    pub record: InstalledRecord,
}

/// A refusal with the named reason.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct InstallRefusal {
    /// `approval`, `catalog`, `digest`, `size`, `signature`, `state`.
    pub field: &'static str,
    pub reason: String,
}

/// The install state of one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstallState {
    Active,
    Quarantined,
    RolledBack,
    Removed,
}

/// One pinned install record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InstalledRecord {
    pub backend_id: String,
    pub version: String,
    pub platform: String,
    pub accelerator: String,
    pub sha256: String,
    pub installed_at_epoch: u64,
    pub state: InstallState,
    /// The previous pin this record replaced (rollback target).
    #[serde(default)]
    pub previous_sha256: Option<String>,
}

/// The pinned install registry (`installed-backends.json`).
#[derive(Debug, Default)]
pub struct InstalledRegistry {
    entries: Vec<InstalledRecord>,
    path: Option<PathBuf>,
}

impl InstalledRegistry {
    /// Loads (or creates) the registry at `backend_root/REGISTRY_FILE`.
    pub fn load(backend_root: &Path) -> Self {
        let path = backend_root.join(REGISTRY_FILE);
        let entries = fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Vec<InstalledRecord>>(&raw).ok())
            .unwrap_or_default();
        Self {
            entries,
            path: Some(path),
        }
    }

    /// The records, newest first.
    pub fn records(&self) -> &[InstalledRecord] {
        &self.entries
    }

    /// The active record of one (backend, platform, accelerator) slot.
    pub fn active_of(
        &self,
        backend_id: &str,
        platform: &str,
        accelerator: &str,
    ) -> Option<&InstalledRecord> {
        self.entries.iter().find(|r| {
            r.backend_id == backend_id
                && r.platform == platform
                && r.accelerator == accelerator
                && r.state == InstallState::Active
        })
    }

    fn persist(&self) {
        if let Some(path) = &self.path {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(json) = serde_json::to_string_pretty(&self.entries) {
                let _ = fs::write(path, json);
            }
        }
    }

    fn now_epoch() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Commits an approved, digest-verified plan: the previous active
    /// pin (if any) is kept on the new record as the rollback target.
    pub fn commit(&mut self, plan: &InstallPlan) -> InstalledRecord {
        let previous = self
            .active_of(
                &plan.package.backend_id,
                &plan.package.platform,
                &plan.package.accelerator,
            )
            .map(|r| r.sha256.clone());
        // Demote the previous active record (it stays as evidence).
        for r in self.entries.iter_mut() {
            if r.backend_id == plan.package.backend_id
                && r.platform == plan.package.platform
                && r.accelerator == plan.package.accelerator
                && r.state == InstallState::Active
            {
                r.state = InstallState::Removed;
            }
        }
        let record = InstalledRecord {
            backend_id: plan.package.backend_id.clone(),
            version: plan.package.version.clone(),
            platform: plan.package.platform.clone(),
            accelerator: plan.package.accelerator.clone(),
            sha256: plan.pinned_sha256.clone(),
            installed_at_epoch: Self::now_epoch(),
            state: InstallState::Active,
            previous_sha256: previous,
        };
        self.entries.push(record.clone());
        self.persist();
        record
    }

    /// Verifies the installed artefact against its pin: the caller passes
    /// the digest of the file actually on disk. A mismatch **quarantines**
    /// the record (fail closed) and returns the refusal; a hit keeps it
    /// active.
    pub fn verify_installed(
        &mut self,
        backend_id: &str,
        platform: &str,
        accelerator: &str,
        on_disk_sha256: &str,
        on_disk_size: u64,
        catalogue_size: Option<u64>,
    ) -> Result<InstalledRecord, InstallRefusal> {
        let idx = self.entries.iter().position(|r| {
            r.backend_id == backend_id
                && r.platform == platform
                && r.accelerator == accelerator
                && r.state == InstallState::Active
        });
        let idx = idx.ok_or_else(|| InstallRefusal {
            field: "state",
            reason: format!("no active install of {backend_id} on {platform}/{accelerator}"),
        })?;
        if on_disk_sha256 != self.entries[idx].sha256 {
            self.entries[idx].state = InstallState::Quarantined;
            let reason = format!(
                "installed artefact digest {on_disk} does not match the pin {pinned}; the record is quarantined",
                on_disk = on_disk_sha256,
                pinned = self.entries[idx].sha256
            );
            self.persist();
            return Err(InstallRefusal {
                field: "digest",
                reason,
            });
        }
        if let Some(expected) = catalogue_size {
            if expected != on_disk_size {
                self.entries[idx].state = InstallState::Quarantined;
                let reason = format!(
                    "installed artefact size {on_disk} B does not match the catalogue's {expected} B; the record is quarantined",
                    on_disk = on_disk_size,
                    expected = expected
                );
                self.persist();
                return Err(InstallRefusal {
                    field: "size",
                    reason,
                });
            }
        }
        Ok(self.entries[idx].clone())
    }

    /// Rolls the slot back to the previous pin. The previous artefact is
    /// re-verified against its recorded digest (the caller passes the
    /// digest of the file that is on disk now); without a previous pin
    /// the rollback is refused with a reason.
    pub fn rollback(
        &mut self,
        backend_id: &str,
        platform: &str,
        accelerator: &str,
        previous_artefact_on_disk_sha256: &str,
    ) -> Result<InstalledRecord, InstallRefusal> {
        let idx = self.entries.iter().position(|r| {
            r.backend_id == backend_id
                && r.platform == platform
                && r.accelerator == accelerator
                && r.state == InstallState::Active
        });
        let idx = idx.ok_or_else(|| InstallRefusal {
            field: "state",
            reason: format!(
                "no active install of {backend_id} on {platform}/{accelerator} to roll back"
            ),
        })?;
        let previous = self.entries[idx]
            .previous_sha256
            .clone()
            .ok_or_else(|| InstallRefusal {
                field: "state",
                reason: "the active record has no previous pin; there is nothing to roll back to"
                    .into(),
            })?;
        if previous_artefact_on_disk_sha256 != previous {
            return Err(InstallRefusal {
                field: "digest",
                reason: format!(
                    "the previous artefact on disk {got} does not match the previous pin {want}; refusing to activate it",
                    got = previous_artefact_on_disk_sha256,
                    want = previous
                ),
            });
        }
        let version = self
            .entries
            .iter()
            .find(|r| r.sha256 == previous)
            .map(|r| r.version.clone())
            .unwrap_or_default();
        self.entries[idx].state = InstallState::RolledBack;
        let record = InstalledRecord {
            backend_id: backend_id.to_string(),
            version,
            platform: platform.to_string(),
            accelerator: accelerator.to_string(),
            sha256: previous,
            installed_at_epoch: Self::now_epoch(),
            state: InstallState::Active,
            previous_sha256: None,
        };
        self.entries.push(record.clone());
        self.persist();
        Ok(record)
    }
}

/// Builds the install plan for `request` against `catalog`. Pure: no
/// download, no execution, no filesystem write.
///
/// # Errors
/// An [`InstallRefusal`] naming `approval`, `catalog`, `signature`,
/// `digest` or `size` as the refusing field.
pub fn plan_install(
    catalog: &BackendPackageCatalog,
    request: &InstallRequest,
    current_runtime_version: &str,
) -> Result<InstallPlan, InstallRefusal> {
    if !request.approved_by_user {
        return Err(InstallRefusal {
            field: "approval",
            reason: "install on demand requires the user's approval (UNX-D6); nothing is planned without it".into(),
        });
    }
    let package = catalog
        .find(
            &request.backend_id,
            &request.version,
            &request.platform,
            &request.accelerator,
        )
        .ok_or_else(|| InstallRefusal {
            field: "catalog",
            reason: format!(
                "no package {} {} for {}/{} in the catalogue (a declared backend without a descriptor is not installable yet)",
                request.backend_id, request.version, request.platform, request.accelerator
            ),
        })?;
    if package.sha256.is_empty() {
        return Err(InstallRefusal {
            field: "catalog",
            reason:
                "the catalogue entry carries no digest; refusing to plan an unverifiable install"
                    .into(),
        });
    }
    if package.signature_sha256.is_none() && !request.allow_unsigned {
        return Err(InstallRefusal {
            field: "signature",
            reason:
                "the package has no recorded signature and unsigned installs are refused by default"
                    .into(),
        });
    }
    if let Some(min) = &package.min_runtime_version {
        if version_lt(current_runtime_version, min) {
            return Err(InstallRefusal {
                field: "state",
                reason: format!(
                    "the runtime {current_runtime_version} is older than the package's minimum {min}"
                ),
            });
        }
    }
    if request.artefact_sha256 != package.sha256 {
        return Err(InstallRefusal {
            field: "digest",
            reason: format!(
                "the downloaded artefact {} does not match the catalogue pin {}",
                request.artefact_sha256, package.sha256
            ),
        });
    }
    if request.artefact_size_bytes != package.size_bytes {
        return Err(InstallRefusal {
            field: "size",
            reason: format!(
                "the downloaded artefact is {} B, the catalogue says {} B",
                request.artefact_size_bytes, package.size_bytes
            ),
        });
    }
    let slot = format!(
        "backends/{}/{}-{}-{}",
        request.backend_id, request.version, request.platform, request.accelerator
    );
    let record = InstalledRecord {
        backend_id: request.backend_id.clone(),
        version: request.version.clone(),
        platform: request.platform.clone(),
        accelerator: request.accelerator.clone(),
        sha256: package.sha256.clone(),
        installed_at_epoch: 0, // set by commit
        state: InstallState::Active,
        previous_sha256: None,
    };
    Ok(InstallPlan {
        package: package.clone(),
        slot,
        pinned_sha256: package.sha256.clone(),
        record,
    })
}

/// Minimum-version comparison over dotted numeric versions:
/// `1.9.0 < 1.10.0` numerically, and a prerelease suffix (`-rc1`) sorts
/// before the bare release.
pub fn version_lt(a: &str, b: &str) -> bool {
    let parse = |v: &str| -> (Vec<u64>, Option<String>) {
        let mut nums = Vec::new();
        let mut pre = None;
        for part in v.split('.') {
            let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
            let rest: String = part.chars().skip_while(|c| c.is_ascii_digit()).collect();
            nums.push(digits.parse::<u64>().unwrap_or(0));
            let rest = rest.trim().to_ascii_lowercase();
            if !rest.is_empty() {
                pre = Some(rest.trim_start_matches('-').to_string());
            }
        }
        (nums, pre)
    };
    let (na, pre_a) = parse(a);
    let (nb, pre_b) = parse(b);
    for i in 0..na.len().max(nb.len()) {
        let xa = na.get(i).copied().unwrap_or(0);
        let xb = nb.get(i).copied().unwrap_or(0);
        if xa != xb {
            return xa < xb;
        }
    }
    match (pre_a.as_deref(), pre_b.as_deref()) {
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (Some(x), Some(y)) => x < y,
        (None, None) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(backend: &str, version: &str, platform: &str, accel: &str) -> BackendPackage {
        BackendPackage {
            backend_id: backend.into(),
            version: version.into(),
            platform: platform.into(),
            accelerator: accel.into(),
            sha256: "aa".repeat(32),
            signature_sha256: Some("bb".repeat(32)),
            size_bytes: 1_000_000,
            min_runtime_version: None,
        }
    }

    fn catalog() -> BackendPackageCatalog {
        BackendPackageCatalog {
            packages: vec![
                pkg("llama-cpp-isolated", "1.0.0", "linux-x86_64", "cpu"),
                pkg("llama-cpp-isolated", "1.0.0", "windows-x86_64", "cpu"),
                pkg("sd-cpp-isolated", "0.9.0", "linux-x86_64", "cuda"),
            ],
            declared_without_package: vec!["whisper-piper-isolated".into()],
        }
    }

    fn req() -> InstallRequest {
        InstallRequest {
            backend_id: "llama-cpp-isolated".into(),
            version: "1.0.0".into(),
            platform: "linux-x86_64".into(),
            accelerator: "cpu".into(),
            approved_by_user: true,
            artefact_sha256: "aa".repeat(32),
            artefact_size_bytes: 1_000_000,
            allow_unsigned: false,
        }
    }

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("nexus-dist-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn install_requires_approval_and_a_matching_pin() {
        let cat = catalog();
        let mut r = req();
        r.approved_by_user = false;
        let err = plan_install(&cat, &r, "0.5.0").unwrap_err();
        assert_eq!(err.field, "approval");
        assert!(err.reason.contains("UNX-D6"));

        let mut r = req();
        r.artefact_sha256 = "cc".repeat(32);
        let err = plan_install(&cat, &r, "0.5.0").unwrap_err();
        assert_eq!(err.field, "digest");
        assert!(err.reason.contains("does not match the catalogue pin"));

        let mut r = req();
        r.artefact_size_bytes = 999;
        let err = plan_install(&cat, &r, "0.5.0").unwrap_err();
        assert_eq!(err.field, "size");

        // Unknown package (declared without descriptor).
        let mut r = req();
        r.backend_id = "whisper-piper-isolated".into();
        let err = plan_install(&cat, &r, "0.5.0").unwrap_err();
        assert_eq!(err.field, "catalog");
        assert!(err.reason.contains("without a descriptor"));

        // Unsigned packages refuse without allow_unsigned.
        let mut cat2 = catalog();
        cat2.packages[0].signature_sha256 = None;
        let err = plan_install(&cat2, &req(), "0.5.0").unwrap_err();
        assert_eq!(err.field, "signature");
        let mut r = req();
        r.allow_unsigned = true;
        assert!(plan_install(&cat2, &r, "0.5.0").is_ok());

        // The good plan pins the digest and a relative slot.
        let plan = plan_install(&cat, &req(), "0.5.0").unwrap();
        assert_eq!(plan.pinned_sha256, "aa".repeat(32));
        assert!(plan.slot.starts_with("backends/llama-cpp-isolated/"));
        // The slot is relative, never absolute (CWE-200).
        assert!(!plan.slot.starts_with('/'));
    }

    #[test]
    fn commit_pins_keeps_the_previous_pin_and_persists() {
        let tmp = TempDir::new("pin");
        let cat = catalog();
        let plan = plan_install(&cat, &req(), "0.5.0").unwrap();
        let mut reg = InstalledRegistry::load(&tmp.0);
        let record = reg.commit(&plan);
        assert_eq!(record.state, InstallState::Active);
        assert!(record.previous_sha256.is_none());
        // A second install of the same slot keeps the first as rollback pin.
        let mut cat2 = catalog();
        cat2.packages[0].sha256 = "dd".repeat(32);
        let mut r = req();
        r.artefact_sha256 = "dd".repeat(32);
        let plan2 = plan_install(&cat2, &r, "0.5.0").unwrap();
        let record2 = reg.commit(&plan2);
        assert_eq!(record2.previous_sha256, Some("aa".repeat(32)));
        assert_eq!(
            reg.active_of("llama-cpp-isolated", "linux-x86_64", "cpu")
                .unwrap()
                .sha256,
            "dd".repeat(32)
        );
        // The registry persisted and reloads with both records.
        let reloaded = InstalledRegistry::load(&tmp.0);
        assert_eq!(reloaded.records().len(), 2);
        // The persisted file carries no absolute paths.
        let raw = fs::read_to_string(tmp.0.join(REGISTRY_FILE)).unwrap();
        assert!(!raw.contains(&tmp.0.to_string_lossy().to_string()));
    }

    #[test]
    fn verify_quarantines_on_a_digest_mismatch() {
        let tmp = TempDir::new("verify");
        let cat = catalog();
        let plan = plan_install(&cat, &req(), "0.5.0").unwrap();
        let mut reg = InstalledRegistry::load(&tmp.0);
        reg.commit(&plan);
        // Matching digest: stays active.
        let ok = reg
            .verify_installed(
                "llama-cpp-isolated",
                "linux-x86_64",
                "cpu",
                &"aa".repeat(32),
                1_000_000,
                Some(1_000_000),
            )
            .unwrap();
        assert_eq!(ok.state, InstallState::Active);
        // Wrong digest: quarantined, fail closed.
        let err = reg
            .verify_installed(
                "llama-cpp-isolated",
                "linux-x86_64",
                "cpu",
                &"ee".repeat(32),
                1_000_000,
                Some(1_000_000),
            )
            .unwrap_err();
        assert_eq!(err.field, "digest");
        assert!(err.reason.contains("quarantined"));
        assert_eq!(
            reg.active_of("llama-cpp-isolated", "linux-x86_64", "cpu"),
            None
        );
        // Size mismatch quarantines too.
        let plan = plan_install(&cat, &req(), "0.5.0").unwrap();
        reg.commit(&plan);
        let err = reg
            .verify_installed(
                "llama-cpp-isolated",
                "linux-x86_64",
                "cpu",
                &"aa".repeat(32),
                42,
                Some(1_000_000),
            )
            .unwrap_err();
        assert_eq!(err.field, "size");
    }

    #[test]
    fn rollback_restores_the_previous_pin_and_refuses_without_one() {
        let tmp = TempDir::new("rollback");
        let cat = catalog();
        let mut reg = InstalledRegistry::load(&tmp.0);
        // Rollback with no active install refuses.
        let err = reg
            .rollback(
                "llama-cpp-isolated",
                "linux-x86_64",
                "cpu",
                &"aa".repeat(32),
            )
            .unwrap_err();
        assert_eq!(err.field, "state");
        // Install 1.0.0 then 1.1.0, then roll back to 1.0.0.
        let plan1 = plan_install(&cat, &req(), "0.5.0").unwrap();
        reg.commit(&plan1);
        let mut cat2 = catalog();
        cat2.packages[0] = pkg("llama-cpp-isolated", "1.1.0", "linux-x86_64", "cpu");
        cat2.packages[0].sha256 = "dd".repeat(32);
        let mut r = req();
        r.version = "1.1.0".into();
        r.artefact_sha256 = "dd".repeat(32);
        let plan2 = plan_install(&cat2, &r, "0.5.0").unwrap();
        reg.commit(&plan2);
        assert_eq!(
            reg.active_of("llama-cpp-isolated", "linux-x86_64", "cpu")
                .unwrap()
                .version,
            "1.1.0"
        );
        // The previous artefact must digest to its pin before activation.
        let err = reg
            .rollback(
                "llama-cpp-isolated",
                "linux-x86_64",
                "cpu",
                &"ff".repeat(32),
            )
            .unwrap_err();
        assert_eq!(err.field, "digest");
        assert!(err.reason.contains("refusing to activate"));
        let rolled = reg
            .rollback(
                "llama-cpp-isolated",
                "linux-x86_64",
                "cpu",
                &"aa".repeat(32),
            )
            .unwrap();
        assert_eq!(rolled.version, "1.0.0");
        assert_eq!(rolled.sha256, "aa".repeat(32));
        assert_eq!(
            reg.active_of("llama-cpp-isolated", "linux-x86_64", "cpu")
                .unwrap()
                .version,
            "1.0.0"
        );
    }

    #[test]
    fn the_support_table_covers_every_package_and_every_declared_backend() {
        let cat = catalog();
        let table = cat.platform_support_table();
        let packaged: Vec<&SupportRow> = table.iter().filter(|r| r.status == "packaged").collect();
        assert_eq!(packaged.len(), cat.packages.len());
        assert!(packaged
            .iter()
            .all(|r| r.digest_present && r.signature_present));
        let pending: Vec<&SupportRow> = table
            .iter()
            .filter(|r| r.status == "descriptor-pending")
            .collect();
        assert_eq!(pending.len(), cat.declared_without_package.len());
        assert_eq!(pending[0].backend_id, "whisper-piper-isolated");
        assert!(!pending[0].digest_present);
    }

    #[test]
    fn version_comparison_is_numeric() {
        assert!(version_lt("1.9.0", "1.10.0"));
        assert!(!version_lt("1.10.0", "1.9.0"));
        assert!(version_lt("0.5.0", "0.5.1"));
        assert!(!version_lt("1.0.0", "1.0.0"));
        assert!(version_lt("1.0.0", "1.0.1"));
        // Semver rule: a prerelease sorts before the bare release.
        assert!(version_lt("1.0.0-rc1", "1.0.0"));
        assert!(!version_lt("1.0.0", "1.0.0-rc1"));
    }
}
