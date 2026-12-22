// =============================================================================
// File: crates/nexus-share/src/licence.rs
// Purpose: licence redistribution rules for shared model weights (plan row CSH-22, section 9 "Licence violations",
//          decision CSH-D6): a full `model` package (weights seeded peer to peer) is only made or seeded when the
//          licence is known to allow redistribution; otherwise the model is listed **pointer-only** (signed manifest
//          + source link, no seeding). Licences that ask for attribution need a licence or notice file inside the
//          package. Also sizes install/fetch limits from a manifest, so large model files fetch without guessing.
// Inputs / trust boundaries: the SPDX licence id of a manifest (publisher-chosen, UNTRUSTED claim); the registry
//          `registry/unx-license-flags.json` compiled in (first-party, reviewed data).
// Outputs: `Ok` or a fixed refusal code; install limits.
// Security / compliance controls:
//   - Fail closed (CWE-636): an unknown, unlisted or `NOASSERTION` licence is pointer-only; so is any licence with
//     the `no-host` flag (a shared network may not serve it).
//   - Attribution (licence terms): `attribution` licences need LICENSE / LICENSE.md / LICENSE.txt / NOTICE / NOTICE.md
//     in the package.
//   - CWE-400: limits are derived from the signed file sizes plus a bounded overhead and capped at 4 TiB; every
//     block is still hashed against its CID, so a manifest cannot make a peer send more than it lists.
//   - Honest scope: the licence id is the publisher's claim; this check stops honest mistakes and makes a false
//     claim a signed, attributable statement; it is not legal advice. Gated sources (for example gated Hugging
//     Face repos) are the publisher's to mark with `--pointer-only`.
// Dependencies: serde_json; registry/unx-license-flags.json (include_str!).
// =============================================================================

//! Licence redistribution checks for model packages, and install limits from a manifest.

use serde_json::Value;

use crate::kinds::Kind;
use crate::manifest::Manifest;
use crate::publish::InstallLimits;

const REGISTRY: &str = include_str!("../../../registry/unx-license-flags.json");

/// File names that satisfy an attribution licence.
pub const NOTICE_FILES: &[&str] = &[
    "LICENSE",
    "LICENSE.md",
    "LICENSE.txt",
    "NOTICE",
    "NOTICE.md",
];

/// What a licence allows for full copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Redistribution {
    /// Full copies may be seeded; `needs_notice` asks for a licence or notice file in the package.
    Allowed { needs_notice: bool },
    /// Pointer-only listing; the reason code says why.
    PointerOnly(&'static str),
}

/// Looks up an SPDX id (or registry id) in the licence registry, case-insensitively.
pub fn flags(spdx: &str) -> Option<Vec<String>> {
    let v: Value = serde_json::from_str(REGISTRY).ok()?;
    let want = spdx.trim().to_ascii_lowercase();
    v["licenses"].as_array()?.iter().find_map(|l| {
        let id = l["id"].as_str().unwrap_or("").to_ascii_lowercase();
        let sp = l["spdx"].as_str().unwrap_or("").to_ascii_lowercase();
        (want == id || want == sp).then(|| {
            l["flags"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|f| f.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        })
    })
}

/// What `spdx` allows for full model copies.
pub fn redistribution(spdx: &str) -> Redistribution {
    let Some(f) = flags(spdx) else {
        // SECURITY: unlisted licence -> pointer-only (fail closed, CWE-636).
        return Redistribution::PointerOnly("licence_unknown");
    };
    let has = |x: &str| f.iter().any(|g| g == x);
    if has("unknown") {
        return Redistribution::PointerOnly("licence_unknown");
    }
    if has("no-host") {
        return Redistribution::PointerOnly("licence_no_host");
    }
    Redistribution::Allowed {
        needs_notice: has("attribution"),
    }
}

/// Checks a full (not pointer-only) package of `kind` with `licence` and content `paths` (relative).
///
/// # Errors
/// `licence_pointer_only:<reason>` (list it with `--pointer-only --source-url`), `licence_file_missing`.
pub fn check_full_copy<'a>(
    kind: Kind,
    licence: &str,
    mut paths: impl Iterator<Item = &'a str>,
) -> Result<(), String> {
    // CSH-22 models and CSH-26 datasets carry third-party content whose licence decides redistribution.
    if !matches!(kind, Kind::Model | Kind::Dataset) {
        return Ok(());
    }
    match redistribution(licence) {
        Redistribution::PointerOnly(r) => Err(format!("licence_pointer_only:{r}")),
        Redistribution::Allowed { needs_notice: true } => {
            if paths.any(|p| NOTICE_FILES.contains(&p)) {
                Ok(())
            } else {
                Err("licence_file_missing".into())
            }
        }
        Redistribution::Allowed { .. } => Ok(()),
    }
}

/// May this verified package be seeded (served to peers)? Pointer-only packages have nothing to seed.
///
/// # Errors
/// `pointer_only`, plus the codes of [`check_full_copy`].
pub fn may_seed(m: &Manifest) -> Result<(), String> {
    if m.pointer_only {
        return Err("pointer_only".into());
    }
    check_full_copy(m.kind, &m.licence, m.files.iter().map(|f| f.path.as_str()))
}

/// Install / fetch limits sized from the manifest's signed file sizes (at least the small-item default).
pub fn limits_for(m: &Manifest) -> InstallLimits {
    const CAP: u64 = 4 << 40;
    let total: u64 = m
        .files
        .iter()
        .map(|f| f.bytes)
        .fold(0u64, u64::saturating_add);
    let mut lim = InstallLimits::default();
    // UnixFS chunks of 256 KiB plus DAG nodes: 2 % + 64 MiB overhead is generous; capped (CWE-400).
    let want = total
        .saturating_add(total / 50)
        .saturating_add(64 << 20)
        .min(CAP);
    if want > lim.max_total_bytes {
        lim.max_total_bytes = want;
        let blocks = want / (256 * 1024) + want / (256 * 1024) / 10 + 4096;
        lim.max_blocks = usize::try_from(blocks)
            .unwrap_or(usize::MAX)
            .max(lim.max_blocks);
    }
    lim
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_rules() {
        assert_eq!(
            redistribution("Apache-2.0"),
            Redistribution::Allowed { needs_notice: true }
        );
        assert_eq!(
            redistribution("CC0-1.0"),
            Redistribution::Allowed {
                needs_notice: false
            }
        );
        assert_eq!(
            redistribution("LicenseRef-MNPL-0.1"),
            Redistribution::PointerOnly("licence_no_host")
        );
        assert_eq!(
            redistribution("NOASSERTION"),
            Redistribution::PointerOnly("licence_unknown")
        );
        assert_eq!(
            redistribution("LicenseRef-Made-Up"),
            Redistribution::PointerOnly("licence_unknown")
        );
        // Registry ids work too (case-insensitive).
        assert_eq!(
            redistribution("llama3.2"),
            Redistribution::Allowed { needs_notice: true }
        );
    }

    #[test]
    fn full_copy_checks() {
        let ok = ["model.gguf", "LICENSE"];
        assert!(check_full_copy(Kind::Model, "MIT", ok.iter().copied()).is_ok());
        assert_eq!(
            check_full_copy(Kind::Model, "MIT", ["model.gguf"].iter().copied()).unwrap_err(),
            "licence_file_missing"
        );
        assert!(check_full_copy(Kind::Model, "CC0-1.0", ["model.gguf"].iter().copied()).is_ok());
        assert_eq!(
            check_full_copy(Kind::Model, "NOASSERTION", ok.iter().copied()).unwrap_err(),
            "licence_pointer_only:licence_unknown"
        );
        // Other kinds are not weights: no change.
        assert!(check_full_copy(Kind::Skill, "NOASSERTION", ok.iter().copied()).is_ok());
    }
}
