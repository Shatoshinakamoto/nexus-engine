// =============================================================================
// File: crates/nexus-bench/src/profile.rs
// Purpose: model types (signatures), families and the published axis weight profiles used by the type and universal
//          scores (plan rows NBS-1/NBS-3, sections 4-6). Compiled in from data/profiles-v1.json.
// Inputs / trust boundaries: the JSON is part of the source tree; still validated at load (CWE-20).
// Outputs: `Profiles` with per-signature axis weights, the family of each signature and the formula constants.
// Security controls: CWE-20 (known names only, weights and constants range-checked), CWE-400 (bounded sizes);
//          NIST SI-10 input validation.
// Dependencies: serde_json.
// =============================================================================

//! Signatures, families and weight profiles.

use std::collections::BTreeMap;

use serde::Deserialize;

/// Capability axes (plan section 5).
pub const AXES: &[&str] = &[
    "knowledge",
    "reasoning",
    "math",
    "coding",
    "agents",
    "instruction",
    "long_context",
    "language",
    "creativity",
    "perception",
    "alignment",
    "fidelity",
    "consistency",
    "editing",
    "retrieval",
    "truthfulness",
    "safety",
    "preference",
    "cross_modal",
];

/// Model types (plan section 4). `xmodal` holds the cross-modal tasks of any-to-any models.
pub const SIGNATURES: &[&str] = &[
    "t2t", "it2t", "a2t", "t2i", "it2i", "t2v", "i2v", "t2a", "t23d", "i23d", "embed", "xmodal",
];

/// Profiles format id.
pub const FORMAT: &str = "nexus-bench-profiles-v1";

const BUILTIN: &str = include_str!("../data/profiles-v1.json");

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureProfile {
    pub family: String,
    /// Axis -> weight in thousandths. Weight 0 = shown but not counted.
    pub axes: BTreeMap<String, u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profiles {
    pub format: String,
    pub scoring_version: String,
    /// Power mean exponent p in thousandths (plan: 500).
    pub power_p_milli: u32,
    /// Breadth exponent beta in thousandths (plan: 250).
    pub beta_milli: u32,
    /// Competence threshold tau in thousandths (plan: 500).
    pub tau_milli: u32,
    /// Families counted in breadth (the cross-modal family is not one of them).
    pub families: Vec<String>,
    pub signatures: BTreeMap<String, SignatureProfile>,
}

impl Profiles {
    /// Parses and checks a profiles file.
    ///
    /// # Errors
    /// `bad_json`, `bad_format`, `bad_constant`, `unknown_signature`, `unknown_axis`, `bad_weight`, `bad_family`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let p: Profiles = serde_json::from_str(text).map_err(|_| "bad_json")?;
        if p.format != FORMAT {
            return Err("bad_format".into());
        }
        // SECURITY: formula constants inside sane ranges, so a bad edit cannot divide by zero (CWE-369).
        if !(1..=1000).contains(&p.power_p_milli)
            || p.beta_milli > 1000
            || !(1..=1000).contains(&p.tau_milli)
            || p.families.is_empty()
            || p.families.len() > 32
        {
            return Err("bad_constant".into());
        }
        for (s, sp) in &p.signatures {
            if !SIGNATURES.contains(&s.as_str()) {
                return Err(format!("unknown_signature:{s}"));
            }
            if sp.axes.is_empty() || sp.axes.values().all(|w| *w == 0) {
                return Err(format!("bad_weight:{s}"));
            }
            for (a, w) in &sp.axes {
                if !AXES.contains(&a.as_str()) {
                    return Err(format!("unknown_axis:{a}"));
                }
                if *w > 10_000 {
                    return Err(format!("bad_weight:{s}"));
                }
            }
            if sp.family != "cross_modal" && !p.families.contains(&sp.family) {
                return Err(format!("bad_family:{s}"));
            }
        }
        Ok(p)
    }

    /// The compiled-in profiles.
    ///
    /// # Panics
    /// Never in a released build: the unit tests load the same text.
    pub fn builtin() -> Self {
        Self::parse(BUILTIN).expect("built-in profiles are valid")
    }

    pub fn p(&self) -> f64 {
        f64::from(self.power_p_milli) / 1000.0
    }
    pub fn beta(&self) -> f64 {
        f64::from(self.beta_milli) / 1000.0
    }
    pub fn tau(&self) -> f64 {
        f64::from(self.tau_milli) / 1000.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_profiles_cover_every_signature() {
        let p = Profiles::builtin();
        for s in SIGNATURES {
            assert!(p.signatures.contains_key(*s), "{s}");
        }
        assert_eq!(p.families.len(), 8);
        assert!((p.p() - 0.5).abs() < 1e-12 && (p.beta() - 0.25).abs() < 1e-12);
    }

    #[test]
    fn bad_profiles_are_refused() {
        let good = r#"{"format":"nexus-bench-profiles-v1","scoring_version":"x","power_p_milli":500,"beta_milli":250,"tau_milli":500,"families":["language"],"signatures":{"t2t":{"family":"language","axes":{"coding":1000}}}}"#;
        assert!(Profiles::parse(good).is_ok());
        assert!(Profiles::parse(&good.replace("\"coding\"", "\"cooking\"")).is_err());
        assert!(Profiles::parse(&good.replace("\"tau_milli\":500", "\"tau_milli\":0")).is_err());
        assert!(
            Profiles::parse(&good.replace("\"family\":\"language\"", "\"family\":\"sport\""))
                .is_err()
        );
        assert!(Profiles::parse(&good.replace("1000}}", "0}}")).is_err());
    }
}
