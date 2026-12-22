// =============================================================================
// File: crates/nexus-bench/src/aliases.rs
// Security summary: CWE-20, CWE-345; NIST CM-3, SI-10 (reviewed, compiled-in data; no runtime input changes it).
// Purpose: reviewed model alias table (plan row NBS-24). Models without an artefact CID are joined across sources
//          by a name key (letters and digits only, see `score::name_key`). Two cases need more than that:
//            - Hugging Face repo ids carry the owner (`deepseek-ai/DeepSeek-R1`) while Epoch AI and LMArena write
//              the bare name (`DeepSeek-R1`). The owner is dropped only for the reviewed list of original
//              publishers' orgs; re-uploads and quantizations by others (`someone/DeepSeek-R1-GGUF`) stay apart.
//            - Names that differ by more than spelling (`Llama 3 8B Instruct` vs `Meta-Llama-3-8B-Instruct`) are
//              joined only by an explicit, reviewed alias with a reason.
// Inputs / trust boundaries: data/model-aliases-v1.json, compiled in and checked by unit tests (one level only,
//          no alias of an alias, no self alias, no duplicate names); model ids from records are untrusted text,
//          only ever compared, never used as paths or code.
// Outputs: the joined name key.
// Security controls: CWE-20 (strict JSON, unknown fields refused), CWE-345 / NIST CM-3 (joins come only from
//          reviewed data, so a record cannot claim another model's identity by choosing a look-alike owner).
// Dependencies: serde_json (already used by the crate).
// =============================================================================

//! Reviewed model aliases and publisher orgs for joining models without a CID across sources.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::Deserialize;

use crate::score::name_key;

/// Alias file format id.
pub const ALIAS_FORMAT: &str = "nexus-bench-model-aliases-v1";
const BUILTIN: &str = include_str!("../data/model-aliases-v1.json");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Org {
    org: String,
    #[allow(dead_code)]
    why: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Alias {
    name: String,
    same_as: String,
    #[allow(dead_code)]
    why: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    format: String,
    publisher_orgs: Vec<Org>,
    aliases: Vec<Alias>,
}

/// The parsed table: lower-case org names and name key -> canonical name key.
#[derive(Debug)]
pub struct Aliases {
    orgs: Vec<String>,
    map: BTreeMap<String, String>,
}

impl Aliases {
    fn parse(text: &str) -> Result<Self, String> {
        let f: File = serde_json::from_str(text).map_err(|_| "bad_alias_file")?;
        if f.format != ALIAS_FORMAT {
            return Err("bad_alias_format".into());
        }
        let mut orgs = Vec::new();
        for o in &f.publisher_orgs {
            // SECURITY: an org is a plain Hugging Face name; no separators, so `a/b` can never match a prefix.
            if o.org.is_empty()
                || o.org.len() > 96
                || !o
                    .org
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            {
                return Err("bad_alias_org".into());
            }
            orgs.push(o.org.to_ascii_lowercase());
        }
        let mut map = BTreeMap::new();
        for a in &f.aliases {
            let (from, to) = (name_key(&a.name), name_key(&a.same_as));
            if from.is_empty() || to.is_empty() || from == to {
                return Err("bad_alias".into());
            }
            if map.insert(from, to).is_some() {
                return Err("duplicate_alias".into());
            }
        }
        // One level only: a target must not itself be an alias name (no chains, no cycles).
        if map.values().any(|t| map.contains_key(t)) {
            return Err("alias_chain".into());
        }
        Ok(Self { orgs, map })
    }

    /// The compiled-in table.
    ///
    /// # Panics
    /// Never in a released build: the unit tests parse the same text.
    pub fn builtin() -> &'static Self {
        static A: OnceLock<Aliases> = OnceLock::new();
        A.get_or_init(|| Self::parse(BUILTIN).expect("built-in alias table is valid"))
    }

    /// Joined name key of a model id: drops the owner of `org/name` when `org` is a listed original publisher,
    /// then applies a reviewed alias. Empty when the name has no letter or digit.
    pub fn key(&self, model_id: &str) -> String {
        let base = match model_id.split_once('/') {
            Some((org, rest))
                if !rest.contains('/') && self.orgs.contains(&org.to_ascii_lowercase()) =>
            {
                rest
            }
            _ => model_id,
        };
        let k = name_key(base);
        self.map.get(&k).cloned().unwrap_or(k)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_table_is_valid_and_joins_real_names() {
        let a = Aliases::builtin();
        // Real pairs seen on 2026-12-22 in Hugging Face, Epoch AI and LMArena data.
        assert_eq!(a.key("deepseek-ai/DeepSeek-R1"), a.key("DeepSeek-R1"));
        assert_eq!(
            a.key("meta-llama/Llama-3.1-8B-Instruct"),
            a.key("Llama 3.1 8B Instruct")
        );
        assert_eq!(a.key("Qwen/Qwen3.5-35B-A3B"), a.key("qwen3.5-35b-a3b"));
        assert_eq!(
            a.key("Llama 3 8B Instruct"),
            a.key("meta-llama/Meta-Llama-3-8B-Instruct")
        );
        assert_eq!(
            a.key("Llama 3.1 405B Instruct (BF16)"),
            a.key("Llama-3.1-405B-Instruct")
        );
        // Kept apart: other owners (re-uploads), the FP8 variant, other dates and settings.
        assert_ne!(a.key("unsloth/DeepSeek-R1"), a.key("DeepSeek-R1"));
        assert_ne!(a.key("deepseek-ai/x/DeepSeek-R1"), a.key("DeepSeek-R1"));
        assert_ne!(
            a.key("Llama 3.1 405B Instruct (FP8)"),
            a.key("Llama-3.1-405B-Instruct")
        );
        assert_ne!(a.key("DeepSeek-R1-0528"), a.key("DeepSeek-R1"));
        assert_eq!(a.key("---"), "");
    }

    #[test]
    fn bad_tables_are_refused() {
        let t = |orgs: &str, aliases: &str| {
            Aliases::parse(&format!(
                r#"{{"format":"{ALIAS_FORMAT}","publisher_orgs":[{orgs}],"aliases":[{aliases}]}}"#
            ))
            .map(|_| ())
        };
        let al = |n: &str, s: &str| format!(r#"{{"name":"{n}","same_as":"{s}","why":"w"}}"#);
        assert!(t("", "").is_ok());
        assert_eq!(
            t(r#"{"org":"a/b","why":"w"}"#, "").unwrap_err(),
            "bad_alias_org"
        );
        assert_eq!(t("", &al("A B", "a-b")).unwrap_err(), "bad_alias");
        assert_eq!(
            t("", &format!("{},{}", al("x", "y"), al("y", "z"))).unwrap_err(),
            "alias_chain"
        );
        assert_eq!(
            t("", &format!("{},{}", al("x", "y"), al("X", "z"))).unwrap_err(),
            "duplicate_alias"
        );
        assert_eq!(
            Aliases::parse(r#"{"format":"x","publisher_orgs":[],"aliases":[]}"#).unwrap_err(),
            "bad_alias_format"
        );
    }
}
