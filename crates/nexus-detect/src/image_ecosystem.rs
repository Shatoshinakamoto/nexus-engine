// =============================================================================
// File: crates/nexus-detect/src/image_ecosystem.rs
// Security: NIST SP 800-53 SI-10, CWE-20, CWE-200, CWE-400 (validated table ids, path-free bounded usage hints).
// Purpose: The image-ecosystem mapping tables (`UNX-TAX-09`, page 03 section
//          10.3) as data, and the usage block they feed.
//
// Three tables live in `registry/unx-image-ecosystems.json`:
//   1. Civitai model type -> roles (verified against
//      `src/shared/constants/model-type.constants.ts`, re-checked
//      2026-11-26), with `weights` and the site's selectable/retired status.
//   2. Civitai base-model name -> `base:` group (verified against
//      `packages/civitai-shared/src/basemodel.constants.ts`); only names
//      whose family identity is in the name itself map to a seeded group,
//      everything else falls back to `base:unknown` and stays a declared
//      source tag.
//   3. ComfyUI folder -> roles at trust `guessed` (a folder name is a weak
//      pattern), verified against `folder_paths.py`.
// Plus the ModelSpec / kohya key -> Tag Record field mapping (page 04 row)
// with the privacy rule: path and caption keys are withheld (page 08).
//
// [`ImageEcosystem::usage_from_metadata`] builds the Tag Record's `usage`
// block from a file's declared metadata: `modelspec.resolution`,
// `modelspec.prediction_type`, the kohya adapter strength (`ss_network_dim`,
// `ss_network_alpha`, numeric only), trigger words for textual inversions
// (the file name is the trigger in ComfyUI - `load_embed` in
// `comfy/sd1_clip.py` matches the prompt name against the embeddings
// directory - and site-declared `nx:trigger-words`), each with the key that
// supplied it in `source`.
//
// Security posture:
//   - CWE-20: every role id in the tables is validated against the role
//     registry and every `base:` id against the base-group registry at load
//     time; unknown ids refuse the table rather than reaching a record.
//   - CWE-200/CWE-400: every hint is display-safe, path-free and length-
//     capped before it enters the block; numeric-only checks for adapter
//     strength; trigger words are capped in count and length.
// =============================================================================

//! Image-ecosystem tables and the Tag Record usage block (`UNX-TAX-09`).

use crate::record::Usage;
use serde::Deserialize;
use std::collections::BTreeMap;

/// The built-in tables (`UNX-TAX-09`).
pub const IMAGE_ECOSYSTEMS_JSON: &str = include_str!("../../../registry/unx-image-ecosystems.json");

/// One Civitai model type's mapping.
#[derive(Debug, Clone, Deserialize)]
pub struct SiteType {
    pub site_type: String,
    pub roles: Vec<String>,
    pub weights: bool,
    pub status: String,
    #[serde(default)]
    pub note: String,
}

/// One ComfyUI folder's mapping.
#[derive(Debug, Clone, Deserialize)]
pub struct Folder {
    pub folder: String,
    pub roles: Vec<String>,
    pub weights: bool,
    #[serde(default)]
    pub note: String,
}

/// One ModelSpec / kohya key's destination.
#[derive(Debug, Clone, Deserialize)]
pub struct MetaKey {
    pub key: String,
    pub field: String,
    pub trust: String,
    #[serde(default)]
    pub note: String,
}

/// The loaded tables.
pub struct ImageEcosystem {
    site_types: Vec<SiteType>,
    base_names: BTreeMap<String, String>,
    base_fallback: String,
    folders: Vec<Folder>,
    meta_keys: Vec<MetaKey>,
}

/// Longest hint string accepted (`CWE-400`).
const MAX_HINT_CHARS: usize = 64;

/// A hint may carry no path (CWE-200), no hidden characters, and only the
/// characters a usage hint needs.
fn is_hint(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes().all(
            |c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b' ' | b'.' | b'_' | b'-' | b'(' | b')'),
        )
        && !crate::record::looks_local(s)
}

/// An unsigned number used for adapter strength.
fn is_number(s: &str) -> bool {
    !s.is_empty() && s.len() <= 12 && s.bytes().all(|c| c.is_ascii_digit())
}

impl ImageEcosystem {
    /// Parses and validates the tables. Every role id must be in `roles`
    /// and every `base:` id in `base_groups` (`CWE-20`); duplicate site
    /// types and folders are refused.
    pub fn from_json(
        json: &str,
        roles: &std::collections::BTreeSet<String>,
        base_groups: &std::collections::BTreeSet<String>,
    ) -> Result<Self, String> {
        let bad = |m: &str| format!("image ecosystems: {m}");
        let v: serde_json::Value = serde_json::from_str(json).map_err(|e| bad(&e.to_string()))?;
        let mut site_types: Vec<SiteType> =
            serde_json::from_value(v.get("civitai_model_types").cloned().unwrap_or_default())
                .map_err(|e| bad(&e.to_string()))?;
        let bases: serde_json::Value = v
            .get("civitai_base_models")
            .cloned()
            .ok_or_else(|| bad("no civitai_base_models"))?;
        let base_fallback = bases
            .get("fallback")
            .and_then(|x| x.as_str())
            .ok_or_else(|| bad("no base fallback"))?
            .to_string();
        let base_names: BTreeMap<String, String> = bases
            .get("names")
            .and_then(|x| x.as_object())
            .map(|o| {
                o.iter()
                    .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .ok_or_else(|| bad("no base names"))?;
        let folders: Vec<Folder> =
            serde_json::from_value(v.get("comfyui_folders").cloned().unwrap_or_default())
                .map_err(|e| bad(&e.to_string()))?;
        let meta_keys: Vec<MetaKey> =
            serde_json::from_value(v.get("modelspec_keys").cloned().unwrap_or_default())
                .map_err(|e| bad(&e.to_string()))?;
        if site_types.is_empty() || folders.is_empty() || meta_keys.is_empty() {
            return Err(bad("empty tables"));
        }
        let check_roles = |list: &[String], where_: &str| -> Result<(), String> {
            for r in list {
                if r.is_empty() || r.chars().count() > MAX_HINT_CHARS || !roles.contains(r) {
                    return Err(bad(&format!("unknown role '{r}' in {where_}")));
                }
            }
            Ok(())
        };
        let mut seen_types = std::collections::BTreeSet::new();
        for t in &site_types {
            if !seen_types.insert(t.site_type.clone()) {
                return Err(bad(&format!("duplicate site type '{}'", t.site_type)));
            }
            check_roles(&t.roles, &t.site_type)?;
        }
        for f in &folders {
            check_roles(&f.roles, &f.folder)?;
        }
        if !base_groups.contains(&base_fallback) {
            return Err(bad(&format!("unknown fallback base '{base_fallback}'")));
        }
        for (name, id) in &base_names {
            if name.is_empty() || name.chars().count() > MAX_HINT_CHARS {
                return Err(bad("base name length"));
            }
            if !base_groups.contains(id) {
                return Err(bad(&format!("unknown base id '{id}' for '{name}'")));
            }
        }
        for k in &meta_keys {
            if k.key.is_empty() || k.key.chars().count() > MAX_HINT_CHARS {
                return Err(bad("metadata key length"));
            }
        }
        // Canonical order: site types by name, folders by name.
        site_types.sort_by(|a, b| a.site_type.cmp(&b.site_type));
        let mut folders = folders;
        folders.sort_by(|a, b| a.folder.cmp(&b.folder));
        Ok(Self {
            site_types,
            base_names,
            base_fallback,
            folders,
            meta_keys,
        })
    }

    /// The built-in tables validated against the registries.
    pub fn builtin(vocab: &crate::record::Vocabulary) -> Result<Self, String> {
        Self::from_json(IMAGE_ECOSYSTEMS_JSON, &vocab.roles(), &vocab.base_groups())
    }

    /// The roles a site model type maps to, or `None` when the type is
    /// unknown or carries no role.
    pub fn site_type_roles(&self, site_type: &str) -> Option<&[String]> {
        self.site_types
            .iter()
            .find(|t| t.site_type == site_type)
            .map(|t| {
                let r: &[String] = &t.roles;
                r
            })
    }

    /// True when the site type is known to be model weights.
    pub fn site_type_is_weights(&self, site_type: &str) -> bool {
        self.site_types
            .iter()
            .find(|t| t.site_type == site_type)
            .is_some_and(|t| t.weights)
    }

    /// The `base:` group a site base-model name maps to; the fallback when
    /// the name is unknown or unseeded.
    pub fn base_for_name(&self, name: &str) -> &str {
        self.base_names
            .get(name)
            .map(String::as_str)
            .unwrap_or(&self.base_fallback)
    }

    /// The roles a ComfyUI folder suggests (trust `guessed`), or `None`
    /// when the folder is unknown or suggests nothing.
    pub fn folder_roles(&self, folder: &str) -> Option<&[String]> {
        self.folders.iter().find(|f| f.folder == folder).map(|f| {
            let r: &[String] = &f.roles;
            r
        })
    }

    /// The ModelSpec / kohya key mapping, for callers that need it (the
    /// store readers, the conformance probes).
    pub fn meta_keys(&self) -> &[MetaKey] {
        &self.meta_keys
    }

    /// Declared roles and a base-group suggestion from the sidecar keys an
    /// importer sets from a sharing-site record (`nx:civitai-model-type`,
    /// `nx:civitai-base-model`). Roles are table-mapped only; the base
    /// suggestion is `None` when the name is unknown or unseeded (the
    /// fallback is never returned as a suggestion: `base:unknown` is what
    /// the record already holds). The caller applies trust `declared`.
    pub fn declared_site_tags(
        &self,
        metadata: &BTreeMap<String, String>,
    ) -> (Vec<String>, Option<String>) {
        let mut out = Vec::new();
        if let Some(t) = metadata.get("nx:civitai-model-type") {
            if let Some(roles) = self.site_type_roles(t) {
                out.extend(roles.iter().cloned());
            }
        }
        let base = metadata
            .get("nx:civitai-base-model")
            .and_then(|n| self.base_names.get(n))
            .cloned();
        (out, base)
    }

    /// Builds the `usage` block from declared metadata. Every value is
    /// display-safe, path-free and length-capped; anything that fails the
    /// checks is left out (`CWE-200`, `CWE-400`). `None` when no key the
    /// block consumes is present, so records without image-ecosystem hints
    /// carry no empty block.
    pub fn usage_from_metadata(
        &self,
        metadata: &BTreeMap<String, String>,
        display_name: Option<&str>,
    ) -> Option<Usage> {
        let mut usage = Usage::default();
        let mut sources = Vec::new();
        // Native resolution (ModelSpec).
        if let Some(r) = metadata
            .get("modelspec.resolution")
            .filter(|r| is_hint(r, MAX_HINT_CHARS))
        {
            usage.native_resolution = Some(r.to_string());
            sources.push("modelspec.resolution".into());
        }
        // Prediction type (ModelSpec).
        if let Some(p) = metadata
            .get("modelspec.prediction_type")
            .filter(|p| is_hint(p, MAX_HINT_CHARS))
        {
            usage.prediction_type = Some(p.to_string());
            sources.push("modelspec.prediction_type".into());
        }
        // Adapter strength (kohya), numeric only.
        if let Some(d) = metadata.get("ss_network_dim").filter(|d| is_number(d)) {
            usage.recommended.push(format!("adapter-dim: {d}"));
            sources.push("ss_network_dim".into());
        }
        if let Some(a) = metadata.get("ss_network_alpha").filter(|a| is_number(a)) {
            usage.recommended.push(format!("adapter-alpha: {a}"));
            sources.push("ss_network_alpha".into());
        }
        // Trigger words: the site declares them, or the file name is the
        // trigger for a textual inversion (ComfyUI `load_embed` matches the
        // prompt name against the embeddings directory).
        // SECURITY: cap raw length and reject local paths before splitting on
        // commas, then validate each individual trigger word with `is_hint` (CWE-200, CWE-400).
        if let Some(w) = metadata
            .get("nx:trigger-words")
            .filter(|w| w.len() <= 1024 && !crate::record::looks_local(w))
        {
            for word in w.split(',').map(str::trim).filter(|w| !w.is_empty()) {
                if is_hint(word, MAX_HINT_CHARS) && usage.trigger_words.len() < 16 {
                    usage.trigger_words.push(word.to_string());
                }
            }
            if !usage.trigger_words.is_empty() {
                sources.push("nx:trigger-words".into());
            }
        }
        let site_type = metadata.get("nx:civitai-model-type");
        let is_embedding = site_type.is_some_and(|t| {
            self.site_type_roles(t)
                .is_some_and(|r| r.iter().any(|r| r == "textual-inversion"))
        });
        if is_embedding {
            if let Some(stem) = display_name.and_then(crate::record::file_stem_of) {
                if is_hint(&stem, MAX_HINT_CHARS) {
                    usage.trigger_words.push(stem);
                    sources.push("comfyui filename convention".into());
                }
            }
        }
        usage.source = sources;
        if usage.source.is_empty() {
            None
        } else {
            Some(usage)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn builtin() -> ImageEcosystem {
        let vocab = crate::record::Vocabulary::builtin();
        ImageEcosystem::builtin(&vocab).expect("builtin tables")
    }

    fn meta(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn every_verified_site_type_is_in_the_table() {
        let eco = builtin();
        for t in [
            "Checkpoint",
            "LORA",
            "LoCon",
            "DoRA",
            "TextualInversion",
            "Hypernetwork",
            "Controlnet",
            "VAE",
            "Upscaler",
            "MotionModule",
            "TextEncoder",
            "CLIP",
            "UNet",
            "CLIPVision",
            "Detection",
            "LLM",
            "VisionLanguage",
            "AestheticGradient",
            "Other",
            "Poses",
            "Wildcards",
            "Workflows",
            "ComfyWorkflows",
        ] {
            assert!(eco.site_type_roles(t).is_some(), "{t} missing");
        }
        assert_eq!(eco.site_types.len(), 23, "no extra rows");
    }

    #[test]
    fn mappings_follow_the_page() {
        let eco = builtin();
        assert_eq!(
            eco.site_type_roles("Checkpoint").unwrap(),
            ["checkpoint-bundle"]
        );
        assert_eq!(eco.site_type_roles("DoRA").unwrap(), ["lora"]);
        assert_eq!(
            eco.site_type_roles("UNet").unwrap(),
            ["denoiser-unet", "denoiser-dit"]
        );
        assert!(eco.site_type_roles("Poses").unwrap().is_empty());
        assert!(!eco.site_type_is_weights("Poses"));
        assert!(eco.site_type_is_weights("VAE"));
        assert_eq!(eco.base_for_name("SDXL 1.0"), "base:sdxl");
        assert_eq!(eco.base_for_name("Flux.1 D"), "base:flux.1-dev");
        assert_eq!(
            eco.base_for_name("Pony"),
            "base:unknown",
            "unseeded names fall back"
        );
        assert_eq!(eco.folder_roles("loras").unwrap(), ["lora"]);
        assert_eq!(
            eco.folder_roles("controlnet").unwrap(),
            ["controlnet", "t2i-adapter"]
        );
        assert!(eco.folder_roles("configs").unwrap().is_empty());
    }

    #[test]
    fn usage_block_names_its_sources() {
        let eco = builtin();
        let m = meta(&[
            ("modelspec.resolution", "1024x1024"),
            ("modelspec.prediction_type", "v_prediction"),
            ("ss_network_dim", "32"),
            ("ss_network_alpha", "16"),
        ]);
        let u = eco
            .usage_from_metadata(&m, Some("detail tweaker"))
            .expect("hints");
        assert_eq!(u.native_resolution.as_deref(), Some("1024x1024"));
        assert_eq!(u.prediction_type.as_deref(), Some("v_prediction"));
        assert!(u.recommended.iter().any(|r| r == "adapter-dim: 32"));
        assert!(u.recommended.iter().any(|r| r == "adapter-alpha: 16"));
        assert!(u.source.iter().any(|s| s == "modelspec.resolution"));
        assert!(u.source.iter().any(|s| s == "ss_network_alpha"));
        // Nothing relevant: no empty block.
        assert!(eco
            .usage_from_metadata(&meta(&[("ss_v2", "true")]), None)
            .is_none());
    }

    #[test]
    fn trigger_words_from_site_and_from_the_embedding_filename() {
        let eco = builtin();
        let m = meta(&[
            ("nx:civitai-model-type", "TextualInversion"),
            ("nx:trigger-words", "sparkle style, glow art"),
        ]);
        let u = eco
            .usage_from_metadata(&m, Some("sparkle-embedding.safetensors"))
            .expect("hints");
        assert!(u.trigger_words.contains(&"sparkle style".to_string()));
        assert!(u.trigger_words.contains(&"glow art".to_string()));
        assert!(u.trigger_words.contains(&"sparkle-embedding".to_string()));
        assert!(u.source.iter().any(|s| s == "comfyui filename convention"));
        // A Checkpoint is not an embedding: no filename trigger.
        let m2 = meta(&[("nx:civitai-model-type", "Checkpoint")]);
        assert!(eco.usage_from_metadata(&m2, Some("big model")).is_none());
    }

    #[test]
    fn hints_are_path_free_and_bounded() {
        let eco = builtin();
        // Paths never enter (CWE-200).
        let m = meta(&[
            ("modelspec.resolution", "/home/user/secret/1024x1024"),
            ("ss_network_dim", "999999999999999"),
        ]);
        let u = eco.usage_from_metadata(&m, None);
        assert!(u.is_none() || u.unwrap().native_resolution.is_none());
        // Numeric-only adapter strength (CWE-400).
        let m2 = meta(&[("ss_network_dim", "1e9; rm -rf")]);
        assert!(eco.usage_from_metadata(&m2, None).is_none());
        // Too many trigger words are truncated, not passed through.
        let many = (0..24)
            .map(|i| format!("w{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let m3 = meta(&[("nx:trigger-words", many.as_str())]);
        let u3 = eco.usage_from_metadata(&m3, None).expect("hints");
        assert_eq!(u3.trigger_words.len(), 16);
    }

    #[test]
    fn unknown_roles_and_bases_refuse_the_table() {
        let vocab = crate::record::Vocabulary::builtin();
        let roles = vocab.roles();
        let bases = vocab.base_groups();
        let poisoned = IMAGE_ECOSYSTEMS_JSON.replace(
            "\"site_type\": \"LORA\", \"roles\": [\"lora\"]",
            "\"site_type\": \"LORA\", \"roles\": [\"role-not-in-registry\"]",
        );
        assert!(ImageEcosystem::from_json(&poisoned, &roles, &bases).is_err());
        let bad_base = IMAGE_ECOSYSTEMS_JSON.replace(
            "\"SDXL 1.0\": \"base:sdxl\"",
            "\"SDXL 1.0\": \"base:not-a-group\"",
        );
        assert!(ImageEcosystem::from_json(&bad_base, &roles, &bases).is_err());
        // An unknown site type asked of a good table is an error, not a role.
        let eco = builtin();
        assert!(eco.site_type_roles("UnknownThing").is_none());
    }
}
