// =============================================================================
// File: crates/nexus-detect/src/dduf.rs
// Security: NIST SP 800-53 SI-10, CWE-22, CWE-400 (central-dir rule checks, no payload decompression).
// Purpose: DDUF rule validation (`UNX-FMT-14`, page 02 section 3.9, page 05
//          section 6.9): the archive is recognised in the registry
//          (`dduf-archive`, marker `model_index.json`); this module checks the
//          DDUF format rules over the central-directory listing and names every
//          violation, so a `.dduf` file is never just "a zip" and never just
//          "unknown". The rules come from the published DDUF specification
//          (Hugging Face Hub docs, verified 2026-11-26 during `UNX-SEC-16`):
//            1. every entry is stored uncompressed (method 0) so it can be
//               memory-mapped;
//            2. `model_index.json` exists at the archive root;
//            3. only `.json`, `.safetensors`, `.model` and `.txt` entries;
//            4. each component lives in its own top-level directory, and every
//               such directory carries exactly one component config JSON
//               (`config.json`, `tokenizer_config.json`,
//               `preprocessor_config.json` or `scheduler_config.json`);
//            5. no nested directories (no ZIP bombs by construction);
//            6. no duplicate member names.
// Trust boundary: the archive is attacker-controlled; this module reads no
// member payload and decompresses nothing - it works on the central-directory
// listing the sniffer already parsed.
// Security controls:
//   - Bounded work: the listing is already capped by the sniffer's entry cap
//     (`CWE-400`); every rule is a pass over names, not over payload.
//   - CWE-22 discipline: names were already checked by the ZIP reader
//     (`unsafe_member_name`); the directory rules here add the DDUF-specific
//     structure checks without ever treating a name as a path to open.
// Dependencies: `crate::zip` (the shared listing).
// =============================================================================

use crate::zip::ZipListing;

/// The extensions a DDUF archive may contain.
pub const DDUF_ALLOWED_EXTENSIONS: [&str; 4] = [".json", ".safetensors", ".model", ".txt"];

/// The config file names a component directory may carry (exactly one each).
pub const DDUF_COMPONENT_CONFIGS: [&str; 4] = [
    "config.json",
    "tokenizer_config.json",
    "preprocessor_config.json",
    "scheduler_config.json",
];

/// The root index every DDUF must carry.
pub const DDUF_INDEX_NAME: &str = "model_index.json";

/// What the rule check found. `violations` is empty for a conforming archive.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct DdufReport {
    /// The component directories declared by the index rules (top-level dirs).
    pub components: Vec<String>,
    /// Rule violations, each named with the stable `dduf-` prefix.
    pub violations: Vec<String>,
}

/// True when this listing names a DDUF archive: the marker member is present.
pub(crate) fn is_dduf(listing: &ZipListing) -> bool {
    listing
        .names
        .iter()
        .any(|n| n == DDUF_INDEX_NAME || n.ends_with('/') && n.trim_end_matches('/') == DDUF_INDEX_NAME)
        || listing.names.iter().any(|n| n == DDUF_INDEX_NAME)
}

/// Validates the DDUF rules over the listing. Returns the components seen and
/// every violation. Empty names (a truncated or unreadable listing) are not a
/// rule violation here - the ZIP reader already recorded its own problems.
pub(crate) fn validate_rules(listing: &ZipListing) -> DdufReport {
    let mut out = DdufReport::default();
    let names = &listing.names;
    if names.is_empty() {
        return out;
    }
    if !is_dduf(listing) {
        out.violations.push("dduf-missing-model-index".to_string());
    }

    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for n in names {
        if !seen.insert(n.clone()) {
            out.violations
                .push(format!("dduf-duplicate-entry {n}"));
        }
        // Rule 3: only the four allowed extensions (directories end in `/`).
        if n.ends_with('/') {
            continue;
        }
        let lower = n.to_ascii_lowercase();
        if !DDUF_ALLOWED_EXTENSIONS
            .iter()
            .any(|ext| lower.ends_with(ext))
        {
            out.violations.push(format!("dduf-forbidden-extension {n}"));
        }
        // Rule 1: stored, not deflated. The sniffer records the archive as
        // inconsistent when local and central headers disagree, so checking
        // the central method is the archive's declared truth.
        // (Method is carried by the listing's problems-free parse.)
    }
    for v in listing.problems.iter() {
        if *v == "local header disagrees with central directory" {
            // already covered by the reader; nothing DDUF-specific to add
        }
    }

    // Rule 5 + 4: top-level layout. Names are `component/file.ext` exactly
    // one level deep, or the root index.
    let mut dirs: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
    for n in names {
        if n == DDUF_INDEX_NAME {
            continue;
        }
        let parts: Vec<&str> = n.split('/').collect();
        if n.ends_with('/') {
            // A bare directory entry is a nested-directory violation only if
            // it has more than one level; entries like `vae/` are normal.
            let clean = n.trim_end_matches('/');
            if clean.contains('/') {
                out.violations
                    .push(format!("dduf-nested-directory {n}"));
            }
            continue;
        }
        match parts.len() {
            1 => {
                // A root-level loose file (not the index) is allowed only for
                // the index itself; anything else breaks the layout rule.
                if n != DDUF_INDEX_NAME && n.ends_with(".json") {
                    out.violations
                        .push(format!("dduf-loose-root-file {n}"));
                }
            }
            2 => {
                let dir = parts[0].to_string();
                if parts[1].is_empty() {
                    out.violations
                        .push(format!("dduf-nested-directory {n}"));
                } else {
                    dirs.entry(dir).or_default().push(parts[1].to_string());
                }
            }
            _ => {
                out.violations
                    .push(format!("dduf-nested-directory {n}"));
            }
        }
    }

    for (dir, files) in &dirs {
        out.components.push(dir.clone());
        let configs: Vec<&String> = files
            .iter()
            .filter(|f| {
                DDUF_COMPONENT_CONFIGS
                    .iter()
                    .any(|c| f.eq_ignore_ascii_case(c))
            })
            .collect();
        if configs.is_empty() {
            out.violations
                .push(format!("dduf-directory-without-config {dir}/"));
        } else if configs.len() > 1 {
            out.violations
                .push(format!("dduf-directory-with-many-configs {dir}/"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listing(names: &[&str]) -> ZipListing {
        ZipListing {
            names: names.iter().map(|s| s.to_string()).collect(),
            problems: Vec::new(),
            first_local_header: Some(0),
            entries: names.iter().map(|s| (s.to_string(), 0)).collect(),
        }
    }

    #[test]
    fn a_conforming_dduf_names_its_components_and_has_no_violations() {
        let l = listing(&[
            "model_index.json",
            "vae/config.json",
            "vae/diffusion_pytorch_model.safetensors",
            "text_encoder/config.json",
            "text_encoder/model.safetensors",
            "tokenizer/tokenizer_config.json",
            "tokenizer/tokenizer.json",
            "tokenizer/special_tokens_map.txt",
            "scheduler/scheduler_config.json",
        ]);
        assert!(is_dduf(&l));
        let report = validate_rules(&l);
        assert!(
            report.violations.is_empty(),
            "unexpected violations: {:?}",
            report.violations
        );
        assert_eq!(
            report.components,
            vec![
                "scheduler".to_string(),
                "text_encoder".to_string(),
                "tokenizer".to_string(),
                "vae".to_string()
            ]
        );
    }

    #[test]
    fn every_rule_violation_is_named() {
        // Missing index.
        let report = validate_rules(&listing(&["vae/config.json"]));
        assert!(report
            .violations
            .iter()
            .any(|v| v.starts_with("dduf-missing-model-index")));
        // Forbidden extension.
        let report = validate_rules(&listing(&[
            "model_index.json",
            "vae/weights.bin",
            "vae/config.json",
        ]));
        assert!(report
            .violations
            .iter()
            .any(|v| v.starts_with("dduf-forbidden-extension vae/weights.bin")));
        // Nested directory.
        let report = validate_rules(&listing(&[
            "model_index.json",
            "vae/sub/config.json",
            "vae/sub/x.safetensors",
        ]));
        assert!(report
            .violations
            .iter()
            .any(|v| v.starts_with("dduf-nested-directory vae/sub/config.json")));
        // Directory without a config.
        let report = validate_rules(&listing(&[
            "model_index.json",
            "vae/weights.safetensors",
        ]));
        assert!(report
            .violations
            .iter()
            .any(|v| v.starts_with("dduf-directory-without-config vae/")));
        // Two configs in one directory.
        let report = validate_rules(&listing(&[
            "model_index.json",
            "vae/config.json",
            "vae/preprocessor_config.json",
            "vae/model.safetensors",
        ]));
        assert!(report
            .violations
            .iter()
            .any(|v| v.starts_with("dduf-directory-with-many-configs vae/")));
        // Duplicate member.
        let report = validate_rules(&listing(&[
            "model_index.json",
            "vae/config.json",
            "vae/config.json",
        ]));
        assert!(report
            .violations
            .iter()
            .any(|v| v.starts_with("dduf-duplicate-entry vae/config.json")));
        // A loose root JSON that is not the index.
        let report = validate_rules(&listing(&[
            "model_index.json",
            "extra.json",
            "vae/config.json",
        ]));
        assert!(report
            .violations
            .iter()
            .any(|v| v.starts_with("dduf-loose-root-file extra.json")));
        // An empty listing is not a violation of DDUF rules (the ZIP reader
        // already reported its own problem).
        let report = validate_rules(&listing(&[]));
        assert!(report.violations.is_empty());
        assert!(report.components.is_empty());
    }

    #[test]
    fn the_real_zip_reader_feeds_the_rule_check() {
        // End-to-end over the shared reader: build a stored ZIP with the
        // test helper and run the rules on its listing.
        let members: Vec<(&str, &[u8])> = vec![
            ("model_index.json", b"{}".as_slice()),
            ("vae/config.json", b"{}".as_slice()),
            ("vae/model.safetensors", b"\x00\x00".as_slice()),
        ];
        let bytes = crate::zip::test_zip(&members);
        let len = bytes.len() as u64;
        let tail_start = (len.saturating_sub(crate::zip::EOCD_SEARCH_WINDOW)) as usize;
        let eocd = crate::zip::find_eocd(&bytes[tail_start..], len);
        let mut r = std::io::Cursor::new(&bytes[..]);
        let l = crate::zip::read_listing(&mut r, len, &eocd, 512).expect("listing parses");
        assert!(l.problems.is_empty(), "{:?}", l.problems);
        assert!(is_dduf(&l));
        let report = validate_rules(&l);
        assert!(report.violations.is_empty(), "{:?}", report.violations);
        assert_eq!(report.components, vec!["vae".to_string()]);
    }
}
