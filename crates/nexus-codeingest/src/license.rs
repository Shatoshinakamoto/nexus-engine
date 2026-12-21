// =============================================================================
// File: crates/nexus-codeingest/src/license.rs
// Purpose: SPDX licence detection (licence files and `SPDX-License-Identifier` headers) and a conservative
//          reuse rule: may a snippet under licence A be placed into a project under licence B?
// Inputs:  licence-file text / source headers (UNTRUSTED). Pure functions; no I/O.
// Honest limits: detection is keyword-fingerprint based (like a first-pass licence scanner), not a legal opinion.
//          Anything unrecognised is `None`/unknown and is NEVER offered for reuse. The reuse rule is a starting
//          point for engineering decisions, not legal advice; attribution requirements still apply.
// =============================================================================
// Standards: licence text is untrusted input handled by pure, bounded string functions with no I/O (CWE-20); unknown licences fail closed (NIST SP 800-53 SI-10).

fn norm(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(64 * 1024));
    let mut last_space = true;
    for c in text.chars().take(64 * 1024) {
        let c = c.to_ascii_lowercase();
        if c.is_alphanumeric() || c == '.' || c == '-' || c == '\'' {
            out.push(c);
            last_space = false;
        } else if !last_space {
            out.push(' ');
            last_space = true;
        }
    }
    out
}

/// Detects the SPDX id of a licence file's text. `None` when no fingerprint matches.
pub fn detect_text(text: &str) -> Option<&'static str> {
    let t = norm(text);
    let has = |s: &str| t.contains(s);
    if has("gnu affero general public license") {
        return Some("AGPL-3.0-only");
    }
    if has("gnu lesser general public license") {
        return Some(if has("version 2.1") {
            "LGPL-2.1-only"
        } else {
            "LGPL-3.0-only"
        });
    }
    if has("gnu general public license") {
        return Some(if has("version 3") {
            "GPL-3.0-only"
        } else {
            "GPL-2.0-only"
        });
    }
    if has("mozilla public license") && has("2.0") {
        return Some("MPL-2.0");
    }
    if has("apache license") && has("version 2.0") {
        return Some("Apache-2.0");
    }
    if has("permission is hereby granted free of charge to any person obtaining a copy") {
        return Some("MIT");
    }
    if has("permission to use copy modify and or distribute this software for any purpose with or without fee")
        || has("permission to use copy modify and/or distribute this software for any purpose with or without fee")
    {
        return Some(if has("isc license") || !has("0bsd") { "ISC" } else { "0BSD" });
    }
    if has("redistribution and use in source and binary forms") {
        return Some(if has("neither the name") {
            "BSD-3-Clause"
        } else {
            "BSD-2-Clause"
        });
    }
    if has("this is free and unencumbered software released into the public domain") {
        return Some("Unlicense");
    }
    if has("cc0 1.0 universal") {
        return Some("CC0-1.0");
    }
    if has("altered source versions must be plainly marked") {
        return Some("Zlib");
    }
    None
}

/// Reads an `SPDX-License-Identifier:` line from the first 2 KiB of a source file. Only simple single ids
/// (letters, digits, `.`, `-`, `+`) and `OR` expressions are returned; for `A OR B` the whole expression.
pub fn detect_header(src: &[u8]) -> Option<String> {
    let head = String::from_utf8_lossy(&src[..src.len().min(2048)]).into_owned();
    for line in head.lines() {
        if let Some(i) = line.find("SPDX-License-Identifier:") {
            let rest = line[i + "SPDX-License-Identifier:".len()..]
                .trim()
                .trim_end_matches("*/")
                .trim();
            let ok = !rest.is_empty()
                && rest.len() <= 128
                && rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || " .-+()".contains(c));
            return ok.then(|| rest.to_string());
        }
    }
    None
}

/// Names that hold a repository's licence (compared lower-case, any extension).
pub fn is_license_file(name: &str) -> bool {
    let stem = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    let stem = stem.split(['.', '-', '_']).next().unwrap_or("");
    matches!(
        stem,
        "license" | "licence" | "copying" | "unlicense" | "copyright"
    )
}

fn permissive(id: &str) -> bool {
    matches!(
        id,
        "MIT"
            | "Apache-2.0"
            | "BSD-2-Clause"
            | "BSD-3-Clause"
            | "ISC"
            | "0BSD"
            | "Unlicense"
            | "CC0-1.0"
            | "Zlib"
    )
}

/// Conservative rule: may code under `source` be copied into a project licensed `target`?
/// - an unknown source or target: no;
/// - permissive source: yes into anything (attribution still required for all but Unlicense/CC0/0BSD);
/// - MPL-2.0 / LGPL source: only into the same licence or a GPL/AGPL-3.0 target;
/// - GPL-3.0 / AGPL-3.0 source: only into the same licence (GPL-3.0 may go into AGPL-3.0);
/// - GPL-2.0 source: only into GPL-2.0.
pub fn reusable_into(source: &str, target: &str) -> bool {
    if source.is_empty() || target.is_empty() {
        return false;
    }
    if source == target || permissive(source) {
        return !(source == "Apache-2.0" && target == "GPL-2.0-only");
    }
    match source {
        "MPL-2.0" | "LGPL-3.0-only" => matches!(target, "GPL-3.0-only" | "AGPL-3.0-only"),
        "LGPL-2.1-only" => matches!(target, "GPL-2.0-only" | "GPL-3.0-only"),
        "GPL-3.0-only" => target == "AGPL-3.0-only",
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_common_licences() {
        let mit = "MIT License\n\nCopyright (c) 2024 A\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\nof this software";
        assert_eq!(detect_text(mit), Some("MIT"));
        assert_eq!(
            detect_text("Apache License\nVersion 2.0, January 2004"),
            Some("Apache-2.0")
        );
        assert_eq!(
            detect_text("GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007"),
            Some("GPL-3.0-only")
        );
        assert_eq!(
            detect_text("GNU AFFERO GENERAL PUBLIC LICENSE Version 3"),
            Some("AGPL-3.0-only")
        );
        assert_eq!(
            detect_text("Redistribution and use in source and binary forms, with or without modification ... Neither the name of X"),
            Some("BSD-3-Clause")
        );
        assert_eq!(detect_text("all rights reserved, secret"), None);
    }

    #[test]
    fn header_and_files() {
        assert_eq!(
            detect_header(b"// SPDX-License-Identifier: MIT OR Apache-2.0\nfn x(){}").as_deref(),
            Some("MIT OR Apache-2.0")
        );
        assert_eq!(
            detect_header(b"/* SPDX-License-Identifier: GPL-2.0-only */").as_deref(),
            Some("GPL-2.0-only")
        );
        assert_eq!(
            detect_header(b"// SPDX-License-Identifier: x; rm -rf /").as_deref(),
            None
        );
        assert!(
            is_license_file("LICENSE-MIT")
                && is_license_file("sub/COPYING.txt")
                && !is_license_file("licensed.rs")
        );
    }

    #[test]
    fn reuse_rules_are_conservative() {
        assert!(reusable_into("MIT", "GPL-3.0-only"));
        assert!(!reusable_into("GPL-3.0-only", "MIT"));
        assert!(!reusable_into("Apache-2.0", "GPL-2.0-only"));
        assert!(reusable_into("GPL-3.0-only", "AGPL-3.0-only"));
        assert!(!reusable_into("", "MIT"));
        assert!(!reusable_into("Proprietary", "MIT"));
    }
}
