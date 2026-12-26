//! File: crates/nexus-library/src/licence.rs
//!
//! Purpose: turns the licence text a source gives (an SPDX id, a Creative Commons link, `cc by-nc`, a tag such
//! as `license:cc-by-sa-3.0`) into one normalised id and the rights it grants, then decides what a person may
//! do with an item: read, download, keep, share and train (KNOW-13, KNOW-14).
//!
//! Inputs: raw licence strings from untrusted answers; the source's terms; the person's policy switches.
//! Outputs: [`LicenceInfo`] and [`Uses`] (with plain-word reasons the desktop shows next to each result).
//!
//! Security: fail closed (OWASP ASVS V1.4, NIST SP 800-53 AC-3 applied to data use). Anything not recognised
//! is `unknown` and allows only reading the source's own page. "No derivatives" licences never allow
//! training; "non-commercial" ones only when the person switched non-commercial use on; share-alike ones only
//! when the person accepts that duty. This is a technical aid, not legal advice: the desktop says so.

use serde::{Deserialize, Serialize};

use crate::terms::SourceTerms;
use crate::Item;

/// Rights a recognised licence grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenceInfo {
    /// Normalised id (SPDX where one exists, else `LicenseRef-...`, else `unknown`).
    pub id: String,
    /// The id is recognised.
    pub known: bool,
    /// Copies may be passed on.
    pub redistribute: bool,
    /// Changed works (and trained models or databases built from it) are allowed.
    pub derivatives: bool,
    /// Commercial use is allowed.
    pub commercial: bool,
    /// Credit must be given.
    pub attribution: bool,
    /// Changed works must keep the same licence.
    pub share_alike: bool,
    /// Use is limited to personal use or research (for example arXiv's default licence).
    pub personal_or_research_only: bool,
}

impl LicenceInfo {
    fn unknown() -> Self {
        Self {
            id: "unknown".into(),
            known: false,
            redistribute: false,
            derivatives: false,
            commercial: false,
            attribution: false,
            share_alike: false,
            personal_or_research_only: false,
        }
    }

    fn new(
        id: &str,
        redistribute: bool,
        derivatives: bool,
        commercial: bool,
        attribution: bool,
        sa: bool,
    ) -> Self {
        Self {
            id: id.to_string(),
            known: true,
            redistribute,
            derivatives,
            commercial,
            attribution,
            share_alike: sa,
            personal_or_research_only: false,
        }
    }
}

/// Normalises a raw licence string.
pub fn normalise(raw: &str) -> LicenceInfo {
    let s = raw.trim().to_ascii_lowercase();
    let s = s.strip_prefix("license:").unwrap_or(&s).trim().to_string();
    if s.is_empty()
        || s == "unknown"
        || s == "other"
        || s == "noassertion"
        || s == "none"
        || s == "verify-per-file"
    {
        return LicenceInfo::unknown();
    }
    // Creative Commons and public-domain links.
    if s.contains("creativecommons.org/publicdomain/zero")
        || s == "cc0"
        || s == "cc0-1.0"
        || s == "cc-zero"
    {
        return LicenceInfo::new("CC0-1.0", true, true, true, false, false);
    }
    if s.contains("creativecommons.org/publicdomain/mark")
        || s == "pdm"
        || s == "pdm-1.0"
        || s == "public domain"
        || s == "public-domain"
    {
        return LicenceInfo::new(
            "LicenseRef-Public-Domain-Mark",
            true,
            true,
            true,
            false,
            false,
        );
    }
    if s.contains("usa.gov/government-works") || s.contains("usa.gov/government-copyright") {
        return LicenceInfo::new(
            "LicenseRef-US-Government-Work",
            true,
            true,
            true,
            false,
            false,
        );
    }
    if let Some(cc) = cc_parts(&s) {
        return cc;
    }
    let simple: &[(&[&str], &str, bool)] = &[
        // (aliases, id, share_alike)
        (&["mit"], "MIT", false),
        (
            &["apache-2.0", "apache 2.0", "apache license 2.0"],
            "Apache-2.0",
            false,
        ),
        (&["bsd-2-clause"], "BSD-2-Clause", false),
        (&["bsd-3-clause"], "BSD-3-Clause", false),
        (&["isc"], "ISC", false),
        (&["unlicense"], "Unlicense", false),
        (&["mpl-2.0"], "MPL-2.0", true),
        (
            &["lgpl-2.1", "lgpl-2.1-only", "lgpl-2.1-or-later"],
            "LGPL-2.1",
            true,
        ),
        (
            &[
                "lgpl-3.0",
                "lgpl-3.0-only",
                "lgpl-3.0-or-later",
                "lgpl-3.0+",
            ],
            "LGPL-3.0",
            true,
        ),
        (
            &["gpl-2.0", "gpl-2.0-only", "gpl-2.0-or-later"],
            "GPL-2.0",
            true,
        ),
        (
            &[
                "gpl-3.0",
                "gpl-3.0-only",
                "gpl-3.0-or-later",
                "gpl-3.0+",
                "gpl",
            ],
            "GPL-3.0",
            true,
        ),
        (
            &["agpl-3.0", "agpl-3.0-only", "agpl-3.0-or-later"],
            "AGPL-3.0",
            true,
        ),
        (
            &["gfdl", "gfdl-1.3", "gfdl-1.3-only", "gfdl-1.3-or-later"],
            "GFDL-1.3",
            true,
        ),
        (&["odbl", "odbl-1.0"], "ODbL-1.0", true),
        (&["odc-by", "odc-by-1.0"], "ODC-By-1.0", false),
        (&["pddl", "pddl-1.0"], "PDDL-1.0", false),
        (
            &["cdla-permissive-1.0", "cdla-permissive-2.0"],
            "CDLA-Permissive-2.0",
            false,
        ),
        (&["cdla-sharing-1.0"], "CDLA-Sharing-1.0", true),
    ];
    for (aliases, id, sa) in simple {
        if aliases.contains(&s.as_str()) {
            let attribution = !matches!(*id, "Unlicense" | "PDDL-1.0");
            return LicenceInfo::new(id, true, true, true, attribution, *sa);
        }
    }
    match s.as_str() {
        "licenseref-pg-us-public-domain" => {
            // Project Gutenberg: public domain in the USA; the "Project Gutenberg" trademark licence applies only
            // when the name is kept, so shared copies drop the trademark header (terms note).
            LicenceInfo::new(
                "LicenseRef-PG-US-public-domain",
                true,
                true,
                true,
                false,
                false,
            )
        }
        "licenseref-arxiv-nonexclusive-distrib-1.0"
        | "http://arxiv.org/licenses/nonexclusive-distrib/1.0/" => {
            let mut l = LicenceInfo::new(
                "LicenseRef-arXiv-nonexclusive-distrib-1.0",
                false,
                false,
                false,
                true,
                false,
            );
            l.personal_or_research_only = true;
            l
        }
        "licenseref-ensembl-open-data" => LicenceInfo::new(
            "LicenseRef-Ensembl-open-data",
            true,
            true,
            true,
            true,
            false,
        ),
        _ => LicenceInfo::unknown(),
    }
}

/// Parses Creative Commons BY family ids and links (`cc-by-4.0`, `cc by-nc`, `.../licenses/by-sa/4.0/`).
fn cc_parts(s: &str) -> Option<LicenceInfo> {
    let body = if let Some(i) = s.find("creativecommons.org/licenses/") {
        s[i + "creativecommons.org/licenses/".len()..]
            .trim_end_matches('/')
            .replace('/', "-")
    } else {
        let t = s.replace([' ', '_'], "-");
        let t = t.strip_prefix("cc-")?.to_string();
        t
    };
    let mut parts = body.split('-').filter(|p| !p.is_empty());
    if parts.next()? != "by" {
        return None;
    }
    let (mut nc, mut nd, mut sa, mut version) = (false, false, false, String::new());
    for p in parts {
        match p {
            "nc" => nc = true,
            "nd" => nd = true,
            "sa" => sa = true,
            v if v.chars().all(|c| c.is_ascii_digit() || c == '.') && !v.is_empty() => {
                version = v.to_string()
            }
            _ => return None,
        }
    }
    if nd && sa {
        return None;
    }
    let mut id = String::from("CC-BY");
    if nc {
        id.push_str("-NC");
    }
    if nd {
        id.push_str("-ND");
    }
    if sa {
        id.push_str("-SA");
    }
    if !version.is_empty() {
        id.push('-');
        id.push_str(&version);
    }
    Some(LicenceInfo::new(&id, true, !nd, !nc, true, sa))
}

/// The person's switches that widen what the gate allows (all off by default).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsePolicy {
    /// The person uses the library for non-commercial work, so `-NC` licences may be trained on.
    #[serde(default)]
    pub non_commercial: bool,
    /// The person accepts share-alike duties for what they build (`-SA`, GPL, ODbL).
    #[serde(default)]
    pub accept_share_alike: bool,
    /// The person's use is personal or research, so licences limited to that (arXiv default) may be downloaded
    /// and kept. Training stays off for them.
    #[serde(default = "yes")]
    pub personal_or_research: bool,
}

fn yes() -> bool {
    true
}

/// What a person may do with one item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Uses {
    /// The normalised licence.
    pub licence: LicenceInfo,
    /// Open the source's own page (always true: linking is fine).
    pub read: bool,
    /// Fetch the files to this computer.
    pub download: bool,
    /// Keep the files in the library.
    pub keep: bool,
    /// Pass copies on (peers, packs).
    pub share: bool,
    /// Teach into a database or train a model.
    pub train: bool,
    /// Credit is owed.
    pub attribution: bool,
    /// Plain-word reasons for every `false` above.
    pub reasons: Vec<String>,
}

/// Decides the uses of `item` under the source `terms` and the person's `policy`.
pub fn decide(item: &Item, terms: &SourceTerms, policy: &UsePolicy) -> Uses {
    let raw = if item.licence_raw.trim().is_empty() {
        terms.default_licence.as_str()
    } else {
        item.licence_raw.as_str()
    };
    let lic = normalise(raw);
    let mut reasons = Vec::new();
    let mut download = lic.known;
    if !lic.known {
        reasons
            .push("The licence is unknown, so only the source's page can be opened.".to_string());
    }
    if lic.personal_or_research_only && !policy.personal_or_research {
        download = false;
        reasons.push("This licence allows personal or research use only.".to_string());
    }
    for f in &item.flags {
        let why = match f.as_str() {
            "gated" => "The publisher asks people to accept conditions on their site first.",
            "restricted" => "The record is restricted by its publisher.",
            "embargoed" => "The files are under embargo.",
            "not-open-access" => "This is not an open access copy.",
            _ => continue,
        };
        download = false;
        reasons.push(why.to_string());
    }
    if terms.access == "key-needed" {
        download = false;
        reasons.push("This source needs your own free key first.".to_string());
    }
    let keep = download;
    let mut share = download && lic.redistribute;
    if download && !lic.redistribute {
        reasons.push("The licence does not allow passing copies on.".to_string());
    }
    let mut train = download && lic.derivatives;
    if download && !lic.derivatives {
        if lic.personal_or_research_only {
            reasons.push(
                "Pick papers with an open licence (such as CC BY) to teach or train.".to_string(),
            );
        } else {
            reasons.push(
                "The licence does not allow changed works, so it cannot be taught or trained on."
                    .to_string(),
            );
        }
    }
    if train && !lic.commercial && !policy.non_commercial {
        train = false;
        reasons.push(
            "Non-commercial licence: switch on non-commercial use to teach or train on it."
                .to_string(),
        );
    }
    if lic.share_alike && !policy.accept_share_alike {
        if train {
            train = false;
            reasons.push(
                "Share-alike licence: accept share-alike duties to teach or train on it."
                    .to_string(),
            );
        }
        if share {
            share = false;
            reasons.push(
                "Share-alike licence: accept share-alike duties to pass copies on.".to_string(),
            );
        }
    }
    Uses {
        attribution: lic.attribution,
        licence: lic,
        read: true,
        download,
        keep,
        share,
        train,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creative_commons_forms() {
        assert_eq!(
            normalise("https://creativecommons.org/licenses/by/4.0/").id,
            "CC-BY-4.0"
        );
        assert_eq!(normalise("cc by-nc").id, "CC-BY-NC");
        assert_eq!(normalise("license:cc-by-sa-3.0").id, "CC-BY-SA-3.0");
        assert_eq!(normalise("cc-by-nc-nd-4.0").id, "CC-BY-NC-ND-4.0");
        let nd = normalise("http://creativecommons.org/licenses/by-nd/4.0/");
        assert!(nd.known && nd.redistribute && !nd.derivatives);
        assert!(normalise("cc-by-nd-sa").id == "unknown");
        assert_eq!(
            normalise("http://creativecommons.org/publicdomain/zero/1.0/").id,
            "CC0-1.0"
        );
        assert_eq!(
            normalise("https://www.usa.gov/government-works").id,
            "LicenseRef-US-Government-Work"
        );
    }

    #[test]
    fn unknown_fails_closed() {
        for raw in ["", "NOASSERTION", "other", "some custom text", "cc-zz"] {
            assert!(!normalise(raw).known, "{raw}");
        }
    }
}
