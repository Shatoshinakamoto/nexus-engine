//! File: crates/nexus-library/src/connectors/europe_pmc.rs
//!
//! Purpose: Europe PMC connector. Search uses the REST `search` endpoint with `OPEN_ACCESS:y` added to the
//! person's words and `resultType=core` so each article carries its own licence (`cc by`, `cc by-nc`, ...)
//! and its open access full-text links. Only links marked open access (`availabilityCode` `OA`) on
//! europepmc.org are offered; articles without one are flagged `not-open-access`.
//!
//! Security: ids checked (digits or PMC ids); links restricted to europepmc.org / www.ebi.ac.uk (CWE-918);
//! strings capped (CWE-400).

use serde_json::Value;

use super::{as_str, year_of};
use crate::text::{clean, enc, plain_text};
use crate::{FileRef, Item, LibraryError, Result, MAX_SUMMARY_CHARS, MAX_TITLE_CHARS};

/// Search link.
pub fn search_url(endpoint: &str, query: &str, page: u32, per_page: u32) -> String {
    let q = format!("({}) AND OPEN_ACCESS:y", query.trim());
    // Page numbers are not supported with cursorMark paging; small first pages are enough for hand-picking.
    let _ = page;
    format!(
        "{endpoint}?query={}&format=json&resultType=core&pageSize={per_page}",
        enc(&q)
    )
}

pub fn pmcid_ok(s: &str) -> bool {
    s.len() > 3
        && s.len() <= 16
        && s.starts_with("PMC")
        && s[3..].chars().all(|c| c.is_ascii_digit())
}

/// Parses a search answer.
pub fn parse_search(body: &str) -> Result<Vec<Item>> {
    let v: Value = serde_json::from_str(body).map_err(|_| LibraryError("bad_answer"))?;
    let res = v
        .get("resultList")
        .and_then(|r| r.get("result"))
        .and_then(|r| r.as_array())
        .ok_or(LibraryError("bad_answer"))?;
    let mut out = Vec::new();
    for r in res {
        let pmcid = as_str(r, "pmcid");
        if !pmcid_ok(pmcid) {
            continue;
        }
        let mut files = Vec::new();
        let urls = r
            .get("fullTextUrlList")
            .and_then(|f| f.get("fullTextUrl"))
            .and_then(|f| f.as_array())
            .cloned()
            .unwrap_or_default();
        for u in &urls {
            let link = as_str(u, "url");
            if as_str(u, "availabilityCode") != "OA" || !link.starts_with("https://europepmc.org/")
            {
                continue;
            }
            let style = as_str(u, "documentStyle");
            let format = if style == "pdf" { "pdf" } else { "html" };
            files.push(FileRef {
                name: format!("{pmcid}.{format}"),
                url: link.to_string(),
                format: format.into(),
                size: None,
                checksum: None,
            });
        }
        // The JATS full text is the cleanest text source for teaching (open access articles only).
        files.push(FileRef {
            name: format!("{pmcid}.xml"),
            url: format!("https://www.ebi.ac.uk/europepmc/webservices/rest/{pmcid}/fullTextXML"),
            format: "xml".into(),
            size: None,
            checksum: None,
        });
        let mut flags = Vec::new();
        if as_str(r, "isOpenAccess") != "Y" {
            flags.push("not-open-access".to_string());
        }
        let authors = as_str(r, "authorString")
            .split(", ")
            .take(8)
            .map(|a| clean(a.trim_end_matches('.'), 120))
            .filter(|a| !a.is_empty())
            .collect();
        out.push(Item {
            source: "europe-pmc".into(),
            id: pmcid.to_string(),
            title: plain_text(as_str(r, "title"), MAX_TITLE_CHARS),
            authors,
            year: year_of(as_str(r, "pubYear")),
            kind: "article".into(),
            landing_url: format!("https://europepmc.org/article/PMC/{}", enc(pmcid)),
            summary: plain_text(as_str(r, "abstractText"), MAX_SUMMARY_CHARS),
            licence_raw: clean(as_str(r, "license"), 64),
            files,
            flags,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_recorded_search() {
        let items =
            parse_search(include_str!("../../tests/fixtures/europe_pmc_search.json")).unwrap();
        assert!(!items.is_empty());
        let a = &items[0];
        assert_eq!(a.id, "PMC13876350");
        assert_eq!(a.licence_raw, "cc by");
        assert_eq!(crate::licence::normalise(&a.licence_raw).id, "CC-BY");
        // The DOI link needs a subscription: only the open access links and the JATS XML stay.
        assert!(a
            .files
            .iter()
            .all(|f| f.url.starts_with("https://europepmc.org/") || f.format == "xml"));
        assert!(a.flags.is_empty());
    }
}
