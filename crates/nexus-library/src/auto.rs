//! File: crates/nexus-library/src/auto.rs
//!
//! Purpose: automatic mode (KNOW-19). Instead of hand-picking, the person writes a rule: words to search,
//! which sources, which licences they accept, whether items must allow training, and hard caps on items and
//! bytes. [`plan`] chooses from search results without touching the network (so the desktop can show a dry
//! run first); [`run`] searches, previews, plans and downloads, pacing every call by the source's terms.
//!
//! Rules are off until the person makes one; nothing runs on a timer here (the caller schedules runs).
//!
//! Security: automatic mode never uses a source whose terms do not allow programs to run unattended
//! (`automated: false`, for example the UCSC database); the licence gate still decides every item (a rule can
//! only narrow it, never widen it); caps are clamped (at most 200 items and 2 GiB a run, CWE-400); every pick
//! and skip is written to the ledger with the rule's name (NIST SP 800-53 AU-2).

use serde::{Deserialize, Serialize};

use crate::client::{Library, ResultRow};
use crate::licence::Uses;
use crate::terms::TermsRegistry;
use crate::{LibraryError, Result};

/// Most items one run may take.
pub const MAX_ITEMS: u32 = 200;
/// Most bytes one run may download.
pub const MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// What every chosen item must allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Need {
    /// Download and keep.
    Download,
    /// Download, keep and teach or train.
    Train,
}

/// An automatic rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRule {
    /// Short name (letters, digits, `-`, `_`; shown in the ledger as `auto:<name>`).
    pub name: String,
    /// Search words.
    pub query: String,
    /// Source ids from the terms registry.
    pub sources: Vec<String>,
    pub need: Need,
    /// Accepted licence ids (normalised, e.g. `CC-BY-4.0`, `CC0-1.0`); empty = any the gate allows.
    #[serde(default)]
    pub licences: Vec<String>,
    /// File formats to fetch (`pdf`, `txt`, `csv`, ...); empty = all listed files.
    #[serde(default)]
    pub formats: Vec<String>,
    pub max_items: u32,
    pub max_bytes: u64,
    /// Results looked at per source.
    #[serde(default = "per_source")]
    pub per_source: u32,
}

fn per_source() -> u32 {
    20
}

impl AutoRule {
    /// Checks a rule.
    ///
    /// # Errors
    /// `bad_rule_name`, `empty_query`, `no_sources`, `unknown_source`, `source_not_automated`, `bad_caps`.
    pub fn validate(&self, terms: &TermsRegistry) -> Result<()> {
        if self.name.is_empty()
            || self.name.len() > 40
            || !self
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(LibraryError("bad_rule_name"));
        }
        if self.query.trim().is_empty() || self.query.len() > 300 {
            return Err(LibraryError("empty_query"));
        }
        if self.sources.is_empty() {
            return Err(LibraryError("no_sources"));
        }
        for s in &self.sources {
            let t = terms.source(s).ok_or(LibraryError("unknown_source"))?;
            if !t.automated {
                return Err(LibraryError("source_not_automated"));
            }
        }
        if self.max_items == 0
            || self.max_items > MAX_ITEMS
            || self.max_bytes == 0
            || self.max_bytes > MAX_BYTES
            || !(1..=100).contains(&self.per_source)
        {
            return Err(LibraryError("bad_caps"));
        }
        Ok(())
    }
}

/// One planned pick or skip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Planned {
    pub source: String,
    pub id: String,
    pub title: String,
    pub take: bool,
    pub reason: String,
    /// Bytes this item is expected to download (known sizes only).
    pub bytes: u64,
}

fn allows(u: &Uses, need: Need) -> bool {
    match need {
        Need::Download => u.download,
        Need::Train => u.download && u.train,
    }
}

/// Chooses items from `rows` under `rule` (pure; no network).
pub fn plan(rule: &AutoRule, rows: &[ResultRow]) -> Vec<Planned> {
    let mut out = Vec::new();
    let (mut items, mut bytes) = (0u32, 0u64);
    for r in rows {
        let files: Vec<_> = r
            .item
            .files
            .iter()
            .filter(|f| rule.formats.is_empty() || rule.formats.iter().any(|x| x == &f.format))
            .collect();
        let size: u64 = files.iter().filter_map(|f| f.size).sum();
        let (take, reason) = if !allows(&r.uses, rule.need) {
            (
                false,
                r.uses
                    .reasons
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "The licence does not allow this.".into()),
            )
        } else if !rule.licences.is_empty()
            && !rule
                .licences
                .iter()
                .any(|l| l.eq_ignore_ascii_case(&r.uses.licence.id))
        {
            (
                false,
                format!("Licence {} is not in the rule's list.", r.uses.licence.id),
            )
        } else if files.is_empty() {
            (false, "No files in the chosen formats.".into())
        } else if items >= rule.max_items {
            (false, "The rule's item limit is reached.".into())
        } else if bytes.saturating_add(size) > rule.max_bytes {
            (false, "The rule's size limit would be passed.".into())
        } else {
            items += 1;
            bytes += size;
            (true, "Matches the rule.".into())
        };
        out.push(Planned {
            source: r.item.source.clone(),
            id: r.item.id.clone(),
            title: r.item.title.clone(),
            take,
            reason,
            bytes: size,
        });
    }
    out
}

/// What a run did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoReport {
    pub rule: String,
    pub planned: Vec<Planned>,
    pub downloaded: Vec<String>,
    /// `(source:id, error code)`.
    pub failed: Vec<(String, String)>,
    /// `(source, error code)` for searches that failed.
    pub search_errors: Vec<(String, String)>,
}

/// Runs `rule` once. With `dry_run` nothing is downloaded.
///
/// # Errors
/// Rule validation codes.
pub async fn run(lib: &Library, rule: &AutoRule, dry_run: bool) -> Result<AutoReport> {
    rule.validate(&lib.terms)?;
    let mut rows = Vec::new();
    let mut search_errors = Vec::new();
    for s in &rule.sources {
        match lib.search(s, &rule.query, 1, rule.per_source, None).await {
            Ok(o) => {
                for r in o.results {
                    if r.item.files.is_empty() && allows(&r.uses, rule.need) {
                        match lib.preview(r.item.clone()).await {
                            Ok(p) => rows.push(p),
                            Err(e) => search_errors.push((s.clone(), e.0.to_string())),
                        }
                    } else {
                        rows.push(r);
                    }
                }
            }
            Err(e) => search_errors.push((s.clone(), e.0.to_string())),
        }
    }
    let planned = plan(rule, &rows);
    let mut report = AutoReport {
        rule: rule.name.clone(),
        planned: planned.clone(),
        downloaded: Vec::new(),
        failed: Vec::new(),
        search_errors,
    };
    let picked_by = format!("auto:{}", rule.name);
    for (p, r) in planned.iter().zip(rows.iter()) {
        let _ = lib.store.log(&serde_json::json!({
            "action": if p.take { "auto_pick" } else { "auto_skip" }, "rule": rule.name, "source": p.source, "id": p.id,
            "reason": p.reason, "dry_run": dry_run
        }));
        if !p.take || dry_run {
            continue;
        }
        let names: Vec<String> = r
            .item
            .files
            .iter()
            .filter(|f| rule.formats.is_empty() || rule.formats.iter().any(|x| x == &f.format))
            .map(|f| f.name.clone())
            .collect();
        match lib.download(&r.item, &names, &picked_by).await {
            Ok(_) => report.downloaded.push(format!("{}:{}", p.source, p.id)),
            Err(e) => report
                .failed
                .push((format!("{}:{}", p.source, p.id), e.0.to_string())),
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FileRef, Item};

    fn row(id: &str, licence: &str, size: u64) -> ResultRow {
        let terms = TermsRegistry::bundled().unwrap();
        let item = Item {
            source: "zenodo".into(),
            id: id.into(),
            title: id.into(),
            authors: vec![],
            year: None,
            kind: "dataset".into(),
            landing_url: format!("https://zenodo.org/records/{id}"),
            summary: String::new(),
            licence_raw: licence.into(),
            files: vec![FileRef {
                name: "d.csv".into(),
                url: "https://zenodo.org/d.csv".into(),
                format: "csv".into(),
                size: Some(size),
                checksum: None,
            }],
            flags: vec![],
        };
        let uses =
            crate::licence::decide(&item, terms.source("zenodo").unwrap(), &Default::default());
        ResultRow { item, uses }
    }

    fn rule() -> AutoRule {
        AutoRule {
            name: "water".into(),
            query: "reservoir".into(),
            sources: vec!["zenodo".into()],
            need: Need::Train,
            licences: vec![],
            formats: vec![],
            max_items: 2,
            max_bytes: 1_000,
            per_source: 20,
        }
    }

    #[test]
    fn plan_respects_licences_and_caps() {
        let rows = vec![
            row("1", "cc-by-4.0", 100),
            row("2", "cc-by-nd-4.0", 100),
            row("3", "", 100),
            row("4", "cc0-1.0", 950),
            row("5", "cc0-1.0", 10),
            row("6", "mit", 10),
        ];
        let p = plan(&rule(), &rows);
        let taken: Vec<&str> = p.iter().filter(|x| x.take).map(|x| x.id.as_str()).collect();
        assert_eq!(taken, vec!["1", "5"]);
        assert!(p[1].reason.contains("changed works"));
        assert!(p[3].reason.contains("size limit"));
        assert!(p[5].reason.contains("item limit"));
        let mut only_cc0 = rule();
        only_cc0.licences = vec!["CC0-1.0".into()];
        let taken: Vec<String> = plan(&only_cc0, &rows)
            .into_iter()
            .filter(|x| x.take)
            .map(|x| x.id)
            .collect();
        // Item 1 is now skipped, so item 4 (950 bytes) fits and item 5 (10 bytes) still fits under 1,000.
        assert_eq!(taken, vec!["4".to_string(), "5".to_string()]);
    }

    #[test]
    fn rules_are_validated() {
        let terms = TermsRegistry::bundled().unwrap();
        assert!(rule().validate(&terms).is_ok());
        let mut r = rule();
        r.sources = vec!["openalex".into()];
        assert_eq!(r.validate(&terms).unwrap_err().0, "source_not_automated");
        let mut r = rule();
        r.max_items = 10_000;
        assert_eq!(r.validate(&terms).unwrap_err().0, "bad_caps");
        let mut r = rule();
        r.name = "a b".into();
        assert_eq!(r.validate(&terms).unwrap_err().0, "bad_rule_name");
    }
}
