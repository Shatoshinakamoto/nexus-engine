//! File: crates/nexus-library/src/learn.rs
//!
//! Purpose: "Learn" (KNOW-18): turns the stored files of a library item into text and teaches it into a
//! category database (nexus-catdb), the native database-style model store, with the item's source link and
//! licence in every passage's source label so answers can cite where they came from.
//!
//! Text by format: `txt`/`md` as is; `html` through nexus-sitelearn's extractor; `xml` (JATS, Atom) with tags
//! dropped; `json`/`jsonl`/`csv`/`tsv` as the first rows (bounded) so the database knows the data's shape and
//! content; `pdf`/`epub` through the optional external converter (`nexus-docconv`, NTI-45) when it is
//! installed, otherwise skipped with a reason. Archives and binary data formats (`parquet`, `arrow`, `gz`) are
//! listed as skipped: their schema adapters are row KNOW-08 (other thread).
//!
//! Security: the licence gate must allow `train` (fail closed); text is inert data (never executed); passage
//! and per-file caps (CWE-400); the converter runs as a separate jailed process with a timeout (NTI-45).

use serde::{Deserialize, Serialize};

use nexus_catdb::db::CatDb;
use nexus_catdb::docs::{teach_markdown, DocConverter};

use crate::store::{ItemRecord, Store};
use crate::{LibraryError, Result};

/// Most text taken from one data file (rows of JSON/CSV).
pub const MAX_DATA_TEXT_BYTES: usize = 256 * 1024;
/// Passage size for teaching.
pub const CHUNK_CHARS: usize = 2_000;

/// What learning one item did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearnReport {
    pub category: String,
    pub taught_files: Vec<String>,
    pub new_passages: usize,
    /// `(file name, reason)` for files that were not taught.
    pub skipped: Vec<(String, String)>,
}

fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut i = max;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    &s[..i]
}

/// The text of one file, or why there is none.
fn text_of(
    bytes: &[u8],
    format: &str,
    converter: Option<&DocConverter>,
) -> std::result::Result<String, String> {
    let lossy = || String::from_utf8_lossy(bytes).into_owned();
    match format {
        "txt" | "md" => Ok(lossy()),
        "html" => Ok(nexus_sitelearn::extract::extract(&lossy(), "text/html").text),
        "xml" => Ok(crate::text::strip_tags(&lossy(), MAX_DATA_TEXT_BYTES * 4)),
        "json" | "jsonl" | "csv" | "tsv" => Ok(cut(&lossy(), MAX_DATA_TEXT_BYTES).to_string()),
        "pdf" | "epub" => match converter {
            Some(c) => c(bytes, format).map_err(|code| format!("converter: {code}")),
            None => {
                Err("needs the document converter (nexus-docconv), which is not installed".into())
            }
        },
        other => Err(format!("{other} files are not taught yet")),
    }
}

/// Teaches item `rec` into `db` under `category`.
///
/// # Errors
/// `licence_forbids_training`, `catdb_error`, store errors. When no file has text the report is returned with
/// `taught_files` empty and the reasons in `skipped`.
pub fn learn(
    store: &Store,
    rec: &mut ItemRecord,
    db: &mut CatDb,
    category: &str,
    converter: Option<&DocConverter>,
) -> Result<LearnReport> {
    if !rec.uses.train {
        let _ = store.log(&serde_json::json!({
            "action": "refused_learn", "source": rec.item.source, "id": rec.item.id, "licence": rec.uses.licence.id
        }));
        return Err(LibraryError("licence_forbids_training"));
    }
    let mut report = LearnReport {
        category: category.to_string(),
        taught_files: Vec::new(),
        new_passages: 0,
        skipped: Vec::new(),
    };
    for f in rec.files.clone() {
        let bytes = match store.read_file(&f) {
            Ok(b) => b,
            Err(e) => {
                report.skipped.push((f.name.clone(), e.0.to_string()));
                continue;
            }
        };
        let text = match text_of(&bytes, &f.format, converter) {
            Ok(t) if !t.trim().is_empty() => t,
            Ok(_) => {
                report.skipped.push((f.name.clone(), "no text".into()));
                continue;
            }
            Err(why) => {
                report.skipped.push((f.name.clone(), why));
                continue;
            }
        };
        // Source label: the landing page, the file and the licence, so routed answers can cite and credit.
        let name = format!(
            "{} | {} | licence {}",
            rec.item.landing_url, f.name, rec.uses.licence.id
        );
        match teach_markdown(db, category, &name, &text, CHUNK_CHARS) {
            Ok(t) => {
                report.new_passages += t.new;
                report.taught_files.push(f.name.clone());
            }
            Err(e) => report.skipped.push((f.name.clone(), e.0.to_string())),
        }
    }
    if report.taught_files.is_empty() {
        // Not an error: the report carries why each file was skipped (for example "needs the document
        // converter"), which the caller shows. Nothing is saved or logged as learned.
        return Ok(report);
    }
    if !rec.taught.iter().any(|c| c == category) {
        rec.taught.push(category.to_string());
    }
    store.save(rec)?;
    let _ = store.log(&serde_json::json!({
        "action": "learn", "source": rec.item.source, "id": rec.item.id, "category": category,
        "new_passages": report.new_passages, "licence": rec.uses.licence.id
    }));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::{sample_item, scratch};
    use crate::store::StoredFile;

    fn record(store: &Store, licence: &str, text: &[u8], format: &str) -> ItemRecord {
        let terms = crate::terms::TermsRegistry::bundled().unwrap();
        let mut item = sample_item();
        item.licence_raw = licence.into();
        let uses =
            crate::licence::decide(&item, terms.source("zenodo").unwrap(), &Default::default());
        let (path, sha) = store.put_file(text, format).unwrap();
        ItemRecord {
            item,
            uses,
            terms_url: String::new(),
            terms_checked: "2026-12-26".into(),
            added_at: 1,
            picked_by: "hand-picked".into(),
            files: vec![StoredFile {
                name: format!("a.{format}"),
                url: "https://zenodo.org/a".into(),
                format: format.into(),
                bytes: text.len() as u64,
                sha256: sha,
                source_checksum: None,
                checksum_verified: false,
                path,
                fetched_at: 1,
            }],
            taught: vec![],
            skipped: Vec::new(),
        }
    }

    #[test]
    fn teaches_open_licence_and_refuses_no_derivatives() {
        let root = scratch("learn");
        let store = Store::open(&root).unwrap();
        let mut db = CatDb::open(root.join("cat.db")).unwrap();
        let mut ok = record(
            &store,
            "cc-by-4.0",
            b"Reservoir levels in Victoria rose by ten percent in winter.",
            "txt",
        );
        let r = learn(&store, &mut ok, &mut db, "science/water", None).unwrap();
        assert_eq!(r.taught_files, vec!["a.txt".to_string()]);
        assert!(r.new_passages >= 1);
        assert_eq!(
            store.load("zenodo", "123").unwrap().taught,
            vec!["science/water".to_string()]
        );
        let mut nd = record(&store, "cc-by-nd-4.0", b"text", "txt");
        assert_eq!(
            learn(&store, &mut nd, &mut db, "x", None).unwrap_err().0,
            "licence_forbids_training"
        );
        let mut pdf = record(&store, "cc-by-4.0", b"%PDF-1.4", "pdf");
        let r = learn(&store, &mut pdf, &mut db, "x", None).unwrap();
        assert!(r.taught_files.is_empty());
        assert!(r.skipped[0].1.contains("document converter"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
