//! File: crates/nexus-sitelearn/src/sink.rs
//!
//! Purpose: NXDB-53, where learned pages go. Site learning wrote only into a catdb database; this module puts the
//! three store operations the learner uses (remember a page through the research cache, teach a further part,
//! forget an old part) behind [`PageSink`], with two implementations chosen by `sitelearn.json` `sink`:
//!   * `catdb` (default, unchanged behaviour): `<dir>/<name>.catdb` through `nexus-catdb`;
//!   * `nxdb`: an NXDB store folder `<dir>/<name>.nxdb` through the `nxdb` crate's edit path (the same
//!     `EditStore` calls `nxdb store op` makes, NXDB-52), created empty on first use.
//!
//! Inputs: a database name already checked by the learner (`[a-z0-9_-]{1,48}`), page text from the crawl
//! (untrusted, already scrubbed and capped by the learner), categories built by `page_category`.
//! Outputs: passage / document ids (stored in the ledger to forget old parts later).
//!
//! Security controls:
//! - CWE-22: the store path is `<dir>/<name>.nxdb` with an allow-listed name; never a path from a request.
//! - CWE-20: catdb categories (`a-z0-9-`) are mapped to NXDB topic names (`-` becomes `_`); the `nxdb` crate checks
//!   topic syntax, text size and link rules again.
//! - NIST SI-7: every NXDB read goes through the chunk-verified partition reader; an edit is committed by the
//!   store's own journal (crash-safe).
//! - CWE-209: `nxdb` error text (it can hold paths) is mapped to fixed codes (`empty_text`, `not_found`, `nxdb`).
//! - CWE-522 / CWE-598: a store that refuses a link because it lets its holder in answers `link_secret` in both cases, so
//!   the learner marks the page as skipped instead of failing the round.
//! - CWE-639: a page's passages are forgotten by their number AND the link they came from ([`PageSink::forget`]).
//! - OWASP LLM01: page text stays reference data; NXDB's composer labels and neutralises it like catdb.
//!
//! Dependencies: nexus-catdb, nexus-nxdb (workspace crates; no new third-party crate).

use std::path::{Path, PathBuf};

use crate::SiteLearnError;

/// One store the learner writes pages into.
pub trait PageSink {
    /// Remembers part 1 of a page through the research cache (one current copy per link). Returns the ids written
    /// (NXDB may split a long part; catdb returns one).
    fn remember(
        &mut self,
        url: &str,
        title: &str,
        text: &str,
        category: &str,
    ) -> Result<Vec<i64>, SiteLearnError>;
    /// Teaches a further part of a page, cited as `source`.
    fn teach(&mut self, category: &str, text: &str, source: &str) -> Result<i64, SiteLearnError>;
    /// Forgets one passage or document of the page `link`: the page itself, or a part cited as `link#part-N`.
    /// `not_found` when it is already gone, and when it came from anywhere else.
    ///
    /// Security: the ledger notes only numbers, and a number may belong to another document by now (forgotten by hand, a
    /// text that somebody else had taught before), so the number alone removes nothing (CWE-639, CWE-672).
    fn forget(&mut self, id: i64, link: &str) -> Result<(), SiteLearnError>;
    /// Removes `category` and its sub-categories when they hold no passage, plus empty parents
    /// (SL-PC-7: a forgotten site leaves no empty `web/<host>` categories). Returns how many were
    /// removed. Sinks without a category tree (NXDB topics) remove nothing.
    fn prune_empty(&mut self, _category: &str) -> Result<usize, SiteLearnError> {
        Ok(0)
    }
}

/// `sitelearn.json` `sink` values.
pub const SINKS: &[&str] = &["catdb", "nxdb"];

/// Opens the sink `kind` for database `name` under `dir` (the learner's data folder).
///
/// Errors: `bad_config` (unknown kind), catdb's codes, `nxdb` (the NXDB store could not be created or opened).
pub fn open(kind: &str, dir: &Path, name: &str) -> Result<Box<dyn PageSink>, SiteLearnError> {
    match kind {
        "catdb" => Ok(Box::new(CatdbSink(nexus_catdb::CatDb::open(
            dir.join(format!("{name}.catdb")),
        )?))),
        "nxdb" => Ok(Box::new(NxdbSink::open(&nxdb_store_path(dir, name))?)),
        _ => Err(SiteLearnError("bad_config")),
    }
}

/// The NXDB store folder of database `name`.
pub fn nxdb_store_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.nxdb"))
}

/// catdb category -> NXDB topic: `-` (allowed in catdb names) becomes `_` (NXDB topics allow `[A-Za-z0-9_/]`).
pub fn nxdb_topic(category: &str) -> String {
    category.replace('-', "_")
}

struct CatdbSink(nexus_catdb::CatDb);

/// catdb codes the learner acts on keep their name; every other code goes through the crate's usual mapping.
fn catdb_code(e: nexus_catdb::CatDbError) -> SiteLearnError {
    match e.0 {
        "no_tokens" | "empty_text" | "not_found" => SiteLearnError(e.0),
        "url_credentials" => SiteLearnError("link_secret"),
        // The store will never take this page as it is, so asking for it again does not help (CWE-835).
        "bad_label" | "bad_text" | "text_too_large" => SiteLearnError("not_storable"),
        _ => e.into(),
    }
}

impl PageSink for CatdbSink {
    fn remember(
        &mut self,
        url: &str,
        title: &str,
        text: &str,
        category: &str,
    ) -> Result<Vec<i64>, SiteLearnError> {
        Ok(vec![
            self.0
                .research_remember(url, title, text, category, None)
                .map_err(catdb_code)?
                .passage_id,
        ])
    }
    fn teach(&mut self, category: &str, text: &str, source: &str) -> Result<i64, SiteLearnError> {
        Ok(self
            .0
            .teach(category, text, source)
            .map_err(catdb_code)?
            .passage_id)
    }
    fn forget(&mut self, id: i64, link: &str) -> Result<(), SiteLearnError> {
        self.0.forget_from(id, link).map(|_| ()).map_err(catdb_code)
    }
    fn prune_empty(&mut self, category: &str) -> Result<usize, SiteLearnError> {
        // SECURITY: catdb prunes only categories whose subtree holds no passage (fail closed).
        Ok(self.0.prune_empty(category).map_err(catdb_code)?.len())
    }
}

/// An NXDB store opened for edits.
pub struct NxdbSink {
    st: nexus_nxdb::store::EditStore,
}

/// Maps an `nxdb` edit error (free text, may hold paths) to a fixed code (CWE-209).
fn nxdb_code(e: &str) -> SiteLearnError {
    // First, because this message names the link's parameter, which can be any word.
    if e.contains("carries a secret") || e.contains("links with a user name or password") {
        SiteLearnError("link_secret")
    } else if e.contains("no words") || e.contains("empty") {
        SiteLearnError("empty_text")
    } else if e.contains("no document with id") {
        SiteLearnError("not_found")
    } else if e.contains("without NUL") || e.contains("without control characters") {
        // As in `catdb_code`: too long, or with characters the store never takes.
        SiteLearnError("not_storable")
    } else {
        SiteLearnError("nxdb")
    }
}

impl NxdbSink {
    /// Opens the store at `path`, creating it first when the folder does not exist.
    ///
    /// An NXDB router needs at least two topics, so a new store is built from two seed documents in
    /// [`SEED_TOPICS`] (ids [`SEED_IDS`]) and both are forgotten at once: the store then holds no document, and
    /// learned pages are taught into their own topics. This is the same seed pattern `nxdb`'s notebook uses.
    ///
    /// Security: the seed corpus is a new file beside the store (create-new, removed afterwards: CWE-367,
    /// CWE-377); `store::build` refuses an existing output folder, so a race cannot overwrite a store.
    pub fn open(path: &Path) -> Result<Self, SiteLearnError> {
        let created = if path.exists() {
            false
        } else {
            let parent = path.parent().ok_or(SiteLearnError("nxdb"))?;
            let corpus = parent.join(format!(
                ".{}.seed-{}.jsonl",
                path.file_name().and_then(|n| n.to_str()).unwrap_or("store"),
                std::process::id()
            ));
            let mut lines = String::new();
            for (topic, id) in SEED_TOPICS.iter().zip(SEED_IDS) {
                let line = serde_json::json!({
                    "id": id,
                    "topic": topic,
                    "shard": format!("{topic}/s0"),
                    "text": "seed document of a site learning store, forgotten when the store is created",
                });
                lines.push_str(&line.to_string());
                lines.push('\n');
            }
            {
                use std::io::Write;
                // SECURITY: create_new never follows or truncates an existing file (CWE-59, CWE-367).
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&corpus)
                    .map_err(|_| SiteLearnError("io"))?;
                let wrote = f.write_all(lines.as_bytes());
                drop(f);
                if wrote.is_err() {
                    let _ = std::fs::remove_file(&corpus);
                    return Err(SiteLearnError("io"));
                }
            }
            let built =
                nexus_nxdb::store::build(&corpus, path, nexus_nxdb::router::DEFAULT_SKETCH_BITS);
            let _ = std::fs::remove_file(&corpus);
            built.map_err(|_| SiteLearnError("nxdb"))?;
            true
        };
        let mut st =
            nexus_nxdb::store::EditStore::open_with(path, nexus_nxdb::sliced::SlicedUse::OneShot)
                .map_err(|_| SiteLearnError("nxdb"))?;
        if created {
            for id in SEED_IDS {
                st.forget(id).map_err(|_| SiteLearnError("nxdb"))?;
            }
        }
        Ok(Self { st })
    }
}

/// Topics of the two seed documents a new NXDB store is built from (never used by site categories, which start
/// with the database name's own path such as `web/...`).
pub const SEED_TOPICS: [&str; 2] = ["nxdb_seed/a", "nxdb_seed/b"];
/// Ids of the seed documents (forgotten right after the build).
pub const SEED_IDS: [u64; 2] = [1, 2];

impl PageSink for NxdbSink {
    fn remember(
        &mut self,
        url: &str,
        title: &str,
        text: &str,
        category: &str,
    ) -> Result<Vec<i64>, SiteLearnError> {
        let r = self
            .st
            .research_remember(url, title, text, &nxdb_topic(category), None)
            .map_err(|e| nxdb_code(&e))?;
        // Ids are below 2^63 in practice; a larger one is refused rather than wrapped (CWE-681).
        r.docs
            .iter()
            .map(|d| i64::try_from(*d).map_err(|_| SiteLearnError("nxdb")))
            .collect()
    }
    fn teach(&mut self, category: &str, text: &str, source: &str) -> Result<i64, SiteLearnError> {
        let r = self
            .st
            .teach_with_source(&nxdb_topic(category), text, None, Some(source))
            .map_err(|e| nxdb_code(&e))?;
        // A duplicate of a text already in the topic answers with that document (nothing written).
        let id = r.duplicate_of.unwrap_or(r.id);
        i64::try_from(id).map_err(|_| SiteLearnError("nxdb"))
    }
    fn forget(&mut self, id: i64, link: &str) -> Result<(), SiteLearnError> {
        let id = u64::try_from(id).map_err(|_| SiteLearnError("not_found"))?;
        self.st
            .forget_from(id, Some(link))
            .map(|_| ())
            .map_err(|e| nxdb_code(&e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sitelearn-sink-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn topics_and_error_codes() {
        assert_eq!(nxdb_topic("web/site-test/docs"), "web/site_test/docs");
        assert_eq!(nxdb_code("text has no words").0, "empty_text");
        assert_eq!(nxdb_code("no document with id 9").0, "not_found");
        assert_eq!(
            nxdb_code("link carries a secret (empty_token): nothing was stored").0,
            "link_secret"
        );
        let bad = "title must be at most 1,200 bytes without control characters";
        assert_eq!(nxdb_code(bad).0, "not_storable");
        // Any other text (it may hold a path) becomes the fixed code (CWE-209).
        assert_eq!(
            nxdb_code("cannot open /home/someone/store/router.nxdbr").0,
            "nxdb"
        );
        assert!(open("sqlite", Path::new("/nonexistent"), "web").is_err());
    }

    #[test]
    fn nxdb_sink_creates_an_empty_store_and_teaches_remembers_and_forgets() {
        let dir = scratch("nxdb");
        let mut s = open("nxdb", &dir, "web").unwrap();
        assert!(nxdb_store_path(&dir, "web").is_dir());
        // No seed corpus file is left beside the store.
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left.len(), 1, "{left:?}");

        let ids = s
            .remember(
                "https://site.test/docs/a.html",
                "Turbopumps",
                "A turbopump feeds propellant.",
                "web/site-test/docs",
            )
            .unwrap();
        assert!(!ids.is_empty());
        let t = s
            .teach(
                "web/site-test/docs",
                "Nozzles accelerate exhaust gases.",
                "https://site.test/docs/b.html",
            )
            .unwrap();
        // The same text again answers with the same document.
        assert_eq!(
            s.teach(
                "web/site-test/docs",
                "Nozzles accelerate exhaust gases.",
                "https://site.test/docs/b.html"
            )
            .unwrap(),
            t
        );
        assert_eq!(
            s.teach("web/site-test/docs", "   ", "x").unwrap_err().0,
            "empty_text"
        );
        let b = "https://site.test/docs/b.html";
        // Another page's link does not reach it, its own does, once.
        assert_eq!(
            s.forget(t, "https://site.test/docs/a.html").unwrap_err().0,
            "not_found"
        );
        s.forget(t, b).unwrap();
        assert_eq!(s.forget(t, b).unwrap_err().0, "not_found");
        assert_eq!(s.forget(-1, b).unwrap_err().0, "not_found");
        drop(s);

        // Reopening keeps what was learned and does not seed again.
        let st = nexus_nxdb::store::Store::open(&nxdb_store_path(&dir, "web"), 64).unwrap();
        let all = st.passages(None, 50, 0).unwrap();
        assert_eq!(all.passages.len(), ids.len(), "{all:?}");
        assert!(all.passages.iter().all(|p| p.topic == "web/site_test/docs"));
        drop(st);
        let _again = open("nxdb", &dir, "web").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
