//! File: claude-rust/core/src/overlap.rs
//!
//! Purpose: SHP-4, engine half (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md): overlap reports. Agents in separate worktrees do
//! not meet in the path locks, but their work meets when it is merged. Here each of them, and the person, announces
//! the paths it plans to change, with a symbol (a function or type name) if it likes. Everybody in the same repository
//! can see who plans the same, and can compare the staged files before a commit.
//! Used by `nexus-develop overlap` and the MCP tool `overlap` (crate::trees_cli), by every run that takes path locks
//! (crate::path_locks::TurnLocks) and by the Develop card (crate::trees_bridge).
//!
//! It is a hint. Nothing may depend on it for permission: any program of the same user can write or delete plans.
//!
//! Layout: `<develop>/overlap-plans/<repository key>/<announcer key>.json`, one file for each holder and checkout.
//!
//! Inputs and trust boundaries: paths, symbols and the files of other programs: untrusted.
//!
//! Security controls:
//! - Paths, symbols and holders follow allow-lists when they are written and again when they are read; one bad entry and
//!   the whole file is ignored (CWE-20, CWE-22). A file counts only under the name of its own holder and checkout
//!   (CWE-345), so it cannot hide or replace the plans of others.
//! - Changes are load, change, save under one operating-system lock file, with an atomic save (CWE-362).
//! - 256 plans for each announcer, 128 announcers, 1 MiB for each file, 200 overlaps in a report; plans end after four
//!   hours (CWE-400).
//! - File names are hashes, so no path text shows in them (CWE-532).
//!
//! Dependencies: crate::{git_run, path_locks, develop, fsutil, audit}, serde; no new crates.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::develop::{exclusive_lock, is_id, now_ms};
use crate::docs_kit::clean_max;
use crate::fsutil::{ensure_private_dir, read_text_capped, remove_file_force, write_file_atomic};
use crate::git_run::{plain_path, Repo};
use crate::path_locks::{lock_path, overlaps, FOLD_CASE};

type R<T> = Result<T, String>;

/// The person, and all `nexus` runs of one checkout together. Threads use their `th_` id.
pub const PERSON: &str = "person";
pub const RUNS: &str = "nexus";
pub const MAX_PLANS: usize = 256;
const MAX_ANNOUNCERS: usize = 128;
const MAX_FILE: usize = 1 << 20;
pub const MAX_HITS: usize = 200;
/// A plan ends this long after it was last announced.
const KEEP_MS: f64 = 4.0 * 3_600_000.0;

/// One announced path.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    /// Relative to the top of the checkout; "" is all of it.
    pub path: String,
    #[serde(default)]
    pub symbol: String,
    /// When it was announced, in ms since 1970.
    pub at: f64,
}

/// The plans of one holder in one checkout.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Announcer {
    pub holder: String,
    /// The checkout's folder.
    pub tree: String,
    pub plans: Vec<Plan>,
    /// Names the announcer for [`Overlaps::clear`].
    #[serde(default)]
    pub key: String,
}

/// Two plans, or a staged file and a plan, that touch the same.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Hit {
    /// The first side: a path that is planned or staged, and by whom ("" for a staged file).
    pub path: String,
    pub holder: String,
    pub tree: String,
    /// The other side.
    pub other: String,
    #[serde(rename = "otherTree")]
    pub other_tree: String,
    #[serde(rename = "otherPath")]
    pub other_path: String,
    /// The symbol both named, or "" when the paths meet.
    pub symbol: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub announcers: Vec<Announcer>,
    pub hits: Vec<Hit>,
    /// There are more than [`MAX_HITS`].
    pub more: bool,
}

/// The plans of one repository, seen from one checkout.
#[derive(Clone, Debug)]
pub struct Overlaps {
    repo: Repo,
    develop_dir: PathBuf,
    dir: PathBuf,
    tree: String,
    /// Where the folder is below the top of the checkout, "" at the top. Paths are given relative to the folder.
    below: String,
}

fn is_holder(s: &str) -> bool {
    s == PERSON || s == RUNS || (s.starts_with("th_") && is_id(s))
}

/// A function or type name, also `Type::name` and `a.b`.
fn is_symbol(s: &str) -> bool {
    (1..=120).contains(&s.chars().count())
        && s.chars()
            .all(|c| c.is_alphanumeric() || "_.:$#~-<>".contains(c))
}

fn key_of(holder: &str, tree: &str) -> String {
    crate::audit::sha256_hex(&format!("{holder}\0{tree}"))[..32].to_string()
}

fn meets(a: &Plan, b: &Plan) -> Option<String> {
    if overlaps(&a.path, &b.path, FOLD_CASE) {
        Some(String::new())
    } else if !a.symbol.is_empty() && a.symbol == b.symbol {
        Some(a.symbol.clone())
    } else {
        None
    }
}

impl Overlaps {
    /// The plans of the repository that holds `folder`.
    pub fn open(develop_dir: &Path, folder: &Path) -> R<Overlaps> {
        let repo = Repo::find(folder)?;
        let real = std::fs::canonicalize(folder).map_err(|_| "The folder does not exist.")?;
        let below = plain_path(&real);
        let below = below
            .strip_prefix(plain_path(&repo.root))
            .map_err(|_| "The folder is not in the repository.")?
            .to_string_lossy()
            .replace('\\', "/");
        Ok(Overlaps {
            below,
            dir: develop_dir
                .join("overlap-plans")
                .join(crate::merge_queue::key_of(&repo)),
            develop_dir: develop_dir.to_path_buf(),
            tree: plain_path(&repo.root).to_string_lossy().into_owned(),
            repo,
        })
    }

    pub fn tree(&self) -> &str {
        &self.tree
    }

    /// The paths as seen from the top of the checkout, checked.
    fn full(&self, paths: &[String]) -> R<Vec<String>> {
        paths
            .iter()
            .map(|p| {
                lock_path(&format!("{}/{}", self.below, lock_path(p)?).trim_start_matches('/'))
            })
            .collect()
    }

    fn file(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}.json"))
    }

    /// One announcer with its plans that still count. None when the file is missing, damaged or not its own.
    fn read(&self, key: &str, now: f64) -> Option<Announcer> {
        let text = read_text_capped(&self.file(key), MAX_FILE).ok()??;
        let mut a: Announcer = serde_json::from_str(&text).ok()?;
        let good = |p: &Plan| {
            lock_path(&p.path).as_deref() == Ok(p.path.as_str())
                && (p.symbol.is_empty() || is_symbol(&p.symbol))
                && p.at.is_finite()
        };
        // SECURITY: the name binds the content to holder and checkout (CWE-345); all entries good or none (CWE-20).
        if !is_holder(&a.holder)
            || a.tree != clean_max(&a.tree, 4096)
            || key_of(&a.holder, &a.tree) != key
            || a.plans.len() > MAX_PLANS
            || !a.plans.iter().all(good)
        {
            return None;
        }
        // A time in the future (a changed clock) ends it too, so nothing stays for ever.
        a.plans
            .retain(|p| (0.0..KEEP_MS).contains(&(now - p.at + 60_000.0)));
        a.key = key.to_string();
        Some(a)
    }

    fn all(&self, now: f64) -> Vec<Announcer> {
        let mut keys: Vec<String> = std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .take(4096)
            .filter_map(|e| Some(e.file_name().to_str()?.strip_suffix(".json")?.to_string()))
            .collect();
        keys.sort();
        keys.iter()
            .filter_map(|k| self.read(k, now))
            .filter(|a| !a.plans.is_empty())
            .take(MAX_ANNOUNCERS)
            .collect()
    }

    /// Changes the plans of `holder` in this checkout under the lock.
    fn change(&self, holder: &str, f: impl FnOnce(&mut Vec<Plan>, f64) -> R<()>) -> R<()> {
        if !is_holder(holder) {
            return Err("Unknown holder.".into());
        }
        let failed = |_| "The plans could not be saved.".to_string();
        ensure_private_dir(&self.develop_dir).map_err(failed)?;
        ensure_private_dir(&self.develop_dir.join("overlap-plans")).map_err(failed)?;
        let _one = exclusive_lock(
            &self.dir,
            "plans.lock",
            "Another program is changing the plans. Try again.",
        )?;
        let now = now_ms();
        let key = key_of(holder, &self.tree);
        let mut a = self.read(&key, now).unwrap_or(Announcer {
            holder: holder.into(),
            tree: self.tree.clone(),
            plans: vec![],
            key: String::new(),
        });
        f(&mut a.plans, now)?;
        if a.plans.is_empty() {
            return remove_file_force(&self.file(&key)).map_err(failed);
        }
        if !self.file(&key).exists() {
            self.tidy(now);
            if self.all(now).len() >= MAX_ANNOUNCERS {
                return Err("Too many announcers in this repository. Drop some first.".into());
            }
        }
        a.key = String::new();
        let text = serde_json::to_string(&a).map_err(|_| "The plans could not be saved.")?;
        write_file_atomic(&self.file(&key), text.as_bytes()).map_err(failed)
    }

    /// Deletes files whose plans have all ended. Damaged ones too: they count for nobody.
    fn tidy(&self, now: f64) {
        for e in std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .take(4096)
        {
            let name = e.file_name();
            if let Some(k) = name.to_str().and_then(|n| n.strip_suffix(".json")) {
                if self.read(k, now).is_none_or(|a| a.plans.is_empty()) {
                    let _ = remove_file_force(&e.path());
                }
            }
        }
    }

    /// Announces `paths` (relative to the opened folder) for `holder`, and returns who else plans the same.
    pub fn announce(&self, holder: &str, paths: &[String], symbol: Option<&str>) -> R<Vec<Hit>> {
        let symbol = symbol.unwrap_or("").to_string();
        if !symbol.is_empty() && !is_symbol(&symbol) {
            return Err("A symbol is one function or type name.".into());
        }
        if paths.is_empty() || paths.len() > MAX_PLANS {
            return Err(format!("Name 1 to {MAX_PLANS} paths."));
        }
        let paths = self.full(paths)?;
        self.change(holder, |plans, at| {
            for path in &paths {
                plans.retain(|p| (&p.path, &p.symbol) != (path, &symbol));
                plans.push(Plan {
                    path: path.clone(),
                    symbol: symbol.clone(),
                    at,
                });
            }
            if plans.len() > MAX_PLANS {
                return Err(
                    "Too many plans. Announce a folder instead of many files, or withdraw some."
                        .into(),
                );
            }
            Ok(())
        })?;
        let mut r = self.report()?.hits;
        r.retain(|h| h.holder == holder && h.tree == self.tree && paths.contains(&h.path));
        Ok(r)
    }

    /// Withdraws the plans of `holder` for `paths` (all when empty) in this checkout.
    pub fn withdraw(&self, holder: &str, paths: &[String]) -> R<()> {
        let paths = self.full(paths)?;
        self.change(holder, |plans, _| {
            plans.retain(|p| !paths.is_empty() && !paths.contains(&p.path));
            Ok(())
        })
    }

    /// Drops an announcer by its key, for the person: one that is gone and did not withdraw.
    pub fn clear(&self, key: &str) -> R<()> {
        // SECURITY: a closed format before it becomes part of a path (CWE-22).
        if key.len() != 32
            || !key
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !self.file(key).exists()
        {
            return Err("There is no such announcer (see: nexus-develop overlap report).".into());
        }
        let _one = exclusive_lock(
            &self.dir,
            "plans.lock",
            "Another program is changing the plans. Try again.",
        )?;
        remove_file_force(&self.file(key)).map_err(|_| "The plans could not be deleted.".into())
    }

    /// All plans of the repository and where they meet. Every pair appears from both sides.
    pub fn report(&self) -> R<Report> {
        let all = self.all(now_ms());
        let (mut hits, mut more) = (Vec::new(), false);
        for a in &all {
            for b in all.iter().filter(|b| b.key != a.key) {
                for p in &a.plans {
                    for q in &b.plans {
                        let Some(symbol) = meets(p, q) else { continue };
                        more |= hits.len() == MAX_HITS;
                        if hits.len() < MAX_HITS {
                            hits.push(Hit {
                                path: p.path.clone(),
                                holder: a.holder.clone(),
                                tree: a.tree.clone(),
                                other: b.holder.clone(),
                                other_tree: b.tree.clone(),
                                other_path: q.path.clone(),
                                symbol,
                            });
                        }
                    }
                }
            }
        }
        Ok(Report {
            announcers: all,
            hits,
            more,
        })
    }

    /// The staged files of this checkout that somebody in another checkout plans to change. Plans for this checkout are
    /// left out: whoever announced them most likely made these very changes.
    pub fn staged(&self) -> R<Vec<Hit>> {
        let raw = self.repo.git().bytes(
            &[
                "diff",
                "--cached",
                "--name-only",
                "--no-renames",
                "--no-ext-diff",
                "-z",
            ],
            None,
        )?;
        let all = self.all(now_ms());
        let mut out = Vec::new();
        for f in raw.split(|b| *b == 0).filter(|f| !f.is_empty()) {
            let path = String::from_utf8_lossy(f).into_owned();
            for a in all.iter().filter(|a| a.tree != self.tree) {
                for q in a
                    .plans
                    .iter()
                    .filter(|q| overlaps(&path, &q.path, FOLD_CASE))
                {
                    if out.len() == MAX_HITS {
                        return Ok(out);
                    }
                    out.push(Hit {
                        path: path.clone(),
                        holder: String::new(),
                        tree: self.tree.clone(),
                        other: a.holder.clone(),
                        other_tree: a.tree.clone(),
                        other_path: q.path.clone(),
                        symbol: q.symbol.clone(),
                    });
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::test_dir;
    use crate::git_run::testing::TestRepo;

    const A: &str = "th_00000000000000aa";
    const B: &str = "th_00000000000000bb";

    fn p(all: &[&str]) -> Vec<String> {
        all.iter().map(|s| s.to_string()).collect()
    }

    /// A repository with a second checkout, seen from both.
    fn two(tag: &str) -> (TestRepo, Overlaps, Overlaps) {
        let d = test_dir(tag);
        std::fs::create_dir_all(&d).unwrap();
        let d = std::fs::canonicalize(d).unwrap();
        let r = TestRepo::new(d.join("repo"));
        r.git(&[
            "worktree",
            "add",
            "-q",
            "-b",
            "two",
            &d.join("two").to_string_lossy(),
        ]);
        let dev = d.join("develop");
        let (a, b) = (
            Overlaps::open(&dev, &r.dir).unwrap(),
            Overlaps::open(&dev, &d.join("two")).unwrap(),
        );
        (r, a, b)
    }

    #[test]
    fn plans_of_two_checkouts_meet_by_path_and_by_symbol() {
        let (_r, a, b) = two("ov-meet");
        assert!(a.announce(A, &p(&["src/foo"]), None).unwrap().is_empty());
        let hits = b
            .announce(B, &p(&["src/foo/a.rs", "src/foobar"]), None)
            .unwrap();
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(
            (hits[0].other.as_str(), hits[0].other_path.as_str()),
            (A, "src/foo")
        );
        a.announce(A, &p(&["x.rs"]), Some("Parser::next")).unwrap();
        let hits = b.announce(B, &p(&["y.rs"]), Some("Parser::next")).unwrap();
        assert!(
            hits.len() == 1 && hits[0].symbol == "Parser::next",
            "{hits:?}"
        );
        // From a folder inside the checkout, paths are relative to that folder.
        std::fs::create_dir_all(Path::new(b.tree()).join("lib")).unwrap();
        let sub = Overlaps::open(&b.develop_dir, &Path::new(b.tree()).join("lib")).unwrap();
        a.announce(A, &p(&["lib/z.rs"]), None).unwrap();
        assert_eq!(sub.announce(B, &p(&["z.rs"]), None).unwrap().len(), 1);
        sub.withdraw(B, &p(&["z.rs"])).unwrap();
        // The same checkout under the same holder is one announcer; withdrawing ends its plans.
        b.withdraw(B, &p(&["y.rs"])).unwrap();
        b.withdraw(B, &p(&["src/foo/a.rs"])).unwrap();
        let r = a.report().unwrap();
        assert!(r.hits.is_empty() && r.announcers.len() == 2, "{r:?}");
        b.withdraw(B, &[]).unwrap();
        assert_eq!(a.report().unwrap().announcers.len(), 1);
        a.clear(&a.report().unwrap().announcers[0].key).unwrap();
        assert!(a.report().unwrap().announcers.is_empty() && a.clear("../x").is_err());
    }

    #[test]
    fn the_staged_check_names_other_checkouts_only() {
        let (r, a, b) = two("ov-staged");
        std::fs::write(r.dir.join("a.txt"), "changed\n").unwrap();
        r.git(&["add", "a.txt"]);
        a.announce(RUNS, &p(&["a.txt"]), None).unwrap();
        assert!(a.staged().unwrap().is_empty(), "made here");
        b.announce(B, &p(&["."]), None).unwrap();
        let s = a.staged().unwrap();
        assert!(
            s.len() == 1 && s[0].path == "a.txt" && s[0].other == B,
            "{s:?}"
        );
        r.git(&["commit", "-q", "-m", "still possible"]);
        assert!(a.staged().unwrap().is_empty());
    }

    #[test]
    fn hostile_text_planted_files_and_floods_are_refused() {
        let (_r, a, b) = two("ov-hostile");
        for bad in ["../x", "/etc", "a\\b", ".git/config", "a\nb"] {
            assert!(a.announce(A, &p(&[bad]), None).is_err(), "{bad}");
        }
        for s in ["a b", "<img src=x>", "a\n", &"x".repeat(121)] {
            assert!(a.announce(A, &p(&["ok"]), Some(s)).is_err(), "{s}");
        }
        assert!(a.announce("somebody", &p(&["ok"]), None).is_err());
        assert!(a.announce(A, &vec!["x".to_string(); 257], None).is_err());
        assert!(a.report().unwrap().announcers.is_empty());

        a.announce(A, &p(&["kept"]), None).unwrap();
        let key = a.report().unwrap().announcers[0].key.clone();
        let text = std::fs::read_to_string(a.file(&key)).unwrap();
        // Another holder's name on it, one bad path in it, no JSON, or a file name that is not its own.
        let other = key_of(B, b.tree());
        for t in [text.clone(), text.replace("kept", "../../x"), "{".into()] {
            std::fs::write(a.file(&other), t).unwrap();
            assert_eq!(a.report().unwrap().announcers.len(), 1);
        }
        // Under its right name, one bad path makes the whole file count for nothing.
        std::fs::write(a.file(&key), text.replace("kept", "../../x")).unwrap();
        assert!(a.report().unwrap().announcers.is_empty());
        // Old plans end, and so do those from the future.
        for at in ["0.0", "9e15", "1e999"] {
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            let was = v["plans"][0]["at"].to_string();
            std::fs::write(a.file(&key), text.replace(&was, at)).unwrap();
            assert!(a.report().unwrap().announcers.is_empty(), "{at}");
        }
        let many: Vec<String> = (0..MAX_PLANS).map(|i| format!("f{i}")).collect();
        a.announce(A, &many, None).unwrap();
        assert!(a
            .announce(A, &p(&["one-more"]), None)
            .unwrap_err()
            .contains("Too many"));
        b.announce(B, &p(&["."]), None).unwrap();
        let r = a.report().unwrap();
        assert!(r.hits.len() == MAX_HITS && r.more);
    }
}
