//! File: crates/nexus-detect/src/dated.rs
//!
//! Purpose: dated copies of outside data for `nexus-catalog` (plan `OMS-E9`): every catalog comes with the day it was
//! taken. A baseline is compiled in, a newer copy may lie in a cache folder, and only an explicit `update` puts one
//! there. Reading never fetches anything, so the same command gives the same answer with and without a network.
//! Inputs: the compiled baseline and the cache folder (`manifest.json` plus one `.jsonl` file per list; untrusted).
//! Outputs: the newest usable copy with its date and source; the two files that `update` writes.
//! Security:
//! - A cached list counts only when its SHA-256 is the one in the cache manifest and its date is a real day that is
//!   not in the future; otherwise the baseline is used and the reason is told (CWE-354, NIST SI-7).
//! - `update` refuses a copy that is not newer than the one in use, so an old list cannot replace a new one
//!   (CWE-1328), and checks every line before anything is written (CWE-20).
//! - File names come from the fixed table [`LISTS`], never from the manifest (CWE-22); sizes are capped (CWE-400);
//!   files are written beside their target and renamed (CWE-362). Errors carry no paths (CWE-209).
//!
//! Dependencies: serde, serde_json, sha2 (workspace pins).

use crate::catalog::CatalogEntry;
use crate::record::utc_timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::time::SystemTime;

/// The lists that ship with a compiled baseline.
pub const LISTS: [&str; 3] = ["mcp-servers", "selfhosted-apps", "awesome-lists"];
/// Largest list read from a cache folder or given to [`update`].
pub const MAX_BYTES: u64 = 256 * 1024 * 1024;
const MANIFEST: &str = "manifest.json";

/// One list with the day it was taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dated {
    /// JSON lines of [`CatalogEntry`].
    pub text: String,
    /// `YYYY-MM-DD`.
    pub as_of: String,
    /// Whether this is the updated copy of the cache folder (`false`: the compiled baseline).
    pub cached: bool,
    /// Why a cached copy was passed over, for the person.
    pub warning: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Manifest {
    #[serde(default)]
    lists: BTreeMap<String, Entry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    as_of: String,
    sha256: String,
}

/// Whether `s` is a real calendar day written `YYYY-MM-DD`.
pub fn is_day(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10
        || !b.iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
    {
        return false;
    }
    let n = |r: std::ops::Range<usize>| s[r].parse::<u32>().unwrap_or(0);
    let (y, m, d) = (n(0..4), n(5..7), n(8..10));
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u32::from(leap),
        _ => 0,
    };
    y >= 2000 && (1..=days).contains(&d)
}

/// Today in UTC as `YYYY-MM-DD`.
pub fn today() -> String {
    utc_timestamp(SystemTime::now())[..10].to_string()
}

fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// A text file of at most [`MAX_BYTES`]; `Ok(None)` when it does not exist.
fn read(path: &Path) -> Result<Option<String>, String> {
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read: {}", e.kind())),
    };
    let mut text = String::new();
    // SECURITY: one byte past the cap, so a longer file is refused instead of cut (CWE-400).
    f.take(MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read: {}", e.kind()))?;
    if text.len() as u64 > MAX_BYTES {
        return Err("too large".into());
    }
    Ok(Some(text))
}

/// Parses a list; the error names the line.
///
/// # Errors
/// The first line that is not a catalog entry.
pub fn entries(text: &str) -> Result<Vec<CatalogEntry>, String> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, l)| {
            serde_json::from_str(l).map_err(|_| format!("line {} is not a catalog entry", i + 1))
        })
        .collect()
}

/// The cached copy of `name`, checked; `Ok(None)` when there is none.
fn cached(name: &str, cache: &Path, today: &str) -> Result<Option<(String, String)>, String> {
    let Some(m) = read(&cache.join(MANIFEST))? else {
        return Ok(None);
    };
    let m: Manifest = serde_json::from_str(&m).map_err(|_| "its manifest is damaged")?;
    let Some(e) = m.lists.get(name) else {
        return Ok(None);
    };
    if !is_day(&e.as_of) || e.as_of.as_str() > today {
        return Err("its date is not a past day".into());
    }
    let text = read(&cache.join(format!("{name}.jsonl")))?.ok_or("its file is missing")?;
    // SECURITY: a changed or half-written list is never used (CWE-354).
    if sha256_hex(text.as_bytes()) != e.sha256 {
        return Err("its checksum does not match".into());
    }
    Ok(Some((text, e.as_of.clone())))
}

/// The newest usable copy of the list `name`: the cached one when it is sound and newer than the baseline.
/// Never fetches. `today` is `YYYY-MM-DD` (a parameter, so that tests are repeatable).
pub fn newest(name: &str, baseline: (&str, &str), cache: Option<&Path>, today: &str) -> Dated {
    let (text, as_of) = baseline;
    let mut warning = None;
    match cache.map(|c| cached(name, c, today)) {
        Some(Ok(Some((text, day)))) if day.as_str() > as_of => {
            return Dated {
                text,
                as_of: day,
                cached: true,
                warning: None,
            }
        }
        Some(Err(why)) => warning = Some(format!("the updated copy is not used: {why}")),
        _ => {}
    }
    Dated {
        text: text.to_string(),
        as_of: as_of.to_string(),
        cached: false,
        warning,
    }
}

/// Puts a newer copy of `name` into the cache folder and returns its number of entries.
///
/// # Errors
/// A name outside [`LISTS`], a date that is not a past day or not newer than `in_use`, a list that is empty or has a
/// damaged line, or a file that cannot be written. Nothing is changed in these cases.
pub fn update(
    name: &str,
    text: &str,
    as_of: &str,
    in_use: &str,
    cache: &Path,
    today: &str,
) -> Result<usize, String> {
    if !LISTS.contains(&name) {
        return Err("unknown list".into());
    }
    if !is_day(as_of) || as_of > today {
        return Err("--as-of must be a past day, written YYYY-MM-DD".into());
    }
    // SECURITY: no way back to an older copy (CWE-1328).
    if as_of <= in_use {
        return Err(format!(
            "the copy in use is as of {in_use}, which is not older"
        ));
    }
    let count = entries(text)?.len();
    if count == 0 || text.len() as u64 > MAX_BYTES {
        return Err("the list is empty or too large".into());
    }
    std::fs::create_dir_all(cache).map_err(|e| format!("cannot create the cache: {}", e.kind()))?;
    let mut m: Manifest = match read(&cache.join(MANIFEST))? {
        // A damaged manifest is replaced: its lists were not usable anyway.
        Some(t) => serde_json::from_str(&t).unwrap_or_default(),
        None => Manifest::default(),
    };
    m.lists.insert(
        name.to_string(),
        Entry {
            as_of: as_of.to_string(),
            sha256: sha256_hex(text.as_bytes()),
        },
    );
    let put = |file: &str, body: &str| {
        let part = cache.join(format!("{file}.{}.part", std::process::id()));
        std::fs::write(&part, body)
            .and_then(|()| std::fs::rename(&part, cache.join(file)))
            .map_err(|e| {
                let _ = std::fs::remove_file(&part);
                format!("cannot write the cache: {}", e.kind())
            })
    };
    // List first: when the second write fails, the checksum no longer matches and the baseline is used.
    put(&format!("{name}.jsonl"), text)?;
    put(
        MANIFEST,
        &serde_json::to_string_pretty(&m).map_err(|e| e.to_string())?,
    )?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = include_str!("../../../registry/catalog/awesome-lists.jsonl");
    const DAY: &str = "2026-12-12";
    const TODAY: &str = "2026-12-26";

    fn folder(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-dated-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn the_newest_sound_copy_wins_and_says_its_date() {
        let dir = folder("newest");
        let list = "awesome-lists";
        let pick = |c: Option<&Path>| newest(list, (BASE, DAY), c, TODAY);
        assert_eq!((pick(None).as_of.as_str(), pick(None).cached), (DAY, false));
        // An empty cache is no reason for a warning.
        assert_eq!(pick(Some(&dir)).warning, None);
        let newer = BASE.lines().take(2).collect::<Vec<_>>().join("\n");
        assert_eq!(update(list, &newer, "2026-12-20", DAY, &dir, TODAY), Ok(2));
        let got = pick(Some(&dir));
        assert_eq!(
            (got.as_of.as_str(), got.cached, got.text),
            ("2026-12-20", true, newer)
        );
        // A changed file is not used, and the person is told.
        std::fs::write(dir.join("awesome-lists.jsonl"), "{}").unwrap();
        let got = pick(Some(&dir));
        assert!(!got.cached && got.warning.unwrap().contains("checksum"));
        // A manifest from the future or with an invented day is not used either.
        for day in ["2027-01-01", "2026-13-40", "../../etc"] {
            let m =
                format!("{{\"lists\":{{\"{list}\":{{\"as_of\":\"{day}\",\"sha256\":\"0\"}}}}}}");
            std::fs::write(dir.join(MANIFEST), m).unwrap();
            assert!(
                pick(Some(&dir)).warning.unwrap().contains("past day"),
                "{day}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn update_refuses_old_damaged_and_unknown_lists() {
        let dir = folder("refuse");
        for (name, text, day) in [
            ("awesome-lists", BASE, DAY),
            ("awesome-lists", BASE, "2025-01-01"),
            ("awesome-lists", BASE, "2027-01-01"),
            ("awesome-lists", BASE, "yesterday"),
            ("awesome-lists", "", "2026-12-20"),
            ("awesome-lists", "{\"name\":1}", "2026-12-20"),
            ("../awesome-lists", BASE, "2026-12-20"),
        ] {
            assert!(
                update(name, text, day, DAY, &dir, TODAY).is_err(),
                "{name} {day}"
            );
        }
        assert!(!dir.exists(), "a refused update writes nothing");
    }

    #[test]
    fn days_are_real_days() {
        assert!(is_day("2024-02-29") && is_day("2026-12-26") && is_day(&today()));
        for bad in [
            "2026-02-29",
            "2026-00-10",
            "2026-1-1",
            "1999-01-01",
            "2026-12-26T",
            "２０２６-1",
        ] {
            assert!(!is_day(bad), "{bad}");
        }
    }
}
