//! File: crates/nexus-runtime/src/share_publishers.rs
//!
//! Security summary: CWE-20, CWE-200, CWE-345, CWE-362, CWE-400, CWE-636, CWE-732, CWE-862, NIST AC-3, AU-2, SI-7
//! (details below).
//!
//! Purpose: the publishers of community items (community sharing hub plan rows CSH-54 and CSH-57): the keys a person
//! trusts, a notice when one of them publishes something, and one page per publisher key.
//!
//! What trusting a key means, and what it does not: a trusted publisher can be searched for and new items of the key are
//! announced. Nothing is fetched, installed or used because of it, and every check (signature, withdrawal, files, fit,
//! the person's own consent) stays the same for a trusted key.
//!
//! Routes (management token; the POST refuses cross-origin calls). They work on files of this computer only:
//! - `GET  /v1/nexus/swarm/share/publishers`: the trusted keys, each with what was listed since the person last looked.
//! - `POST /v1/nexus/swarm/share/publishers` `{"key": "<64 hex>", "action": "trust"|"forget"|"seen", "name": "..."}`:
//!   changes one entry. `name` is the person's own word for the key, only with `trust`.
//! - `GET  /v1/nexus/swarm/share/publisher?key=&mature=`: what this computer knows about one key: its listed items, when
//!   the first one was seen, whether the master has withdrawn the key, and versions the key signed twice.
//!
//! Inputs/outputs and trust boundaries: requests (from the owner's app with the management token); listings (their
//! signature was checked when they were added; titles and names in them are still words of a stranger).
//!
//! Security controls:
//! - A key is the identity (CWE-345): entries hold the whole public key. A name is only a label that the person typed;
//!   the names in listings are never used to tell publishers apart.
//! - Input (CWE-20): keys are 64 lowercase hex digits; a label is at most 60 characters without control or direction
//!   characters; unknown fields are refused.
//! - Limits (CWE-400): 256 trusted keys (the limit of the index filter), 5 new items per key in the answer.
//! - Storage (CWE-732, CWE-362): `<share>/publishers.json`, owner-only and written through a rename; one change at a
//!   time. A file that cannot be read is an error, never an empty list that the next change would write back (CWE-636).
//! - Privacy (CWE-200): whom a person trusts is shown on management routes only and never leaves this computer.
//! - Audit (NIST AU-2, CWE-117): trusting and forgetting a key are recorded with fixed texts.
//!
//! Dependencies: crate modules, nexus-share (index), axum, serde_json, tokio. No new third-party package.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use axum::extract::Query as UrlQuery;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_share::index::{Index, Query};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::share_hub::{held_list, read_small, write_private};
use crate::share_routes::{index_path, share_dir, share_root};

/// Most trusted keys (the index filters by at most this many).
pub const MAX_TRUSTED: usize = 256;
/// Longest label in characters.
const MAX_LABEL: usize = 60;
/// New items named per key in the list; the total is always given.
const MAX_NEW: u32 = 5;
/// Items on a publisher's page.
const MAX_ITEMS: u32 = 100;
/// Largest `publishers.json`.
const MAX_FILE: usize = 256 * 1024;

/// One trusted publisher key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Trusted {
    /// Ed25519 public key, 64 lowercase hex digits.
    key: String,
    /// The person's own label, empty when there is none.
    name: String,
    /// When the person trusted the key (UTC).
    since: String,
    /// Listings that arrived after this time are new (UTC).
    seen: String,
}

/// `publishers.json`.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    trusted: Vec<Trusted>,
}

/// One change of the file at a time (CWE-362).
static CHANGE: Mutex<()> = Mutex::new(());

fn file(swarm_dir: &Path) -> PathBuf {
    share_root(swarm_dir).join("publishers.json")
}

fn key_ok(k: &str) -> bool {
    k.len() == 64
        && k.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// True for a label that shows as what it is.
///
/// Security: control characters and characters that change the reading direction are refused (CWE-20, CWE-451).
fn label_ok(s: &str) -> bool {
    s.chars().count() <= MAX_LABEL
        && !s.chars().any(|c| {
            c.is_control() || matches!(c, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

/// The stored list; empty when there is no file.
///
/// # Errors
/// `publishers_unreadable`: the file is there and is not what this module writes.
fn read(swarm_dir: &Path) -> Result<File, String> {
    let bad = "publishers_unreadable";
    let Some(b) = read_small(&file(swarm_dir), MAX_FILE).map_err(|_| bad)? else {
        return Ok(File::default());
    };
    let f: File = serde_json::from_slice(&b).map_err(|_| bad)?;
    let ok = f.trusted.len() <= MAX_TRUSTED
        && f.trusted
            .iter()
            .all(|t| key_ok(&t.key) && label_ok(&t.name));
    if ok {
        Ok(f)
    } else {
        Err(bad.into())
    }
}

/// The trusted keys, for the search filter "only publishers I trust".
///
/// # Errors
/// `publishers_unreadable`.
pub(crate) fn trusted_keys(swarm_dir: &Path) -> Result<Vec<String>, String> {
    Ok(read(swarm_dir)?
        .trusted
        .into_iter()
        .map(|t| t.key)
        .collect())
}

/// What a request does with a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Trust the key, or change its label.
    Trust,
    /// Take the key off the list.
    Forget,
    /// The person has looked at the new items of the key.
    Seen,
}

/// Body of `POST /v1/nexus/swarm/share/publishers`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeRequest {
    pub key: String,
    pub action: Action,
    /// The person's own label, only with `trust`. Absent keeps the one that is there.
    #[serde(default)]
    pub name: Option<String>,
}

/// Carries out one change at the time `now`.
///
/// # Errors
/// `bad_key`, `bad_name`, `not_trusted`, `too_many_publishers`, `publishers_unreadable`, `write_failed`.
fn change(swarm_dir: &Path, r: &ChangeRequest, now: &str) -> Result<(), String> {
    if !key_ok(&r.key) {
        return Err("bad_key".into());
    }
    let name = r.name.as_deref().map(str::trim);
    if name.is_some_and(|n| !label_ok(n)) || (name.is_some() && r.action != Action::Trust) {
        return Err("bad_name".into());
    }
    let _one = CHANGE.lock().unwrap_or_else(|p| p.into_inner());
    let mut f = read(swarm_dir)?;
    let at = f.trusted.iter().position(|t| t.key == r.key);
    match (r.action, at) {
        (Action::Trust, Some(i)) => {
            if let Some(n) = name {
                f.trusted[i].name = n.into();
            }
        }
        (Action::Trust, None) => {
            if f.trusted.len() >= MAX_TRUSTED {
                return Err("too_many_publishers".into());
            }
            // What is listed already is known to the person, who just looked at the publisher: only later items are new.
            f.trusted.push(Trusted {
                key: r.key.clone(),
                name: name.unwrap_or("").into(),
                since: now.into(),
                seen: now.into(),
            });
        }
        (Action::Forget, Some(i)) => {
            f.trusted.remove(i);
        }
        (Action::Seen, Some(i)) => f.trusted[i].seen = now.into(),
        (_, None) => return Err("not_trusted".into()),
    }
    let b = serde_json::to_vec(&f).map_err(|_| "write_failed")?;
    write_private(&file(swarm_dir), &b)
}

/// The index, or `None` when nothing was ever listed here (looking never creates it).
fn index(swarm_dir: &Path) -> Result<Option<Index>, String> {
    let p = index_path(swarm_dir);
    if p.exists() {
        Index::open(&p).map(Some)
    } else {
        Ok(None)
    }
}

/// The answer of the list route.
fn list(swarm_dir: &Path) -> Result<Value, String> {
    let f = read(swarm_dir)?;
    let ix = index(swarm_dir)?;
    // A withdrawal list that cannot be read is said, never shown as "not withdrawn" (CWE-636).
    let held = held_list(swarm_dir);
    let mut rows = Vec::new();
    for t in &f.trusted {
        let (mut items, mut new, mut total) = (0, Vec::new(), 0);
        if let Some(ix) = &ix {
            items = ix.publisher(&t.key)?.items;
            // Mature items are left out, as in a search with the switch off; the page of the key says how many there are.
            // The total stops at the largest answer of the index (200).
            let l = ix.search(&Query {
                publishers: vec![t.key.clone()],
                seen_after: Some(t.seen.clone()),
                latest_only: true,
                limit: nexus_share::index::MAX_LIMIT,
                ..Query::default()
            })?;
            total = l.len();
            new = l
                .into_iter()
                .take(MAX_NEW as usize)
                .map(|l| {
                    json!({"cid": l.cid, "kind": l.kind, "name": l.name, "version": l.version, "title": l.title})
                })
                .collect();
        }
        rows.push(
            json!({"key": t.key, "name": t.name, "since": t.since, "items": items, "new": new,
            "new_total": total, "withdrawn": withdrawn(&held, &t.key)}),
        );
    }
    Ok(json!({"ok": true, "trusted": rows}))
}

/// Whether the master has withdrawn the key: `true`, `false`, or `null` when this computer cannot tell.
fn withdrawn(
    held: &Result<Option<nexus_share::hub::Revocations>, String>,
    key: &str,
) -> Option<bool> {
    match held {
        // The empty address stands for no item, so only a withdrawal of the key itself counts.
        Ok(l) => Some(l.as_ref().is_some_and(|l| l.revoked("", key))),
        Err(_) => None,
    }
}

/// Query of `GET /v1/nexus/swarm/share/publisher`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageParams {
    pub key: String,
    /// Show mature items too (the desktop passes the person's switch).
    #[serde(default)]
    pub mature: bool,
}

/// The answer of the page route.
fn page(swarm_dir: &Path, p: &PageParams) -> Result<Value, String> {
    if !key_ok(&p.key) {
        return Err("bad_key".into());
    }
    let mine = read(swarm_dir)?
        .trusted
        .into_iter()
        .find(|t| t.key == p.key);
    let (facts, listings) = match index(swarm_dir)? {
        None => (nexus_share::index::PublisherFacts::default(), Vec::new()),
        Some(ix) => (
            ix.publisher(&p.key)?,
            ix.search(&Query {
                publishers: vec![p.key.clone()],
                include_mature: p.mature,
                latest_only: true,
                limit: MAX_ITEMS,
                ..Query::default()
            })?,
        ),
    };
    Ok(json!({"ok": true, "key": p.key, "trusted": mine.is_some(),
        "name": mine.map(|t| t.name).unwrap_or_default(), "facts": facts, "listings": listings,
        "withdrawn": withdrawn(&held_list(swarm_dir), &p.key)}))
}

/// One refusal with a fixed code.
fn refuse(code: &str) -> Response {
    let status = match code {
        "bad_key" | "bad_name" => StatusCode::UNPROCESSABLE_ENTITY,
        "not_trusted" => StatusCode::NOT_FOUND,
        "too_many_publishers" | "publishers_unreadable" => StatusCode::CONFLICT,
        "write_failed" => StatusCode::INTERNAL_SERVER_ERROR,
        // SECURITY: anything else is an internal text and stays here (CWE-209).
        _ => return refused(StatusCode::INTERNAL_SERVER_ERROR, "publishers_unavailable"),
    };
    refused(status, code)
}

fn refused(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({"ok": false, "error": code}))).into_response()
}

/// Runs `f` with the swarm folder on a thread that may block.
async fn answer<F>(f: F) -> Response
where
    F: FnOnce(&Path) -> Result<Value, String> + Send + 'static,
{
    let Some(dir) = share_dir() else {
        return refused(StatusCode::CONFLICT, "no settings folder");
    };
    match tokio::task::spawn_blocking(move || f(&dir))
        .await
        .unwrap_or_else(|_| Err("join_failed".into()))
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => refuse(&e),
    }
}

/// `GET /v1/nexus/swarm/share/publishers` (management token).
pub async fn handle_list() -> Response {
    answer(list).await
}

/// `GET /v1/nexus/swarm/share/publisher?key=&mature=` (management token).
pub async fn handle_page(UrlQuery(p): UrlQuery<PageParams>) -> Response {
    answer(move |d| page(d, &p)).await
}

/// `POST /v1/nexus/swarm/share/publishers` (management token): one change, then the new list.
pub async fn handle_change(Json(r): Json<ChangeRequest>) -> Response {
    answer(move |d| {
        change(d, &r, &nexus_share::publish::now_utc())?;
        let cause = match r.action {
            Action::Trust => Some("share-publisher-trusted"),
            Action::Forget => Some("share-publisher-forgotten"),
            Action::Seen => None,
        };
        if let Some(c) = cause {
            // SECURITY: fixed event text; the key and the label are not in it (CWE-117, CWE-532).
            crate::security_events::record(
                crate::security_events::EventKind::ExposureChange,
                "share",
                c,
                "",
            );
        }
        list(d)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share_installed::testkit::{install, Scratch};
    use crate::share_routes::index_add;
    use nexus_share::kinds::Kind;

    const EARLY: &str = "2020-01-01T00:00:00Z";
    const LATE: &str = "2099-01-01T00:00:00Z";

    fn ask(key: &str, action: Action, name: Option<&str>) -> ChangeRequest {
        ChangeRequest {
            key: key.into(),
            action,
            name: name.map(Into::into),
        }
    }

    /// A listed skill of the key kept in `<scratch>/<who>`; its publisher key.
    fn listed(d: &Scratch, who: &str, name: &str, version: &str) -> String {
        let text = format!("---\nname: {name}\ndescription: Demo.\n---\n{version}\n");
        let s = install(
            d,
            who,
            Kind::Skill,
            name,
            version,
            &[("SKILL.md", text.as_bytes())],
        );
        index_add(&d.0, &s.bytes).unwrap();
        s.v.publisher_key
    }

    #[test]
    fn a_trusted_key_is_kept_announces_new_items_and_is_forgotten() {
        let d = Scratch::new("publishers");
        let a = listed(&d, "ka", "one", "1.0.0");
        let b = listed(&d, "kb", "two", "1.0.0");
        // Nobody is trusted at first, and looking writes nothing.
        assert_eq!(list(&d.0).unwrap()["trusted"], json!([]));
        assert!(!file(&d.0).exists());
        change(&d.0, &ask(&a, Action::Trust, Some("  Ada  ")), EARLY).unwrap();
        let l = list(&d.0).unwrap();
        let row = &l["trusted"][0];
        assert_eq!((&row["key"], &row["name"]), (&json!(a), &json!("Ada")));
        assert_eq!((&row["items"], &row["new_total"]), (&json!(1), &json!(1)));
        assert_eq!(row["new"][0]["name"], "one");
        assert_eq!(row["withdrawn"], false);
        // Another person's item is not announced.
        assert!(!l.to_string().contains(&b));
        // Trusting again keeps the label and the time; a new label replaces the old one.
        change(&d.0, &ask(&a, Action::Trust, None), LATE).unwrap();
        assert_eq!(read(&d.0).unwrap().trusted[0].name, "Ada");
        assert_eq!(read(&d.0).unwrap().trusted[0].since, EARLY);
        change(&d.0, &ask(&a, Action::Trust, Some("Ada L.")), LATE).unwrap();
        assert_eq!(read(&d.0).unwrap().trusted[0].name, "Ada L.");
        // After the person looked, nothing is new.
        change(&d.0, &ask(&a, Action::Seen, None), LATE).unwrap();
        assert_eq!(list(&d.0).unwrap()["trusted"][0]["new_total"], 0);
        assert_eq!(trusted_keys(&d.0).unwrap(), vec![a.clone()]);
        change(&d.0, &ask(&a, Action::Forget, None), LATE).unwrap();
        assert!(trusted_keys(&d.0).unwrap().is_empty());
        for x in [Action::Forget, Action::Seen] {
            assert_eq!(
                change(&d.0, &ask(&a, x, None), LATE).unwrap_err(),
                "not_trusted"
            );
        }
    }

    #[test]
    fn a_page_shows_the_items_of_one_key_only() {
        let d = Scratch::new("publisher-page");
        // Without an index there is a page with nothing on it, and no index is made.
        let of = |key: &str| {
            page(
                &d.0,
                &PageParams {
                    key: key.into(),
                    mature: false,
                },
            )
        };
        assert_eq!(of(&"0".repeat(64)).unwrap()["listings"], json!([]));
        assert!(!index_path(&d.0).exists());
        let a = listed(&d, "ka", "one", "1.0.0");
        listed(&d, "ka", "one", "1.1.0");
        listed(&d, "kb", "one", "3.0.0");
        let v = of(&a).unwrap();
        assert_eq!(v["listings"].as_array().unwrap().len(), 1);
        assert_eq!(v["listings"][0]["version"], "1.1.0");
        assert_eq!(
            (&v["facts"]["versions"], &v["facts"]["items"]),
            (&json!(2), &json!(1))
        );
        assert_eq!(v["trusted"], false);
        // The same version signed again with another text: the page says so.
        assert_eq!(of(&a).unwrap()["facts"]["conflicts"], json!([]));
        let s = install(
            &d,
            "ka",
            Kind::Skill,
            "one",
            "1.1.0",
            &[(
                "SKILL.md",
                b"---\nname: one\ndescription: Other.\n---\nOther\n",
            )],
        );
        index_add(&d.0, &s.bytes).unwrap();
        assert_eq!(of(&a).unwrap()["facts"]["conflicts"][0]["version"], "1.1.0");
        assert_eq!(of("../../etc").unwrap_err(), "bad_key");
    }

    #[test]
    fn bad_input_and_a_damaged_file_are_refused() {
        let d = Scratch::new("publishers-bad");
        let k = "a".repeat(64);
        for bad in ["", "abc", &"A".repeat(64), &"g".repeat(64), &"a".repeat(65)] {
            assert_eq!(
                change(&d.0, &ask(bad, Action::Trust, None), EARLY).unwrap_err(),
                "bad_key"
            );
        }
        for bad in ["a\nb", "a\u{202e}b", &"x".repeat(61)] {
            assert_eq!(
                change(&d.0, &ask(&k, Action::Trust, Some(bad)), EARLY).unwrap_err(),
                "bad_name"
            );
        }
        assert_eq!(
            change(&d.0, &ask(&k, Action::Forget, Some("x")), EARLY).unwrap_err(),
            "bad_name"
        );
        assert!(serde_json::from_value::<ChangeRequest>(
            json!({"key": k, "action": "trust", "path": "/etc"})
        )
        .is_err());
        // SECURITY: a file that cannot be read is said, and the next change does not write over it (CWE-636).
        std::fs::create_dir_all(share_root(&d.0)).unwrap();
        for text in [
            "{",
            r#"{"trusted":[{"key":"x","name":"","since":"","seen":""}]}"#,
        ] {
            std::fs::write(file(&d.0), text).unwrap();
            assert_eq!(list(&d.0).unwrap_err(), "publishers_unreadable");
            assert_eq!(trusted_keys(&d.0).unwrap_err(), "publishers_unreadable");
            assert_eq!(
                change(&d.0, &ask(&k, Action::Trust, None), EARLY).unwrap_err(),
                "publishers_unreadable"
            );
            assert_eq!(std::fs::read_to_string(file(&d.0)).unwrap(), text);
        }
    }

    #[test]
    fn the_list_has_an_end_and_is_private() {
        let d = Scratch::new("publishers-many");
        let trusted = (0..MAX_TRUSTED)
            .map(|i| Trusted {
                key: format!("{i:064x}"),
                name: String::new(),
                since: EARLY.into(),
                seen: EARLY.into(),
            })
            .collect();
        let b = serde_json::to_vec(&File { trusted }).unwrap();
        write_private(&file(&d.0), &b).unwrap();
        assert_eq!(
            change(&d.0, &ask(&"f".repeat(64), Action::Trust, None), LATE).unwrap_err(),
            "too_many_publishers"
        );
        // A key that is there can still be renamed.
        change(
            &d.0,
            &ask(&format!("{:064x}", 7), Action::Trust, Some("Seven")),
            LATE,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(file(&d.0)).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o600);
        }
    }
}
