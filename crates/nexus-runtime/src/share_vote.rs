//! File: crates/nexus-runtime/src/share_vote.rs
//!
//! Security summary: CWE-20, CWE-200, CWE-345, CWE-347, CWE-359, CWE-362, CWE-400, CWE-636, CWE-732, CWE-862, OWASP
//! API6, NIST AC-3, AU-2, SC-7, SC-13, SI-7 (details below).
//!
//! Purpose: "It worked here" and "It did not work here" for community items (community sharing hub plan row CSH-50): a
//! person who used an item can say so with a signed vote on their hub, and sees what others said. The votes for an
//! adapter on one model file also feed the fit grade "Reported working" (`nexus_share::fit`, CSH-25).
//!
//! Routes (management token; the POSTs refuse cross-origin calls):
//! - `GET  /v1/nexus/swarm/share/votes?cid=`: what this computer holds: whether the item was tried here, the vote given
//!   here, and the last counted votes of the hub. No network.
//! - `POST /v1/nexus/swarm/share/votes` `{"cid": "..."}`: asks the hub for the votes, counts them here and answers as GET.
//! - `POST /v1/nexus/swarm/share/vote` `{"cid": "...", "works": true, "with": "sha256:...", "note": "..."}`: signs one
//!   vote and sends it to the hub.
//!
//! Inputs/outputs and trust boundaries: requests (from the owner's app with the management token); the hub's answer
//! (UNTRUSTED); a vote leaves this computer and is public.
//!
//! What a vote tells others: the item's address, works or not, for an adapter the SHA-256 of the model file it was used
//! on, the optional note, the time, and the person's publisher key. Nothing else: no file name, no model name.
//!
//! Security controls:
//! - Consent (CWE-862, CWE-359): NEXUS never votes by itself. Every vote is one request that the desktop shell confirms
//!   with the person, and the answer of GET shows exactly what would be sent.
//! - Honest votes (OWASP API6): only for an item that is installed and was used here, only with a model it was really
//!   used on, never for the person's own item, and not for packs, whose one score comes from replays (CSH-37).
//! - Authenticity (CWE-347, NIST SC-13): Ed25519 through `nexus_share::vote` with the key that also signs packages.
//! - The hub is not believed (CWE-345, NIST SI-7): `hub::parse_votes` verifies every vote text and counts again.
//! - Network (NIST SC-7): the same gate as every hub request: a hub must be set and Offline Mode must be off.
//! - Withdrawn items take no votes (CSH-18).
//! - Limits (CWE-400): 1,000 remembered items (the oldest go first), 16 models per item, 32 counted targets per item.
//! - Storage (CWE-732, CWE-362, CWE-636): `<share>/votes.json`, owner-only and written through a rename, one change at a
//!   time; a file that cannot be read is an error, never an empty list that is written back.
//! - Audit (NIST AU-2, CWE-117): a sent vote is recorded with a fixed text.
//!
//! Dependencies: crate modules, nexus-share (vote, hub, publish), axum, serde_json, tokio. No new third-party package.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Query as UrlQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_share::cid::Cid;
use nexus_share::kinds::Kind;
use nexus_share::vote::{Tally, Vote};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::server::RuntimeAppState;
use crate::share_hub::{call, gate, read_small, with_key, write_private};
use crate::share_installed::{installed_dir, item_cid, real_dir, signed_manifest};
use crate::share_routes::{share_dir, share_root};

/// Most items remembered.
const MAX_REMEMBERED: usize = 1000;
/// Most models remembered per item.
const MAX_WITH: usize = 16;
/// Most targets kept of one hub count.
const MAX_TALLY: usize = 32;
/// Largest `votes.json`.
const MAX_FILE: usize = 16 << 20;
/// Limit for one hub request.
const CALL: Duration = Duration::from_secs(30);

/// A vote given here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Given {
    works: bool,
    /// `sha256:<model file>` for an adapter, absent for an item that stands for itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    with: Option<String>,
    /// Unix seconds.
    at: u64,
}

/// One target of the hub's votes, counted here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Count {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    with: Option<String>,
    works: u64,
    broken: u64,
}

/// What an item was used with here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Tried {
    /// `sha256:<model file>` for an adapter; absent for an item that stands for itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) with: Option<String>,
    /// The name of the model on this computer, for the person's own screen. It is never sent (CWE-200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) label: Option<String>,
}

/// What is remembered about one item.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    /// What it was tried with here. Empty: never tried here.
    #[serde(default)]
    tried: Vec<Tried>,
    #[serde(default)]
    given: Vec<Given>,
    #[serde(default)]
    counts: Vec<Count>,
    /// When the hub was asked last (unix seconds); 0 is never.
    #[serde(default)]
    asked: u64,
    /// When the entry was last changed; the oldest goes first when the file is full.
    #[serde(default)]
    touched: u64,
}

/// `votes.json`: by manifest CID.
type File = BTreeMap<String, Entry>;

/// One change of the file at a time (CWE-362).
static CHANGE: Mutex<()> = Mutex::new(());

fn file(swarm_dir: &Path) -> PathBuf {
    share_root(swarm_dir).join("votes.json")
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The stored file; empty when there is none.
///
/// # Errors
/// `votes_unreadable`: it is there and is not what this module writes.
fn read(swarm_dir: &Path) -> Result<File, String> {
    let bad = "votes_unreadable";
    match read_small(&file(swarm_dir), MAX_FILE).map_err(|_| bad)? {
        None => Ok(File::default()),
        Some(b) => serde_json::from_slice(&b).map_err(|_| bad.into()),
    }
}

/// Changes the entry of `cid` and returns it.
///
/// # Errors
/// `votes_unreadable`, `write_failed`.
fn change(
    swarm_dir: &Path,
    cid: &str,
    at: u64,
    f: impl FnOnce(&mut Entry),
) -> Result<Entry, String> {
    let _one = CHANGE.lock().unwrap_or_else(|p| p.into_inner());
    let mut all = read(swarm_dir)?;
    // SECURITY: bounded (CWE-400). The oldest entry makes room for a new one.
    while !all.contains_key(cid) && all.len() >= MAX_REMEMBERED {
        let Some(old) = all
            .iter()
            .min_by_key(|(_, e)| e.touched)
            .map(|(c, _)| c.clone())
        else {
            break;
        };
        all.remove(&old);
    }
    let e = all.entry(cid.into()).or_default();
    f(e);
    e.touched = at;
    let e = e.clone();
    let b = serde_json::to_vec(&all).map_err(|_| "write_failed")?;
    write_private(&file(swarm_dir), &b)?;
    Ok(e)
}

/// Remembers that the item was used here, for an adapter with the model file it names. Called by `share_use`
/// at the end of a request that worked.
///
/// # Errors
/// `votes_unreadable`, `write_failed`.
pub(crate) fn note_tried(swarm_dir: &Path, cid: &str, t: Tried) -> Result<(), String> {
    change(swarm_dir, cid, now(), |e| {
        // The last one used comes last, under the name the model has now.
        e.tried.retain(|o| o.with != t.with);
        if e.tried.len() >= MAX_WITH {
            e.tried.remove(0);
        }
        e.tried.push(t);
    })
    .map(|_| ())
}

/// The counted votes for the adapter `cid` on model files, by SHA-256, for the fit grades. Empty when the hub was never
/// asked or the file cannot be read: a missing report never raises a grade.
pub(crate) fn reports(
    swarm_dir: &Path,
    cid: &str,
) -> std::collections::HashMap<String, nexus_share::fit::Reports> {
    let Ok(mut all) = read(swarm_dir) else {
        return Default::default();
    };
    all.remove(cid)
        .unwrap_or_default()
        .counts
        .into_iter()
        .filter_map(|c| {
            let sha = c.with?.strip_prefix("sha256:")?.to_string();
            Some((
                sha,
                nexus_share::fit::Reports {
                    ok: c.works,
                    fail: c.broken,
                },
            ))
        })
        .collect()
}

/// True for a kind whose one score comes from replays in the hub's commons (CSH-37).
fn scored_by_replays(kind: Kind) -> bool {
    matches!(kind, Kind::EmbodiedPack | Kind::NxdbPack)
}

/// The person's publisher key as text, when there is one. Looking never creates a key.
fn own_key() -> Option<String> {
    use ring::signature::KeyPair;
    let dir = key_dir()?;
    if !dir.join("share-ed25519.pk8").is_file() {
        return None;
    }
    let k = nexus_share::publish::load_publisher_key(&dir).ok()?;
    Some(hex::encode(k.public_key().as_ref()))
}

/// The folder of the publisher key, the same one that packing uses.
pub(crate) fn key_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    crate::share_routes::publisher_key_dir(home.as_deref())
}

/// What is known about the votes of one item, from this computer only.
fn view(swarm_dir: &Path, cid: &str) -> Result<Value, String> {
    let s = signed_manifest(swarm_dir, cid)?.ok_or("not_listed")?;
    let e = read(swarm_dir)?.remove(cid).unwrap_or_default();
    let kind = s.v.manifest.kind;
    let installed = real_dir(&installed_dir(&share_root(swarm_dir), cid));
    // Why no vote is asked for, as a code; `null` when the person can vote.
    let why = if scored_by_replays(kind) {
        Some("scored_by_replays")
    } else if own_key().as_deref() == Some(s.v.publisher_key.as_str()) {
        Some("own_item")
    } else if !installed || e.tried.is_empty() {
        Some("not_used_here")
    } else {
        None
    };
    Ok(
        json!({"ok": true, "cid": cid, "tried": e.tried, "given": e.given, "counts": e.counts,
        "asked": (e.asked > 0).then_some(e.asked), "why_not": why}),
    )
}

/// Body of `POST /v1/nexus/swarm/share/vote`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoteRequest {
    pub cid: String,
    pub works: bool,
    /// One of the `tried` values of the votes answer; absent for an item that stands for itself.
    #[serde(default)]
    pub with: Option<String>,
    /// At most 280 characters, public.
    #[serde(default)]
    pub note: Option<String>,
}

/// Checks a vote and signs it. Returns the text for the hub and what is remembered.
///
/// # Errors
/// `not_listed`, `scored_by_replays`, `own_item`, `not_used_here`, `withdrawn`, `bad_with`, `bad_note`, key and
/// signature codes.
///
/// # Security
/// Every rule of the module header is checked here again, whatever the app showed (CWE-602).
fn sign(
    swarm_dir: &Path,
    keys: &Path,
    r: &VoteRequest,
    at: u64,
) -> Result<(String, Given), String> {
    use ring::signature::KeyPair;
    let s = signed_manifest(swarm_dir, &r.cid)?.ok_or("not_listed")?;
    if scored_by_replays(s.v.manifest.kind) {
        return Err("scored_by_replays".into());
    }
    let tried = read(swarm_dir)?.remove(&r.cid).unwrap_or_default().tried;
    if tried.is_empty() || !real_dir(&installed_dir(&share_root(swarm_dir), &r.cid)) {
        return Err("not_used_here".into());
    }
    // SECURITY: a vote names only a model that the item was really used on here (OWASP API6).
    if !tried.iter().any(|t| t.with == r.with) {
        return Err("bad_with".into());
    }
    crate::share_hub::check_revoked(swarm_dir, &r.cid, &s.v.publisher_key).map_err(|e| {
        if e == "revoked" {
            "withdrawn".into()
        } else {
            e
        }
    })?;
    let key = nexus_share::publish::load_publisher_key(keys).map_err(|_| "no_identity")?;
    if hex::encode(key.public_key().as_ref()) == s.v.publisher_key {
        return Err("own_item".into());
    }
    let note = r.note.as_deref().map(str::trim).filter(|n| !n.is_empty());
    let cid = Cid::parse(&r.cid).map_err(|_| "bad_cid")?;
    let b =
        Vote::new(&cid, r.works, r.with.clone(), note.map(Into::into), at).sign(&key, None, at)?;
    let text = String::from_utf8(b).map_err(|_| "encode_failed")?;
    Ok((
        text,
        Given {
            works: r.works,
            with: r.with.clone(),
            at,
        },
    ))
}

/// The codes of this module that a person can act on; everything else becomes `votes_unavailable` (CWE-209).
const CODES: &[&str] = &[
    "bad_cid",
    "not_listed",
    "scored_by_replays",
    "own_item",
    "not_used_here",
    "withdrawn",
    "bad_with",
    "bad_note",
    "no_identity",
    "votes_unreadable",
    "write_failed",
    "hub_unreachable",
    "hub_timeout",
    "answer_too_large",
    "bad_votes",
    "hub_settings_unreadable",
    "revocations_unreadable",
];

fn refuse(e: &str) -> Response {
    let known = CODES.contains(&e) || e.starts_with("hub_refused:");
    let code = if known { e } else { "votes_unavailable" };
    let status = match code {
        "bad_cid" | "bad_with" | "bad_note" => StatusCode::UNPROCESSABLE_ENTITY,
        "not_listed" => StatusCode::NOT_FOUND,
        "write_failed" | "votes_unavailable" => StatusCode::INTERNAL_SERVER_ERROR,
        c if c.starts_with("hub_") || matches!(c, "answer_too_large" | "bad_votes") => {
            StatusCode::BAD_GATEWAY
        }
        _ => StatusCode::CONFLICT,
    };
    (status, Json(json!({"ok": false, "error": code}))).into_response()
}

fn respond(r: Result<Value, String>) -> Response {
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => refuse(&e),
    }
}

async fn off_thread<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|_| Err("join_failed".into()))
}

/// Query of the GET route and body of the refresh.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemRequest {
    pub cid: String,
}

/// `GET /v1/nexus/swarm/share/votes?cid=` (management token): this computer only.
pub async fn handle_votes(UrlQuery(p): UrlQuery<ItemRequest>) -> Response {
    // SECURITY: a CID is checked by its own parser before use (CWE-20).
    let Some(cid) = item_cid(&p.cid) else {
        return refuse("bad_cid");
    };
    let Some(sd) = share_dir() else {
        return (
            StatusCode::CONFLICT,
            Json(json!({"ok": false, "error": "no settings folder"})),
        )
            .into_response();
    };
    respond(off_thread(move || view(&sd, &cid)).await)
}

/// `POST /v1/nexus/swarm/share/votes` (management token): asks the hub, counts its votes here and keeps the counts.
pub async fn handle_refresh(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ItemRequest>,
) -> Response {
    let Some(cid) = item_cid(&req.cid) else {
        return refuse("bad_cid");
    };
    let (sd, hub, key) = match gate(&state).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    respond(ask(&sd, &hub, key.as_deref(), &cid).await)
}

async fn ask(
    sd: &Path,
    hub: &nexus_share::hub::HubSettings,
    key: Option<&str>,
    cid: &str,
) -> Result<Value, String> {
    let (dir, c) = (sd.to_path_buf(), cid.to_string());
    let publisher = off_thread(move || {
        Ok(signed_manifest(&dir, &c)?
            .ok_or("not_listed")?
            .v
            .publisher_key)
    })
    .await?;
    let url = hub.listing_votes_url(cid)?;
    let r = with_key(crate::share_ipfs::client()?.get(url), key);
    let body = call(r, nexus_share::hub::MAX_VOTES_BYTES, CALL).await?;
    let (dir, c) = (sd.to_path_buf(), cid.to_string());
    off_thread(move || {
        let at = now();
        let policy = nexus_pq_sign::hybrid::Policy::from_env();
        let t = nexus_share::hub::parse_votes(&body, &c, &publisher, policy, at)?;
        change(&dir, &c, at, |e| {
            e.counts = t.into_iter().take(MAX_TALLY).map(count).collect();
            e.asked = at;
        })?;
        view(&dir, &c)
    })
    .await
}

fn count(t: Tally) -> Count {
    Count {
        with: t.with,
        works: t.works,
        broken: t.broken,
    }
}

/// `POST /v1/nexus/swarm/share/vote` (management token): signs one vote, sends it and answers like the refresh.
pub async fn handle_vote(
    State(state): State<Arc<RuntimeAppState>>,
    Json(mut req): Json<VoteRequest>,
) -> Response {
    let Some(cid) = item_cid(&req.cid) else {
        return refuse("bad_cid");
    };
    req.cid = cid.clone();
    let (sd, hub, key) = match gate(&state).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let r = async {
        let dir = sd.clone();
        let (text, given) = off_thread(move || {
            let keys = key_dir().ok_or("no_identity")?;
            sign(&dir, &keys, &req, now())
        })
        .await?;
        let post = crate::share_ipfs::client()?
            .post(hub.votes_url())
            .json(&json!({"vote": text}));
        call(with_key(post, key.as_deref()), 64 * 1024, CALL).await?;
        // SECURITY: fixed event text only (CWE-117, CWE-532).
        crate::security_events::record(
            crate::security_events::EventKind::ExposureChange,
            "share",
            "share-vote-sent",
            "",
        );
        let (dir, c) = (sd.clone(), cid.clone());
        off_thread(move || {
            change(&dir, &c, given.at, |e| {
                e.given.retain(|g| g.with != given.with);
                e.given.push(given);
            })
        })
        .await?;
        // The vote is sent. When the count cannot be read again now, the answer is what this computer holds.
        match ask(&sd, &hub, key.as_deref(), &cid).await {
            Ok(v) => Ok(v),
            Err(_) => off_thread(move || view(&sd, &cid)).await,
        }
    }
    .await;
    respond(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share_installed::testkit::{install, Scratch};

    const NOW: u64 = 1_800_000_000;
    const SKILL: &[u8] = b"---\nname: demo\ndescription: Demo.\n---\nHello\n";

    fn skill(d: &Scratch, who: &str) -> String {
        let s = install(d, who, Kind::Skill, "demo", "1.0.0", &[("SKILL.md", SKILL)]);
        crate::share_routes::index_add(&d.0, &s.bytes).unwrap();
        s.v.manifest_cid.to_string()
    }

    fn vote(cid: &str, with: Option<&str>, note: Option<&str>) -> VoteRequest {
        VoteRequest {
            cid: cid.into(),
            works: true,
            with: with.map(Into::into),
            note: note.map(Into::into),
        }
    }

    #[test]
    fn a_vote_needs_an_item_that_was_used_here_and_is_somebody_elses() {
        let d = Scratch::new("votes");
        let cid = skill(&d, "ka");
        let (mine, theirs) = (d.0.join("me"), d.0.join("ka"));
        let try_it = |keys: &Path, r: &VoteRequest| sign(&d.0, keys, r, NOW);
        // Installed alone is not enough.
        assert_eq!(
            try_it(&mine, &vote(&cid, None, None)).unwrap_err(),
            "not_used_here"
        );
        note_tried(&d.0, &cid, Tried::default()).unwrap();
        note_tried(&d.0, &cid, Tried::default()).unwrap();
        assert_eq!(read(&d.0).unwrap()[&cid].tried, [Tried::default()]);
        // The publisher cannot vote for the own item.
        assert_eq!(
            try_it(&theirs, &vote(&cid, None, None)).unwrap_err(),
            "own_item"
        );
        // A model that it was not used on, and a bad note.
        let other = format!("sha256:{}", "a".repeat(64));
        assert_eq!(
            try_it(&mine, &vote(&cid, Some(&other), None)).unwrap_err(),
            "bad_with"
        );
        assert_eq!(
            try_it(&mine, &vote(&cid, None, Some("two\nlines"))).unwrap_err(),
            "bad_note"
        );
        let (text, given) = try_it(&mine, &vote(&cid, None, Some("  fine  "))).unwrap();
        let v = nexus_share::vote::verify(text.as_bytes(), Default::default(), NOW).unwrap();
        assert_eq!(v.vote.manifest_cid, cid);
        assert_eq!(v.vote.note.as_deref(), Some("fine"));
        assert!(v.vote.works() && given.works && given.with.is_none());
        // SECURITY: nothing of this computer is in the text.
        assert!(!text.contains(&*d.0.to_string_lossy()));
        // Gone from this computer: no vote any more.
        let dir = installed_dir(&share_root(&d.0), &cid);
        std::fs::rename(&dir, d.0.join("moved")).unwrap();
        assert_eq!(
            try_it(&mine, &vote(&cid, None, None)).unwrap_err(),
            "not_used_here"
        );
        let none = Cid::of(nexus_share::cid::CODEC_RAW, b"nothing").to_string();
        assert_eq!(
            try_it(&mine, &vote(&none, None, None)).unwrap_err(),
            "not_listed"
        );
    }

    #[test]
    fn counts_become_reports_for_the_model_they_name() {
        let d = Scratch::new("votes-reports");
        let cid = skill(&d, "ka");
        let sha = "b".repeat(64);
        change(&d.0, &cid, NOW, |e| {
            e.counts = vec![
                Count {
                    with: Some(format!("sha256:{sha}")),
                    works: 9,
                    broken: 1,
                },
                Count {
                    with: Some("Qwen/Qwen2.5".into()),
                    works: 50,
                    broken: 0,
                },
                Count {
                    with: None,
                    works: 70,
                    broken: 0,
                },
            ];
        })
        .unwrap();
        let r = reports(&d.0, &cid);
        assert_eq!(r.len(), 1);
        assert_eq!((r[&sha].ok, r[&sha].fail), (9, 1));
        assert!(reports(&d.0, "other").is_empty());
        // SECURITY: a damaged file raises no grade and is not written over (CWE-636).
        std::fs::write(file(&d.0), "{").unwrap();
        assert!(reports(&d.0, &cid).is_empty());
        assert_eq!(
            note_tried(&d.0, &cid, Tried::default()).unwrap_err(),
            "votes_unreadable"
        );
        assert_eq!(std::fs::read(file(&d.0)).unwrap(), b"{");
    }

    #[test]
    fn the_memory_is_bounded_and_the_oldest_goes_first() {
        let d = Scratch::new("votes-many");
        let all: File = (0..MAX_REMEMBERED)
            .map(|i| {
                let touched = 10_000 - i as u64;
                (
                    format!("c{i:04}"),
                    Entry {
                        touched,
                        ..Entry::default()
                    },
                )
            })
            .collect();
        write_private(&file(&d.0), &serde_json::to_vec(&all).unwrap()).unwrap();
        for i in 0..MAX_WITH + 3 {
            let with = Some(format!("sha256:{i:064x}"));
            note_tried(&d.0, "new", Tried { with, label: None }).unwrap();
        }
        let f = read(&d.0).unwrap();
        assert_eq!(f.len(), MAX_REMEMBERED);
        assert!(!f.contains_key(&format!("c{:04}", MAX_REMEMBERED - 1)));
        assert!(f.contains_key("c0000"));
        assert_eq!(f["new"].tried.len(), MAX_WITH);
        assert_eq!(f["new"].tried[0].with, Some(format!("sha256:{:064x}", 3)));
    }

    #[test]
    fn only_known_codes_leave_the_module() {
        assert_eq!(
            refuse("bad_with").status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(refuse("own_item").status(), StatusCode::CONFLICT);
        assert_eq!(
            refuse("hub_refused:409:conflict").status(),
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(
            refuse("/home/somebody: denied").status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
