//! File: crates/nexus-runtime/src/bench_swarm.rs
//!
//! Security summary: CWE-306, CWE-345, CWE-400, CWE-770, CWE-200, NIST AC-3, SI-7 (details below).
//!
//! Purpose: benchmark records between peers inside `nexus-runtime serve` (network benchmark scoring plan row NBS-34,
//! section 8.7). Joins the record store and sync step of crate `nexus-bench` (swarm.rs) with the community sessions
//! of crate `nexus-swarm`: once a minute this node asks each community peer for records it lacks. A record handed in
//! here, or received from one peer, therefore reaches every peer without a gateway or any other server.
//!
//! Routes (all need the management token; the POST refuses cross-origin calls):
//! - `GET  /v1/nexus/swarm/bench/status`: whether sharing runs, records and bytes held, the last round's numbers.
//! - `GET  /v1/nexus/swarm/bench/records?epoch=&after=&kind=&limit=`: ids in arrival order, for a local relay or
//!   provider that follows new records.
//! - `GET  /v1/nexus/swarm/bench/record?cid=`: one record, byte for byte.
//! - `POST /v1/nexus/swarm/bench/records`: the body is one signed record; it is verified, kept and passed on.
//!
//! Inputs/outputs and trust boundaries: records from peers and from the routes (untrusted until verified); the store
//! folder `swarm/bench-records/` next to the swarm settings (owner-only).
//!
//! Security controls:
//! - Deny by default (NIST AC-3): nothing runs unless the swarm, `share_community` and `share_bench` are all on; the
//!   swarm layer checks consent, kill switch and peer scope again on every request.
//! - Integrity (CWE-345, NIST SI-7): every record is verified before it is stored; a peer that sends a wrong one gets
//!   a strike in the swarm manager.
//! - Resource limits (CWE-400, CWE-770): store caps from nexus-bench; at most `PAGES` pages per peer and round, one
//!   round at a time, a time limit per request, a bounded number of remembered peers.
//! - Nothing in a record is executed or used as a path or address.
//!
//! Dependencies: nexus-bench, nexus-share (CID), nexus-swarm, nexus-pq-sign (policy), axum, tokio, serde.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::Query;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_bench::swarm::{self, Cursor, Kind, PullError, RecordPeer, RecordStore, StoreLimits};
use nexus_pq_sign::hybrid::Policy;
use nexus_share::cid::Cid;
use nexus_swarm::community;
use nexus_swarm::discovery::unix_now;
use nexus_swarm::manager::FetchHandle;
use nexus_swarm::transport::Session;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Time between two rounds.
const ROUND_EVERY: Duration = Duration::from_secs(60);
/// Longest time to connect to the peers of one round.
const DIAL: Duration = Duration::from_secs(10);
/// Longest time for one request.
const REQUEST: Duration = Duration::from_secs(30);
/// Pages of 1,000 ids per peer and round; the rest follows in the next round.
const PAGES: usize = 5;
/// Peers whose place in the list is remembered (CWE-770).
const MAX_CURSORS: usize = 1000;

/// Seconds since 1970, in the form nexus-bench uses.
fn now() -> i64 {
    i64::try_from(unix_now()).unwrap_or(i64::MAX)
}

/// Opens the record store under the swarm state folder. `known` holds signer keys from `swarm.json`.
///
/// # Errors
/// The codes of `RecordStore::open`.
pub fn open_store(swarm_dir: &Path, known: &[String]) -> Result<Arc<RecordStore>, String> {
    RecordStore::open(
        &swarm_dir.join("bench-records"),
        Policy::from_env(),
        StoreLimits::default(),
        known.iter().cloned().collect(),
        now(),
    )
    .map(Arc::new)
}

/// One swarm session as a record peer. Used on a blocking thread only.
struct SessionPeer {
    session: Session,
    rt: tokio::runtime::Handle,
}

impl RecordPeer for SessionPeer {
    fn request(&self, req: &[u8]) -> Result<Vec<u8>, String> {
        // SECURITY: a peer that stays silent can't hold the round (CWE-400).
        self.rt.block_on(async {
            tokio::time::timeout(REQUEST, community::request(&self.session, req))
                .await
                .map_err(|_| "timeout".to_string())?
                .map_err(String::from)
        })
    }
}

/// What one round over all peers did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Round {
    pub peers: usize,
    /// Peers that don't share benchmark records, were busy or went away.
    pub quiet: usize,
    /// Peers that sent something wrong and got a strike.
    pub bad: usize,
    pub added: usize,
    pub skipped: usize,
    /// Records dropped here because they are too old.
    pub dropped: usize,
}

/// One round: pull from every community peer that can be reached.
///
/// Parameters: `cursors` remembers per peer key where the last round ended; keep it between rounds.
///
/// # Security
/// Bad peers are reported to the swarm manager (three strikes and it refuses them, SWM-SR-6).
pub async fn sync_once(
    net: &FetchHandle,
    store: Arc<RecordStore>,
    cursors: &mut HashMap<[u8; 32], Cursor>,
) -> Round {
    let sessions = net.community_sessions(DIAL).await;
    if cursors.len() + sessions.len() > MAX_CURSORS {
        cursors.clear(); // only costs asking for the lists again
    }
    let mut round = Round {
        peers: sessions.len(),
        dropped: store.sweep(now()),
        ..Default::default()
    };
    for session in sessions {
        let key = session.peer_key();
        let mut cur = cursors.get(&key).copied().unwrap_or_default();
        let st = Arc::clone(&store);
        let peer = SessionPeer {
            session,
            rt: tokio::runtime::Handle::current(),
        };
        let done = tokio::task::spawn_blocking(move || {
            let (mut added, mut skipped) = (0, 0);
            let mut end = Ok(());
            for _ in 0..PAGES {
                match swarm::pull(&peer, &st, &mut cur, now()) {
                    Ok(r) => {
                        added += r.added;
                        skipped += r.skipped;
                        if !r.more {
                            break;
                        }
                    }
                    Err(e) => {
                        end = Err(e);
                        break;
                    }
                }
            }
            peer.session.close();
            (cur, added, skipped, end)
        })
        .await;
        let Ok((cur, added, skipped, end)) = done else {
            round.quiet += 1;
            continue;
        };
        cursors.insert(key, cur);
        round.added += added;
        round.skipped += skipped;
        match end {
            Ok(()) => {}
            Err(PullError::Stopped(_)) => round.quiet += 1,
            Err(PullError::Bad(_)) => {
                round.bad += 1;
                cursors.remove(&key);
                net.report_bad_peer(key);
            }
        }
    }
    round
}

fn last() -> &'static Mutex<Option<Round>> {
    static LAST: OnceLock<Mutex<Option<Round>>> = OnceLock::new();
    LAST.get_or_init(|| Mutex::new(None))
}

/// Runs a round every minute for the life of the server while the switches are on.
pub async fn sync_loop() {
    let mut cursors = HashMap::new();
    loop {
        match crate::swarm_node::bench() {
            Some((net, store)) => {
                let r = sync_once(&net, store, &mut cursors).await;
                *last().lock().unwrap_or_else(|p| p.into_inner()) = Some(r);
            }
            None => cursors.clear(),
        }
        tokio::time::sleep(ROUND_EVERY).await;
    }
}

fn err(code: StatusCode, e: &str) -> Response {
    (code, Json(json!({"ok": false, "error": e}))).into_response()
}

fn store() -> Result<Arc<RecordStore>, Box<Response>> {
    crate::swarm_node::bench().map(|b| b.1).ok_or_else(|| {
        Box::new(err(
            StatusCode::CONFLICT,
            "benchmark sharing is not running",
        ))
    })
}

/// `GET /v1/nexus/swarm/bench/status` (management token).
pub async fn handle_status() -> Response {
    let last = last().lock().unwrap_or_else(|p| p.into_inner()).clone();
    let Some((_, store)) = crate::swarm_node::bench() else {
        return Json(json!({"ok": true, "running": false})).into_response();
    };
    let (records, bytes) = store.size();
    Json(json!({"ok": true, "running": true, "records": records, "bytes": bytes, "last_round": last}))
        .into_response()
}

/// Query of `GET /v1/nexus/swarm/bench/records`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListParams {
    /// `epoch` of the last answer. Another value than the current one starts from the beginning.
    pub epoch: Option<String>,
    /// `next` of the last answer.
    pub after: Option<u64>,
    /// `job`, `witness`, `claim`, `result`, `part` or `host`.
    pub kind: Option<String>,
    /// 1 to 1000, default 200.
    pub limit: Option<usize>,
}

/// The answer of the list route, apart from HTTP.
///
/// # Errors
/// A fixed text for a bad `kind` or `limit`.
pub fn list(store: &RecordStore, p: &ListParams) -> Result<Value, &'static str> {
    let kind = match p.kind.as_deref() {
        None => None,
        Some(k) => {
            Some(Kind::parse(k).ok_or("kind must be job, witness, claim, result, part or host")?)
        }
    };
    let limit = p.limit.unwrap_or(200);
    if !(1..=swarm::MAX_LIST).contains(&limit) {
        return Err("limit must be 1 to 1000");
    }
    let epoch = format!("{:016x}", store.epoch()); // text: JSON numbers lose digits above 2^53
    let after = match (&p.epoch, p.after) {
        (Some(e), Some(a)) if *e == epoch => a,
        _ => 0,
    };
    let page = store.page(after, limit, kind);
    let next = page.last().map_or(after, |r| r.0);
    let records: Vec<Value> = page
        .into_iter()
        .map(|(_, cid, m)| {
            json!({"cid": cid, "kind": m.kind.name(), "signer": m.key, "keep_until": m.until, "bytes": m.len})
        })
        .collect();
    Ok(json!({"ok": true, "epoch": epoch, "next": next, "records": records}))
}

/// `GET /v1/nexus/swarm/bench/records` (management token).
pub async fn handle_list(Query(p): Query<ListParams>) -> Response {
    let store = match store() {
        Ok(s) => s,
        Err(r) => return *r,
    };
    match list(&store, &p) {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(StatusCode::UNPROCESSABLE_ENTITY, e),
    }
}

/// Query of `GET /v1/nexus/swarm/bench/record`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetParams {
    pub cid: String,
}

/// `GET /v1/nexus/swarm/bench/record` (management token): the record's own bytes, so its signature can be checked.
pub async fn handle_get(Query(p): Query<GetParams>) -> Response {
    let store = match store() {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let Ok(cid) = Cid::parse(&p.cid) else {
        return err(StatusCode::UNPROCESSABLE_ENTITY, "bad cid");
    };
    match tokio::task::spawn_blocking(move || store.get(&cid)).await {
        Ok(Some(b)) => ([(header::CONTENT_TYPE, "application/json")], b).into_response(),
        _ => err(StatusCode::NOT_FOUND, "not held"),
    }
}

/// `POST /v1/nexus/swarm/bench/records` (management token): verify, keep and pass on one signed record.
///
/// # Security
/// The same checks as for a record from a peer; the size is refused before any parsing (CWE-400). Only fixed codes
/// come back (CWE-209).
pub async fn handle_add(body: Bytes) -> Response {
    let store = match store() {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if body.len() > nexus_bench::record::MAX_RECORD {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "too_big");
    }
    match tokio::task::spawn_blocking(move || store.add(&body, now())).await {
        Ok(Ok(a)) => Json(json!({"ok": true, "cid": a.cid, "kind": a.kind.name(), "new": a.new}))
            .into_response(),
        Ok(Err(e)) if e.ends_with("_full") => err(StatusCode::INSUFFICIENT_STORAGE, &e),
        Ok(Err(e)) => err(StatusCode::UNPROCESSABLE_ENTITY, &e),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "join_failed"),
    }
}
