// =============================================================================
// File: crates/nexus-mesh/src/gossip.rs
// Purpose: Offline-first anti-entropy sync over the Noise channel (encyclopedia CAP-231 "full
//          offline-first operation with eventual consistency") and the request loop that also
//          carries federated consultation (CAP-217, consult.rs). Every node keeps working with no
//          peer reachable; whenever one is reachable, one round compares the 256 Merkle bucket
//          hashes and moves only the items of differing buckets, both ways (grow-only merge).
// Inputs:  an authenticated [`Channel`] (transport.rs) and the local [`Store`].
// Outputs: imported items, [`RoundStats`].
// Trust boundary: requests come from a peer that passed the Noise + certificate check, but
//          their contents are still untrusted: namespace allow-lists, item signatures, the
//          ingress scrubber and quarantine are all applied by `Store::import_items`.
// Security controls: deny by default per namespace (AC-3); request/response size caps and an
//          op allow-list (`deny_unknown_fields` tagged enums, CWE-20); a peer can never push into
//          a namespace it is not listed in; errors close the session (fail closed).
// Dependencies: serde/serde_json (already in the crate).
// =============================================================================

use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::consult::{ConsultAnswer, ConsultQuery};
use crate::scrubber::GeneralizedRecord;
use crate::store::{ImportReport, Store, WireItem};
use crate::sweep::{Coordinator, SliceResult};
use crate::transport::{self, Channel, Local};
use crate::{MeshError, Result};

/// Largest request or response on the sync channel.
pub const MAX_SYNC_MSG: usize = 8 * 1024 * 1024;
/// Dial timeout for one peer (an unreachable peer is skipped, never retried in a loop).
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(3);

/// A request on the mesh channel.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// "Here are my bucket hashes for `ns`; send what differs and your own hashes."
    Sync { ns: String, buckets: Vec<String> },
    /// Items the responder lacked.
    Push { ns: String, items: Vec<WireItem> },
    /// Federated consultation (CAP-217).
    Consult { query: ConsultQuery },
    /// Mesh sweep: ask the coordinator for the next slice (CAP-218).
    SweepTake { sweep: String },
    /// Mesh sweep: hand in a signed slice result (CAP-218).
    SweepSubmit { result: SliceResult },
    /// Threshold cell: ask a holder to release its share (CAP-219).
    ShareRelease { cell_id: String },
    /// End of session.
    Bye,
}

/// A response on the mesh channel.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    /// Items from differing buckets plus the responder's bucket hashes.
    Delta {
        items: Vec<WireItem>,
        buckets: Vec<String>,
    },
    /// Result of a push.
    Imported {
        accepted: u32,
        duplicates: u32,
        quarantined: u32,
    },
    /// Consultation answer.
    Consulted { answer: ConsultAnswer },
    /// Next slice for the caller (None = nothing left).
    SweepSlice { slice: Option<u32> },
    /// Result stored (false = duplicate).
    SweepAck { stored: bool },
    /// Released share (hex).
    Share { share: String },
    /// Refusal with a stable error code (no internals, CWE-209).
    Error { code: String },
}

/// What one round moved.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RoundStats {
    /// Items received and imported as active.
    pub pulled: u32,
    /// Items sent and accepted by the peer.
    pub pushed: u32,
    /// Items sent (whether new or not).
    pub sent_items: u32,
}

fn ok_row(_: &GeneralizedRecord) -> bool {
    true
}

/// Runs one two-way anti-entropy round as the dialing side.
///
/// Errors: transport errors, `peer_refused:<code>` style codes mapped to `peer_refused`.
pub fn sync_round(ch: &mut Channel, store: &mut Store, ns: &str) -> Result<RoundStats> {
    let peer = hex::encode(ch.peer.pubkey);
    let mine = store.bucket_hashes(ns)?;
    ch.send_json(&Request::Sync {
        ns: ns.into(),
        buckets: mine,
    })?;
    let (items, theirs) = match ch.recv_json::<Response>(MAX_SYNC_MSG)? {
        Response::Delta { items, buckets } => (items, buckets),
        _ => return Err(MeshError("peer_refused")),
    };
    let batch = hex::encode(&ch.handshake_hash[..8]);
    let rep: ImportReport = store.import_items(&peer, &batch, &items, &ok_row)?;
    let out = store.export_items(ns, Some(&theirs), None, Some(&peer))?;
    let sent = out.len() as u32;
    ch.send_json(&Request::Push {
        ns: ns.into(),
        items: out,
    })?;
    let pushed = match ch.recv_json::<Response>(MAX_SYNC_MSG)? {
        Response::Imported { accepted, .. } => accepted,
        _ => return Err(MeshError("peer_refused")),
    };
    Ok(RoundStats {
        pulled: rep.accepted,
        pushed,
        sent_items: sent,
    })
}

/// Serves requests on an accepted channel until `Bye`, an error, or the peer hangs up.
/// Returns how many requests were answered.
pub fn serve(ch: &mut Channel, store: &mut Store) -> Result<u32> {
    serve_ext(ch, store, None)
}

/// Like [`serve`], with an optional mesh sweep coordinator attached (CAP-218).
pub fn serve_ext(
    ch: &mut Channel,
    store: &mut Store,
    mut coord: Option<&mut Coordinator>,
) -> Result<u32> {
    let peer = hex::encode(ch.peer.pubkey);
    let batch = hex::encode(&ch.handshake_hash[..8]);
    let mut n = 0;
    loop {
        let req: Request = match ch.recv_json(MAX_SYNC_MSG) {
            Ok(r) => r,
            Err(MeshError("io")) => return Ok(n),
            Err(e) => return Err(e),
        };
        let resp = match req {
            Request::Bye => return Ok(n),
            Request::Sync { ns, buckets } => {
                match store.export_items(&ns, Some(&buckets), None, Some(&peer)) {
                    Ok(items) => Response::Delta {
                        items,
                        buckets: store.bucket_hashes(&ns)?,
                    },
                    Err(MeshError(c)) => Response::Error { code: c.into() },
                }
            }
            Request::Push { ns, items } => {
                // SECURITY: every pushed item must belong to the namespace the push names (no
                // smuggling into another namespace through one request, CWE-639).
                if items.iter().any(|i| i.namespace != ns) {
                    Response::Error {
                        code: "namespace_mismatch".into(),
                    }
                } else {
                    match store.import_items(&peer, &batch, &items, &ok_row) {
                        Ok(r) => Response::Imported {
                            accepted: r.accepted,
                            duplicates: r.duplicates,
                            quarantined: r.quarantined,
                        },
                        Err(MeshError(c)) => Response::Error { code: c.into() },
                    }
                }
            }
            Request::Consult { query } => {
                match crate::consult::answer(store, &ch.peer.pubkey, &query) {
                    Ok(answer) => Response::Consulted { answer },
                    Err(MeshError(c)) => Response::Error { code: c.into() },
                }
            }
            Request::SweepTake { sweep } => match coord.as_deref_mut() {
                Some(c) if c.sweep == sweep => match c.take(&peer, crate::now_ms()) {
                    Ok(slice) => Response::SweepSlice { slice },
                    Err(MeshError(e)) => Response::Error { code: e.into() },
                },
                _ => Response::Error {
                    code: "no_sweep".into(),
                },
            },
            Request::SweepSubmit { result } => match coord.as_deref_mut() {
                // SECURITY: the result must come from the channel's own verified peer.
                Some(_) if result.node != peer => Response::Error {
                    code: "node_mismatch".into(),
                },
                Some(c) => match c.submit(store, &result, crate::now_ms()) {
                    Ok(stored) => Response::SweepAck { stored },
                    Err(MeshError(e)) => Response::Error { code: e.into() },
                },
                None => Response::Error {
                    code: "no_sweep".into(),
                },
            },
            Request::ShareRelease { cell_id } => match store.release_share(&cell_id, &peer) {
                Ok(b) => Response::Share {
                    share: hex::encode(b),
                },
                Err(MeshError(e)) => Response::Error { code: e.into() },
            },
        };
        ch.send_json(&resp)?;
        n += 1;
    }
}

/// One peer a node may dial.
#[derive(Debug, Clone)]
pub struct Dial {
    /// Address.
    pub addr: SocketAddr,
    /// Peer Ed25519 key.
    pub pubkey: [u8; 32],
    /// Peer Noise static key.
    pub noise: [u8; 32],
}

/// Result of one gossip tick over all known peers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TickReport {
    /// Peers reached and synced.
    pub reached: u32,
    /// Peers not reachable (skipped; the node keeps working offline).
    pub unreachable: u32,
    /// Items pulled in total.
    pub pulled: u32,
    /// Items pushed in total.
    pub pushed: u32,
}

/// One background gossip tick: tries every peer once, syncs `ns` with each reachable one,
/// skips the rest. Never fails because a peer is offline (offline-first, CAP-231).
pub fn tick(store: &mut Store, local: &Local<'_>, peers: &[Dial], ns: &str) -> TickReport {
    let mut r = TickReport::default();
    for p in peers {
        let stream = match TcpStream::connect_timeout(&p.addr, DIAL_TIMEOUT) {
            Ok(s) => s,
            Err(_) => {
                r.unreachable += 1;
                continue;
            }
        };
        let res = transport::connect(stream, local, &p.noise, &p.pubkey).and_then(|mut ch| {
            let s = sync_round(&mut ch, store, ns)?;
            let _ = ch.send_json(&Request::Bye);
            Ok(s)
        });
        match res {
            Ok(s) => {
                r.reached += 1;
                r.pulled += s.pulled;
                r.pushed += s.pushed;
            }
            Err(_) => r.unreachable += 1,
        }
    }
    r
}
