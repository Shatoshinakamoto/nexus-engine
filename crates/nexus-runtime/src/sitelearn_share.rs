// =============================================================================
// File: crates/nexus-runtime/src/sitelearn_share.rs
// Purpose: SL-7b (docs/features/site-learning.md): share learned sites over the NEXUS swarm so one polite crawl
//          serves many nodes. With the swarm switch `share_sites` on, this node publishes a signed bundle
//          (`nexus_sitelearn::bundle`) of every site IT crawled (imported sites are never re-shared) on the one
//          sites topic, replaces a site's bundle when a newer crawl finishes and withdraws it when the site is
//          forgotten or the switch goes off. It also collects bundles other nodes share and, when the owner named a
//          target database (`sitelearn.json` `swarm_import_catdb`), imports those signed by keys the owner listed
//          in `trusted_bundle_keys`.
// Inputs:  the local site ledger (trusted), bundles received from swarm peers (UNTRUSTED bytes from strangers).
// Outputs: blobs published on the swarm sites topic; imported sites in a catdb.
// Trust boundaries: the swarm wire (peers are authenticated by the transport, NOT trusted for content).
// Security controls:
//   - Deny by default: needs swarm consent + `share_sites` + site learning on + catdb on + online; importing also
//     needs `swarm_import_catdb` and a publisher key in `trusted_bundle_keys` (NIST AC-3, SI-7, CWE-345).
//   - Every received bundle is size-capped by the swarm (64 MiB), parsed with a strict schema, its Ed25519
//     signature checked over the exact body bytes, then every page re-checked by `bundle::import` (CWE-347,
//     CWE-20). A provably bad bundle (malformed, bad signature, bad content from a trusted key) is a strike against
//     the sending peer (SWM-SR-6); an untrusted publisher is simply ignored (not a fault).
//   - Outbound: the bundle JSON goes through the one wire-side secret check (`mesh_egress`, path SiteBundle,
//     refuse) before it is published (CWE-798, CWE-200).
//   - Bounded: at most MAX_SHARED sites published, at most MAX_IMPORTS_PER_TICK imports per tick (CWE-400).
//   - Fixed log codes only (CWE-209, CWE-117).
// Dependencies: nexus_sitelearn (bundles), nexus_swarm (topic transport), crate::mesh_egress.
// =============================================================================

use std::collections::HashMap;

use nexus_sitelearn::bundle::{ImportOutcome, SignedBundle};
use nexus_sitelearn::SiteLearner;
use nexus_swarm::manager::SwarmManager;
use nexus_swarm::topic::ReceivedBlob;

/// Most sites this node shares at once (the topic holds at most 256 blobs).
pub const MAX_SHARED: usize = 64;
/// Most received bundles handled per tick.
pub const MAX_IMPORTS_PER_TICK: usize = 4;

/// What this node currently publishes: site id -> (crawl finished at, bundle SHA-256).
#[derive(Debug, Default)]
pub struct ShareState {
    published: HashMap<i64, (i64, [u8; 32])>,
    rx: Option<tokio::sync::mpsc::Receiver<ReceivedBlob>>,
}

/// What happened to one received bundle.
#[derive(Debug, Clone, PartialEq)]
pub enum Received {
    /// Imported into the target database.
    Imported { site_id: i64, pages: usize },
    /// Fine, but nothing to do (untrusted publisher, local copy newer, import off, our own key, room).
    Ignored(&'static str),
    /// Provably bad (malformed, bad signature, invalid content): strike the sender.
    Bad(&'static str),
}

impl ShareState {
    /// Sites this node publishes now.
    pub fn published(&self) -> usize {
        self.published.len()
    }

    /// Brings what is published in line with the ledger: every own idle site with pages (newest first, at most
    /// [`MAX_SHARED`]) is shared with its latest crawl; replaced or forgotten sites are withdrawn.
    /// Returns how many bundles were (re)published.
    pub fn sync(&mut self, sl: &SiteLearner, m: &SwarmManager) -> usize {
        let Ok(sites) = sl.ledger().sites() else {
            return 0;
        };
        let mut want: Vec<(i64, i64)> = sites
            .iter()
            // SECURITY: only crawls made here are shared; imported sites are not re-shared (no laundering of a
            // peer's content under this node's key).
            .filter(|s| s.origin.is_none() && s.status == "idle" && s.pages_learned > 0)
            .filter_map(|s| s.last_completed_at.map(|t| (s.id, t)))
            .collect();
        want.sort_by_key(|a| std::cmp::Reverse(a.1));
        want.truncate(MAX_SHARED);
        let keep: std::collections::HashSet<i64> = want.iter().map(|w| w.0).collect();
        // Withdraw sites no longer wanted.
        let gone: Vec<i64> = self
            .published
            .keys()
            .filter(|id| !keep.contains(id))
            .copied()
            .collect();
        for id in gone {
            if let Some((_, sha)) = self.published.remove(&id) {
                m.unpublish_site_bundle(&sha);
            }
        }
        let mut n = 0;
        for (id, done_at) in want {
            if self.published.get(&id).is_some_and(|(t, _)| *t == done_at) {
                continue;
            }
            let Ok(b) = sl.export_bundle(id) else {
                continue;
            };
            let Ok(bytes) = serde_json::to_vec(&b) else {
                continue;
            };
            // SECURITY: the one wire-side secret check; a hit means the scrubber missed one: share nothing.
            if crate::mesh_egress::guard_bytes(crate::mesh_egress::EgressPath::SiteBundle, &bytes)
                .is_err()
            {
                eprintln!("[nexus-runtime] sitelearn share: site {id} withheld (egress_refused)");
                continue;
            }
            match m.publish_site_bundle(bytes) {
                Ok(sha) => {
                    if let Some((_, old)) = self.published.insert(id, (done_at, sha)) {
                        if old != sha {
                            m.unpublish_site_bundle(&old);
                        }
                    }
                    n += 1;
                }
                Err(_) => {
                    eprintln!(
                        "[nexus-runtime] sitelearn share: site {id} not published (swarm refused)"
                    );
                }
            }
        }
        n
    }

    /// Stops sharing everything and stops collecting (switch off).
    pub fn withdraw_all(&mut self, m: Option<&SwarmManager>) {
        if let Some(m) = m {
            m.withdraw_site_bundles();
        }
        self.published.clear();
        self.rx = None;
    }

    /// Starts collecting bundles from peers (once).
    pub fn ensure_subscribed(&mut self, m: &SwarmManager) -> bool {
        if self.rx.is_none() {
            self.rx = m.subscribe_site_bundles().ok();
        }
        self.rx.is_some()
    }

    /// Takes up to [`MAX_IMPORTS_PER_TICK`] received bundles without waiting.
    pub fn take_received(&mut self) -> Vec<ReceivedBlob> {
        let mut out = Vec::new();
        if let Some(rx) = self.rx.as_mut() {
            while out.len() < MAX_IMPORTS_PER_TICK {
                match rx.try_recv() {
                    Ok(b) => out.push(b),
                    Err(_) => break,
                }
            }
        }
        out
    }
}

/// Handles one received bundle: strict parse, signature + trusted publisher, import into `catdb` (if set).
///
/// Security: see the file header. Never panics on hostile bytes.
pub fn receive(sl: &mut SiteLearner, catdb: Option<&str>, blob: &ReceivedBlob) -> Received {
    let Ok(b) = serde_json::from_slice::<SignedBundle>(&blob.bytes) else {
        return Received::Bad("malformed");
    };
    let Some(catdb) = catdb else {
        return Received::Ignored("import_off");
    };
    match sl.import_bundle(&b, catdb, None) {
        Ok(ImportOutcome::Imported { site_id, pages, .. }) => Received::Imported { site_id, pages },
        Ok(ImportOutcome::LocalIsNewer { .. }) => Received::Ignored("local_is_newer"),
        Err(e) => match e.0 {
            // Signature, format or content checks failed: provable fault of the sender.
            "bad_bundle" => Received::Bad("bad_bundle"),
            "untrusted_publisher" => Received::Ignored("untrusted_publisher"),
            "too_many_sites" => Received::Ignored("too_many_sites"),
            "disabled" => Received::Ignored("disabled"),
            // URL policy of THIS node (e.g. a host it denies) is not the sender's fault.
            _ => Received::Ignored("refused_by_local_policy"),
        },
    }
}

/// Whether `share_sites` is on in the saved swarm settings (with consent and the swarm on).
pub fn share_switch_on() -> bool {
    crate::swarm_api::default_settings_path()
        .and_then(|p| nexus_swarm::settings::load(&p).ok())
        .is_some_and(|s| s.switches(false).share_sites)
}

/// Stops sharing when site learning itself is off or offline (the loop's gate failed). Cheap when nothing is shared.
pub fn stop(state: &mut ShareState) {
    if state.published() > 0 || state.rx.is_some() {
        state.withdraw_all(None);
        crate::swarm_node::with_manager(|m| m.withdraw_site_bundles());
    }
}

/// One sharing step of the background loop (called after each site-learning tick while learning is allowed).
pub fn step(state: &mut ShareState, sl: &mut SiteLearner) {
    if !share_switch_on() {
        stop(state);
        return;
    }
    let Some(published) = crate::swarm_node::with_manager(|m| {
        state.ensure_subscribed(m);
        state.sync(sl, m)
    }) else {
        return;
    };
    if published > 0 {
        eprintln!("[nexus-runtime] sitelearn share: published {published} site bundle(s)");
    }
    let target = sl.config().swarm_import_catdb.clone();
    for blob in state.take_received() {
        let r = receive(sl, target.as_deref(), &blob);
        let from = hex::encode(&blob.from_node[..8]);
        match r {
            Received::Imported { site_id, pages } => {
                // NIST AU-2: imports are security-relevant (content from another node).
                eprintln!("[nexus-runtime] sitelearn share: imported site {site_id} ({pages} pages) from node {from}");
            }
            Received::Ignored(why) => eprintln!(
                "[nexus-runtime] sitelearn share: bundle from node {from} ignored ({why})"
            ),
            Received::Bad(why) => {
                eprintln!(
                    "[nexus-runtime] sitelearn share: bad bundle from node {from} ({why}); strike"
                );
                crate::swarm_node::with_manager(|m| m.report_bad_blob(blob.from_node));
            }
        }
    }
}
