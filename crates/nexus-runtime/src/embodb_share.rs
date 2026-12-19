// =============================================================================
// File: crates/nexus-runtime/src/embodb_share.rs
// Purpose: EMB-15 (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md, docs/features/embodied-databases.md): share what
//          this node's agents learned about apps (screen atlas + skills) over the NEXUS swarm, so another node's
//          agent can plan routes and replay skills in that app without exploring it first. With the swarm switch
//          `share_skills` on and apps listed in `embodb.json` `share_apps`, this node publishes ONE signed pack
//          (`nexus_embodb::pack`) of those apps on the skills topic, replaces it when its contents change and
//          withdraws it when the list empties or a switch goes off. It also collects packs other nodes share and,
//          with `swarm_import` on, imports those signed by keys in `trusted_pack_keys`.
// Inputs:  the local atlas and skills databases (trusted), packs received from swarm peers (UNTRUSTED bytes).
// Outputs: one blob on the swarm skills topic; imported states, edges and skills.
// Trust boundaries: the swarm wire (peers are authenticated by the transport, NOT trusted for content).
// Security controls:
//   - Deny by default: needs swarm consent + `share_skills` + embodb on + a non-empty `share_apps`; importing also
//     needs `swarm_import` and a publisher key the owner listed (NIST AC-3, SI-7, CWE-345).
//   - A pack carries only what THIS node learned (imported states, edges and skills are never re-shared), no
//     labels, no screen text, no typed text (CWE-200, CWE-359).
//   - Received packs: strict JSON, Ed25519 over the head, per-segment SHA-256, Merkle root, then every row
//     re-checked by `pack::import` with peer counts capped (CWE-347, CWE-20). Provable faults (malformed, bad
//     signature or digest, hostile content from a trusted key) strike the sender (SWM-SR-6); an untrusted
//     publisher is ignored, not a fault.
//   - Outbound: the pack JSON passes the wire-side secret check (`mesh_egress`, EmbodiedPack, refuse).
//   - Bounded: one published pack; at most MAX_IMPORTS_PER_TICK imports per tick (CWE-400). Fixed log codes only.
//   - NXDB-58.15 (nexus-database plan row): with `embodb.json` `backend: "nxdb"` the same rules hold for an NXDB
//     body. The pack is built by a one-shot `nxdb body pack export` in the read-only jail (same keys in the embodb
//     folder, same wire format) and a received pack is verified here first, then handed to the body's writer
//     helper through its inbox (`embodb_nxdb::pack_import`), which verifies it again before writing.
// Dependencies: nexus_embodb (packs), nexus_swarm (topic transport), crate::mesh_egress, crate::embodb_routes.
// =============================================================================

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use nexus_embodb::atlas::Atlas;
use nexus_embodb::pack::{self, Pack};
use nexus_embodb::skills::SkillLibrary;
use nexus_swarm::manager::SwarmManager;
use nexus_swarm::topic::ReceivedBlob;
use sha2::{Digest, Sha256};

use crate::embodb_routes::{embodb_dir, load_config, Backend, EmbodbConfig};
use crate::server::RuntimeAppState;

/// Most received packs handled per tick.
pub const MAX_IMPORTS_PER_TICK: usize = 4;

/// What this node publishes now: (content key, blob SHA-256).
#[derive(Debug, Default)]
pub struct ShareState {
    published: Option<([u8; 32], [u8; 32])>,
    rx: Option<tokio::sync::mpsc::Receiver<ReceivedBlob>>,
}

/// What happened to one received pack.
#[derive(Debug, Clone, PartialEq)]
pub enum Received {
    /// Imported: states, edges and skills added.
    Imported {
        states: usize,
        edges: usize,
        skills: usize,
    },
    /// Fine, but nothing to do (import off, untrusted publisher, our own pack, local policy).
    Ignored(&'static str),
    /// Provably bad: strike the sender.
    Bad(&'static str),
}

fn open_existing(dir: &Path) -> (Option<Atlas>, Option<SkillLibrary>) {
    // Never create databases just to share: only files that exist are read.
    let a = dir.join("atlas.db");
    let s = dir.join("skills.db");
    (
        a.is_file().then(|| Atlas::open(&a).ok()).flatten(),
        s.is_file().then(|| SkillLibrary::open(&s).ok()).flatten(),
    )
}

/// Content key of a pack: its apps and segment texts (not its time or signature), so an unchanged pack is not
/// re-published every tick.
fn content_key(p: &Pack) -> [u8; 32] {
    let mut h = Sha256::new();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&p.head) {
        h.update(v["apps"].to_string().as_bytes());
    }
    for (n, t) in &p.segments {
        h.update(n.as_bytes());
        h.update([0]);
        h.update((t.len() as u64).to_le_bytes());
        h.update(t.as_bytes());
    }
    h.finalize().into()
}

/// True when the pack carries no state and no skill (nothing worth sending).
fn is_empty(p: &Pack) -> bool {
    let count = |seg: &str, key: &str| {
        p.segments
            .get(seg)
            .and_then(|t| serde_json::from_str::<serde_json::Value>(t).ok())
            .and_then(|v| v[key].as_array().map(|a| a.len()))
            .unwrap_or(0)
    };
    count("atlas", "states") == 0 && count("skills", "skills") == 0
}

/// NXDB-58.15: this node's pack of `cfg.share_apps` from its NXDB body: the keys are made (or loaded) here with
/// `nexus_embodb::pack` (same files, same identity as the embodb backend), then a jailed `nxdb body pack export`
/// signs a hybrid pack, which is parsed strictly as a [`Pack`] (untrusted child output, CWE-20).
fn nxdb_pack(dir: &Path, cfg: &EmbodbConfig) -> Option<Pack> {
    pack::load_or_create_key(dir).ok()?;
    pack::load_or_create_pq_key(dir).ok()?;
    let bytes = crate::embodb_nxdb::pack_export(dir, &cfg.share_apps).ok()?;
    serde_json::from_slice::<Pack>(&bytes).ok()
}

impl ShareState {
    /// Packs this node publishes now (0 or 1).
    pub fn published(&self) -> usize {
        usize::from(self.published.is_some())
    }

    /// Brings the published pack in line with `cfg.share_apps` and the local databases in `dir`.
    /// Returns 1 when a (new) pack was published, else 0.
    pub fn sync(&mut self, dir: &Path, cfg: &EmbodbConfig, m: &SwarmManager) -> usize {
        if !cfg.enabled || cfg.share_apps.is_empty() {
            self.withdraw_published(m);
            return 0;
        }
        let p = match cfg.backend {
            Backend::Embodb => {
                let (atlas, skills) = open_existing(dir);
                if atlas.is_none() && skills.is_none() {
                    self.withdraw_published(m);
                    return 0;
                }
                let Ok(key) = pack::load_or_create_key(dir) else {
                    return 0;
                };
                // NTI-106: shared packs are hybrid-signed (Ed25519 + ML-DSA-65, envelope v2).
                let Ok(pq) = pack::load_or_create_pq_key(dir) else {
                    return 0;
                };
                let Ok(p) = pack::export(
                    atlas.as_ref(),
                    skills.as_ref(),
                    &cfg.share_apps,
                    false,
                    &key,
                    Some(&pq),
                ) else {
                    return 0;
                };
                p
            }
            Backend::Nxdb => match nxdb_pack(dir, cfg) {
                Some(p) => p,
                None => {
                    // No body yet, or the export failed: nothing is published from stale data.
                    self.withdraw_published(m);
                    return 0;
                }
            },
        };
        if is_empty(&p) {
            self.withdraw_published(m);
            return 0;
        }
        let ck = content_key(&p);
        if self.published.is_some_and(|(k, _)| k == ck) {
            return 0;
        }
        let Ok(bytes) = serde_json::to_vec(&p) else {
            return 0;
        };
        // SECURITY: the one wire-side secret check; a hit means share nothing (CWE-200, CWE-798).
        if crate::mesh_egress::guard_bytes(crate::mesh_egress::EgressPath::EmbodiedPack, &bytes)
            .is_err()
        {
            eprintln!("[nexus-runtime] embodb share: pack withheld (egress_refused)");
            return 0;
        }
        match m.publish_skill_pack(bytes) {
            Ok(sha) => {
                if let Some((_, old)) = self.published.replace((ck, sha)) {
                    if old != sha {
                        m.unpublish_skill_pack(&old);
                    }
                }
                1
            }
            Err(_) => {
                eprintln!("[nexus-runtime] embodb share: pack not published (swarm refused)");
                0
            }
        }
    }

    fn withdraw_published(&mut self, m: &SwarmManager) {
        if let Some((_, sha)) = self.published.take() {
            m.unpublish_skill_pack(&sha);
        }
    }

    /// Stops sharing and collecting (switch off).
    pub fn withdraw_all(&mut self, m: Option<&SwarmManager>) {
        if let Some(m) = m {
            m.withdraw_skill_packs();
        }
        self.published = None;
        self.rx = None;
    }

    /// Starts collecting packs from peers (once).
    pub fn ensure_subscribed(&mut self, m: &SwarmManager) -> bool {
        if self.rx.is_none() {
            self.rx = m.subscribe_skill_packs().ok();
        }
        self.rx.is_some()
    }

    /// Takes up to [`MAX_IMPORTS_PER_TICK`] received packs without waiting.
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

/// Handles one received pack: strict parse, then verify + import into `dir` (atlas.db, skills.db; or the NXDB body
/// for `backend: "nxdb"`) when `swarm_import` is on.
///
/// Security: see the file header. Never panics on hostile bytes.
pub fn receive(dir: &Path, cfg: &EmbodbConfig, blob: &ReceivedBlob) -> Received {
    let Ok(p) = serde_json::from_slice::<Pack>(&blob.bytes) else {
        return Received::Bad("malformed");
    };
    if !cfg.enabled || !cfg.swarm_import {
        return Received::Ignored("import_off");
    }
    let Ok(own) = pack::load_or_create_key(dir).map(|k| pack::public_key_hex(&k)) else {
        return Received::Ignored("no_key");
    };
    if p.public_key.eq_ignore_ascii_case(&own) {
        return Received::Ignored("own_pack");
    }
    if cfg.backend == Backend::Nxdb {
        return receive_nxdb(dir, cfg, &p, &blob.bytes);
    }
    let (Ok(atlas), Ok(skills)) = (
        Atlas::open(dir.join("atlas.db")),
        SkillLibrary::open(dir.join("skills.db")),
    ) else {
        return Received::Ignored("store");
    };
    match pack::import(
        &p,
        &cfg.trusted_pack_keys,
        None,
        Some(&atlas),
        Some(&skills),
        None,
    ) {
        Ok(r) => {
            let a = r.atlas.unwrap_or_default();
            Received::Imported {
                states: a.states_added,
                edges: a.edges_added,
                skills: r.skills_added.len(),
            }
        }
        Err(e) => match e.0 {
            "untrusted_publisher" => Received::Ignored("untrusted_publisher"),
            // Signature, digest, root or content checks failed: provable fault of the publisher's node.
            "bad_pack" | "too_large" => Received::Bad("bad_pack"),
            _ => Received::Ignored("refused_by_local_policy"),
        },
    }
}

/// NXDB-58.15: a received pack for an NXDB body. Verified here first with nexus-embodb's checks (signatures, the
/// person's trusted keys, segment digests, Merkle root, v2 content) so a fault is classed the same way as for the
/// embodb backend; then the NXDB writer verifies it again and imports it (peer counts capped, never re-shared).
fn receive_nxdb(dir: &Path, cfg: &EmbodbConfig, p: &Pack, bytes: &[u8]) -> Received {
    let policy = nexus_pq_sign::hybrid::Policy::from_env();
    let head = match pack::verify_head_with(p, &cfg.trusted_pack_keys, None, policy) {
        Ok(h) => h,
        Err(e) if e.0 == "untrusted_publisher" => return Received::Ignored("untrusted_publisher"),
        Err(e) if e.0 == "pq_required" => return Received::Ignored("refused_by_local_policy"),
        Err(_) => return Received::Bad("bad_pack"),
    };
    // Every segment text present must match the signed head (no partial trust).
    if p.segments
        .iter()
        .any(|(n, t)| pack::verify_segment(&head, n, t).is_err())
        || nexus_embodb::pack_v2::check_segments(p).is_err()
    {
        return Received::Bad("bad_pack");
    }
    match crate::embodb_nxdb::pack_import(dir, bytes, &cfg.trusted_pack_keys, policy.require_pq) {
        Ok(rep) => {
            let n = |k: &str| {
                rep.pointer(k)
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as usize
            };
            Received::Imported {
                states: n("/atlas/states_added"),
                edges: n("/atlas/edges_added"),
                skills: rep
                    .get("skills_added")
                    .and_then(serde_json::Value::as_array)
                    .map_or(0, Vec::len),
            }
        }
        Err(code) => match code.as_str() {
            "untrusted_publisher" => Received::Ignored("untrusted_publisher"),
            // Content refused after a valid signature from a trusted key: provable fault of the publisher's node.
            "bad_pack" | "too_large" => Received::Bad("bad_pack"),
            _ => Received::Ignored("refused_by_local_policy"),
        },
    }
}

/// Whether `share_skills` is on in the saved swarm settings (with consent and the swarm on).
pub fn share_switch_on() -> bool {
    crate::swarm_api::default_settings_path()
        .and_then(|p| nexus_swarm::settings::load(&p).ok())
        .is_some_and(|s| s.switches(false).share_skills)
}

/// One sharing step: publish / withdraw, then handle received packs.
pub fn step(state: &mut ShareState, models_dir: &Path) {
    let dir = embodb_dir(models_dir);
    let cfg = load_config(models_dir).unwrap_or_default();
    // NXDB-58.15: both backends share and import (the NXDB body through `nxdb body pack` and its writer's inbox).
    if !cfg.enabled || !share_switch_on() {
        if state.published() > 0 || state.rx.is_some() {
            state.withdraw_all(None);
            crate::swarm_node::with_manager(|m| m.withdraw_skill_packs());
        }
        return;
    }
    let Some(published) = crate::swarm_node::with_manager(|m| {
        state.ensure_subscribed(m);
        state.sync(&dir, &cfg, m)
    }) else {
        return;
    };
    if published > 0 {
        eprintln!(
            "[nexus-runtime] embodb share: published a pack of {} app(s)",
            cfg.share_apps.len()
        );
    }
    for blob in state.take_received() {
        let from = hex::encode(&blob.from_node[..8]);
        match receive(&dir, &cfg, &blob) {
            Received::Imported {
                states,
                edges,
                skills,
            } => {
                // NIST AU-2: imports are security-relevant (records from another node).
                eprintln!(
                    "[nexus-runtime] embodb share: imported pack from node {from}: states={states} edges={edges} skills={skills}"
                );
            }
            Received::Ignored(why) => {
                eprintln!("[nexus-runtime] embodb share: pack from node {from} ignored ({why})")
            }
            Received::Bad(why) => {
                eprintln!(
                    "[nexus-runtime] embodb share: bad pack from node {from} ({why}); strike"
                );
                crate::swarm_node::with_manager(|m| m.report_bad_blob(blob.from_node));
            }
        }
    }
}

/// Background loop: one sharing step a minute; does nothing until embodb and `share_skills` are on and offline
/// mode is off. `NEXUS_EMBODB_SHARE_LOOP=0` turns it off.
pub async fn run_loop(state: Arc<RuntimeAppState>) {
    if std::env::var("NEXUS_EMBODB_SHARE_LOOP").is_ok_and(|v| v.trim() == "0") {
        return;
    }
    let mut share = ShareState::default();
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        // SECURITY: offline mode means nothing leaves this machine (NIST SC-7).
        if crate::remote_records::offline_mode(&state).await {
            if share.published() > 0 || share.rx.is_some() {
                share.withdraw_all(None);
                crate::swarm_node::with_manager(|m| m.withdraw_skill_packs());
            }
            continue;
        }
        let md = state.models_dir.clone();
        // SQLite work off the async threads; the state moves in and back out.
        let moved = std::mem::take(&mut share);
        share = tokio::task::spawn_blocking(move || {
            let mut s = moved;
            step(&mut s, &md);
            s
        })
        .await
        .unwrap_or_default();
    }
}
