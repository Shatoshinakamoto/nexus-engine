// =============================================================================
// File: crates/nexus-runtime/src/lessons_share.rs
// Purpose: LRN-9b (docs/roadmap/DB-SELF-LEARNING-PLAN.md, docs/features/experience-memory.md):
//          share verified experience-memory fixes across trusted peers over the NEXUS swarm
//          (`share.lessons` topic) without copying raw failures, private contexts, or secrets.
//          When swarm `share_lessons` is on and `catdb.json` sets `share_lessons_dbs`, this node
//          publishes one signed `SignedLessonBundle` per configured DB, updates it only when the
//          verified lesson set changes, and withdraws it when the list empties, offline mode turns
//          on, or a switch turns off. Incoming bundles are verified (Ed25519 signature first, then
//          trusted key allow-list) and imported via `lessons_import_bundle` as `peer` candidates
//          (confidence 0.2, never re-shared until proven locally).
// Inputs:  local `.catdb` lesson tables (trusted), `SignedLessonBundle` bytes from peers (UNTRUSTED).
// Outputs: one signed bundle blob per configured DB on `TopicKind::Lessons`; imported `peer` fixes.
// Trust boundaries: swarm wire (transport-authenticated peers are NOT trusted for content).
// Security controls:
//   - Deny by default: needs swarm consent + `share.lessons` + `catdb.enabled` + explicit DB lists /
//     `trusted_lesson_keys` (NIST AC-3, SI-7, CWE-345).
//   - Privacy / egress guard (CWE-200, CWE-798): `mesh_egress::guard_bytes(LessonBundle, ...)` refuses
//     any serialized bundle hitting secret markers before publish. `lessons_export_bundle` strips raw
//     failure text, contexts, summaries, and unverified peer fixes (no transitive re-sharing).
//   - Signature-first verification & strike policy (CWE-347, SWM-SR-6): malformed or forged-signature
//     bundles trigger `Received::Bad` (peer strike); unknown publishers trigger `Received::Ignored`.
//   - Offline mode (NIST SC-7): withdraws all bundles and stops polling when offline.
// Dependencies: nexus_catdb, nexus_swarm, crate::{mesh_egress, catdb_routes, swarm_node}.
// =============================================================================

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nexus_catdb::lesson_bundle::{
    public_key_hex, verify, LessonBundleBody, SignedLessonBundle, MAX_BUNDLE_LESSONS,
};
use nexus_catdb::lessons::LessonLimits;
use nexus_catdb::{validate_db_name, CatDb};
use nexus_swarm::manager::SwarmManager;
use nexus_swarm::topic::ReceivedBlob;
use sha2::{Digest, Sha256};

use crate::catdb_routes::{catdb_dir, ensure_dir, load_config, open_existing, CatDbConfig};
use crate::server::RuntimeAppState;

/// Most received lesson bundles processed per background tick.
pub const MAX_IMPORTS_PER_TICK: usize = 4;

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Active publication & subscription state keyed by local database name -> `(content_key, blob_sha256)`.
#[derive(Debug, Default)]
pub struct ShareState {
    published: BTreeMap<String, ([u8; 32], [u8; 32])>,
    rx: Option<tokio::sync::mpsc::Receiver<ReceivedBlob>>,
}

/// Outcome of handling one received swarm lesson bundle.
#[derive(Debug, Clone, PartialEq)]
pub enum Received {
    /// Verified from a trusted publisher and merged as `peer` candidates.
    Imported {
        new_lessons: usize,
        new_candidates: usize,
        unchanged: usize,
    },
    /// Valid envelope / policy skip (import off, untrusted key, own bundle, local policy).
    Ignored(&'static str),
    /// Provably bad wire payload (malformed JSON, bad signature, or limit violation -> strike peer).
    Bad(&'static str),
}

/// Content key hashing `(db_name, public_key, sorted/ordered verified lessons)` while ignoring `created_at`
/// so an unchanged set of verified fixes does not re-publish every minute.
fn content_key(db: &str, bundle: &SignedLessonBundle, body: &LessonBundleBody) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"NEXUS-LESSONS-SHARE-V1\n");
    h.update(db.as_bytes());
    h.update([0]);
    h.update(bundle.public_key.as_bytes());
    h.update([0]);
    if let Ok(bytes) = serde_json::to_vec(&body.lessons) {
        h.update(bytes);
    }
    h.finalize().into()
}

impl ShareState {
    /// Count of database bundles currently published by this node.
    pub fn published(&self) -> usize {
        self.published.len()
    }

    /// Reconciles published bundles with `cfg.share_lessons_dbs` and local verified lessons.
    /// Returns count of newly published or updated bundles.
    pub fn sync(&mut self, models_dir: &Path, cfg: &CatDbConfig, m: &SwarmManager) -> usize {
        if !cfg.enabled || cfg.share_lessons_dbs.is_empty() {
            self.withdraw_published(m);
            return 0;
        }
        let wanted: BTreeSet<String> = cfg
            .share_lessons_dbs
            .iter()
            .filter_map(|name| validate_db_name(name).ok().map(str::to_string))
            .collect();

        // Withdraw bundles for databases no longer listed in `share_lessons_dbs`.
        let stale: Vec<String> = self
            .published
            .keys()
            .filter(|db| !wanted.contains(*db))
            .cloned()
            .collect();
        for db in stale {
            if let Some((_, sha)) = self.published.remove(&db) {
                m.unpublish_lesson_bundle(&sha);
            }
        }

        let dir = catdb_dir(models_dir);
        let mut updated = 0usize;
        let now = now_secs();
        for db_name in wanted {
            let Ok(db) = open_existing(models_dir, &db_name) else {
                if let Some((_, sha)) = self.published.remove(&db_name) {
                    m.unpublish_lesson_bundle(&sha);
                }
                continue;
            };
            let Ok(bundle) = db.lessons_export_bundle(&dir, None, MAX_BUNDLE_LESSONS, now) else {
                continue;
            };
            let Ok(body) = serde_json::from_str::<LessonBundleBody>(&bundle.body) else {
                continue;
            };
            if body.lessons.is_empty() {
                if let Some((_, sha)) = self.published.remove(&db_name) {
                    m.unpublish_lesson_bundle(&sha);
                }
                continue;
            }
            let ck = content_key(&db_name, &bundle, &body);
            if self.published.get(&db_name).is_some_and(|(k, _)| *k == ck) {
                continue;
            }
            let Ok(bytes) = serde_json::to_vec(&bundle) else {
                continue;
            };
            // SECURITY: mandatory wire-side secret check (CWE-200, CWE-798); refuse path stops publish.
            if crate::mesh_egress::guard_bytes(crate::mesh_egress::EgressPath::LessonBundle, &bytes)
                .is_err()
            {
                if let Some((_, sha)) = self.published.remove(&db_name) {
                    m.unpublish_lesson_bundle(&sha);
                }
                eprintln!("[nexus-runtime] lessons share: bundle for db {db_name} withheld (egress_refused)");
                continue;
            }
            match m.publish_lesson_bundle(bytes) {
                Ok(sha) => {
                    if let Some((_, old)) = self.published.insert(db_name.clone(), (ck, sha)) {
                        if old != sha {
                            m.unpublish_lesson_bundle(&old);
                        }
                    }
                    updated += 1;
                }
                Err(_) => {
                    eprintln!(
                        "[nexus-runtime] lessons share: bundle not published (swarm refused)"
                    );
                }
            }
        }
        updated
    }

    fn withdraw_published(&mut self, m: &SwarmManager) {
        let keys: Vec<String> = self.published.keys().cloned().collect();
        for db in keys {
            if let Some((_, sha)) = self.published.remove(&db) {
                m.unpublish_lesson_bundle(&sha);
            }
        }
    }

    /// Withdraws all published lesson bundles and stops subscribing (switch off or offline mode).
    pub fn withdraw_all(&mut self, m: Option<&SwarmManager>) {
        if let Some(m) = m {
            m.withdraw_lesson_bundles();
        }
        self.published.clear();
        self.rx = None;
    }

    /// Subscribes once to incoming `share.lessons` topic blobs.
    pub fn ensure_subscribed(&mut self, m: &SwarmManager) -> bool {
        if self.rx.is_none() {
            self.rx = m.subscribe_lesson_bundles().ok();
        }
        self.rx.is_some()
    }

    /// Pops up to [`MAX_IMPORTS_PER_TICK`] received lesson blobs without blocking.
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

/// Verifies and imports one received `SignedLessonBundle` when `swarm_import_lessons_db` is configured
/// and the signer is in `trusted_lesson_keys`. Never panics on hostile bytes.
pub fn receive(models_dir: &Path, cfg: &CatDbConfig, blob: &ReceivedBlob) -> Received {
    let Ok(bundle) = serde_json::from_slice::<SignedLessonBundle>(&blob.bytes) else {
        return Received::Bad("malformed");
    };
    if !cfg.enabled {
        return Received::Ignored("disabled");
    }
    let Some(target) = cfg.swarm_import_lessons_db.as_deref() else {
        return Received::Ignored("import_off");
    };
    let Ok(clean_target) = validate_db_name(target) else {
        return Received::Ignored("bad_target");
    };
    let dir = catdb_dir(models_dir);
    let own = dir
        .join(nexus_catdb::lesson_bundle::KEY_FILE)
        .exists()
        .then(|| public_key_hex(&dir).ok())
        .flatten();
    if own
        .as_deref()
        .is_some_and(|k| bundle.public_key.eq_ignore_ascii_case(k))
    {
        return Received::Ignored("own_bundle");
    }
    // Pre-verify Ed25519 signature and publisher trust before opening or creating any target DB file.
    if let Err(e) = verify(&bundle, &cfg.trusted_lesson_keys, None) {
        return match e.0 {
            "untrusted_publisher" => Received::Ignored("untrusted_publisher"),
            "bad_bundle" | "too_large" => Received::Bad("bad_bundle"),
            _ => Received::Ignored("refused_by_local_policy"),
        };
    }
    if ensure_dir(&dir).is_err() {
        return Received::Ignored("store");
    }
    let db_path = dir.join(format!("{clean_target}.catdb"));
    let Ok(mut db) = CatDb::open(&db_path) else {
        return Received::Ignored("store");
    };
    match db.lessons_import_bundle(
        &bundle,
        &cfg.trusted_lesson_keys,
        Some(&dir),
        now_secs(),
        &LessonLimits::default(),
    ) {
        Ok(rep) => Received::Imported {
            new_lessons: rep.new_lessons,
            new_candidates: rep.new_candidates,
            unchanged: rep.unchanged,
        },
        Err(e) => match e.0 {
            "untrusted_publisher" => Received::Ignored("untrusted_publisher"),
            "bad_bundle" | "too_large" => Received::Bad("bad_bundle"),
            _ => Received::Ignored("refused_by_local_policy"),
        },
    }
}

/// Whether `share_lessons` is enabled in the saved swarm settings (with consent and swarm active).
pub fn share_switch_on() -> bool {
    crate::swarm_api::default_settings_path()
        .and_then(|p| nexus_swarm::settings::load(&p).ok())
        .is_some_and(|s| s.switches(false).share_lessons)
}

/// Executes one lessons-sharing step: publish/withdraw local bundles, then import received bundles.
pub fn step(state: &mut ShareState, models_dir: &Path) {
    let cfg = load_config(models_dir).unwrap_or_default();
    if !cfg.enabled || !share_switch_on() {
        if state.published() > 0 || state.rx.is_some() {
            state.withdraw_all(None);
            crate::swarm_node::with_manager(|m| m.withdraw_lesson_bundles());
        }
        return;
    }
    let Some(published) = crate::swarm_node::with_manager(|m| {
        state.ensure_subscribed(m);
        state.sync(models_dir, &cfg, m)
    }) else {
        return;
    };
    if published > 0 {
        eprintln!("[nexus-runtime] lessons share: published {published} bundle(s)");
    }
    for blob in state.take_received() {
        let from = hex::encode(&blob.from_node[..8]);
        match receive(models_dir, &cfg, &blob) {
            Received::Imported {
                new_lessons,
                new_candidates,
                unchanged,
            } => {
                // NIST AU-2: external experience records merged into local store.
                eprintln!(
                    "[nexus-runtime] lessons share: imported bundle from node {from}: new_lessons={new_lessons} new_candidates={new_candidates} unchanged={unchanged}"
                );
            }
            Received::Ignored(why) => {
                eprintln!("[nexus-runtime] lessons share: bundle from node {from} ignored ({why})")
            }
            Received::Bad(why) => {
                eprintln!(
                    "[nexus-runtime] lessons share: bad bundle from node {from} ({why}); strike"
                );
                crate::swarm_node::with_manager(|m| m.report_bad_blob(blob.from_node));
            }
        }
    }
}

/// Background loop: runs one sharing step per minute while catdb and `share_lessons` are on and offline mode is off.
/// Set `NEXUS_LESSONS_SHARE_LOOP=0` to disable (used in isolated tests).
pub async fn run_loop(state: Arc<RuntimeAppState>) {
    if std::env::var("NEXUS_LESSONS_SHARE_LOOP").is_ok_and(|v| v.trim() == "0") {
        return;
    }
    let mut share = ShareState::default();
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        // SECURITY: offline mode stops all outbound/inbound network activity (NIST SC-7).
        if crate::remote_records::offline_mode(&state).await {
            if share.published() > 0 || share.rx.is_some() {
                share.withdraw_all(None);
                crate::swarm_node::with_manager(|m| m.withdraw_lesson_bundles());
            }
            continue;
        }
        let md = state.models_dir.clone();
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
