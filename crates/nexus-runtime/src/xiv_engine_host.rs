// =============================================================================
// File: crates/nexus-runtime/src/xiv_engine_host.rs
// Purpose: nexus-runtime side of the Domain XIV engine quality columns (xiv_engine.rs):
//   - quality 8: the savepoint participant. A snapshot holds the runtime's mutable fourth-mode state (Cognitive Git
//     SSM state, dataset ledger, active sweeps, clusters, safeguards, tuning config, quorums, governor, P2P sweep peers),
//     the growth plane (micro-cells, answers, overlay, mounted SEG 4 packs, tombstones, traces, schedules) and the files
//     under `<models>/.growth` and `<models>/.engrams`. `cognitive_revert` puts all of it back and re-persists the
//     state file, so a failed call leaves neither database nor neural state changed.
//   - quality 19: the canary runner. The operator's sealed 128-prompt suite (`NEXUS_XIV_CANARY_SUITE`, or
//     `install_canary`) runs greedily on its model in this process and is gated against the sealed baseline.
// Inputs: runtime state (trusted, in process); the canary suite file (operator); models folder files.
// Outputs: snapshots, digests, canary outcomes.
// Trust boundaries: none crossed by callers: everything here is operator configuration or in-process state.
// Security controls:
//   - CWE-400: file capture is bounded (1,024 files, 64 MiB); a larger state refuses the savepoint (fail closed).
//   - CWE-59 / CWE-22: only regular files under the two fixed folders are captured; symlinks are skipped, restored
//     files are written to a temp name then renamed (a reader or memory map never sees a torn file).
//   - CWE-345: the canary suite must hash to its sealed value (`NX-SEG5-CANARY` domain tag) and hold exactly 128 prompts.
// Dependencies: none new (serde_json, sha2, hex, tokio already used by the crate).
// =============================================================================

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

use sha2::{Digest, Sha256};

use crate::server::RuntimeAppState;
use crate::xiv_engine::{
    BoxFut, CanaryOutcome, CanaryRunner, SavepointHost, Snapshot, CANARY_PROMPTS,
};

/// Most files captured by one savepoint.
pub const MAX_SAVEPOINT_FILES: usize = 1024;
/// Most bytes captured by one savepoint.
pub const MAX_SAVEPOINT_BYTES: u64 = 64 * 1024 * 1024;

struct RtSnap {
    cognitive_git: crate::fourth_mode::CognitiveGitRepo,
    dataset_ledger: crate::fourth_mode::NxDatasetLedger,
    active_sweeps: HashMap<String, crate::fourth_mode::Progressive600BCycler>,
    distributed_clusters: HashMap<String, crate::fourth_mode::DistributedSwarmCoordinator>,
    safeguards: crate::fourth_mode_safeguards::SafeguardPolicyRegistry,
    runtime_config: crate::server::RuntimeTuningConfig,
    quorum_registry: crate::fourth_mode::QuorumRegistry,
    governor_config: crate::fourth_mode::AutonomousGovernorConfig,
    p2p_sweep_peers: Vec<crate::fourth_mode::P2pSweepPeer>,
    plane: crate::xiv_growth::PlaneSave,
    /// The binary latent bus mailboxes (`/v1/nexus/latent/exchange`, profile row CAP-1823).
    latent_bus: crate::latent_bus::LatentBus,
    files: Vec<(PathBuf, Vec<u8>)>,
    /// The state-file bytes for exactly these fields, serialized at snapshot time (None when the
    /// runtime has no state file). Restore writes them instead of serializing again: that second
    /// serialization was ~90% of the measured rollback time (rows CAP-1817..1824 promise < 1 ms).
    state_json: Option<Vec<u8>>,
}

/// The runtime savepoint participant (holds a weak reference: the state owns the layer that owns this).
pub struct RuntimeSavepointHost {
    state: Weak<RuntimeAppState>,
}

fn state_dirs(models: &Path) -> [PathBuf; 2] {
    [models.join(".growth"), models.join(".engrams")]
}

/// Regular files under the capture folders (sorted), bounded.
fn list_files(models: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let mut stack: Vec<PathBuf> = state_dirs(models)
        .into_iter()
        .filter(|d| d.is_dir())
        .collect();
    while let Some(d) = stack.pop() {
        let rd = std::fs::read_dir(&d).map_err(|_| "state folder unreadable")?;
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            // SECURITY: never follow symlinks out of the folder (CWE-59).
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(e.path());
            } else if ft.is_file() {
                out.push(e.path());
                if out.len() > MAX_SAVEPOINT_FILES {
                    return Err("too many state files for a savepoint".into());
                }
            }
        }
    }
    // The state-patch database (`/v1/nexus/stream/state-patch`) is state too: a rolled-back call leaves no patch row.
    let db = crate::fourth_mode_xiv_api::data_dir_for(models).join("state_patch.db");
    if std::fs::symlink_metadata(&db).is_ok_and(|m| m.file_type().is_file()) {
        out.push(db);
    }
    out.sort();
    Ok(out)
}

fn read_files(models: &Path) -> Result<Vec<(PathBuf, Vec<u8>)>, String> {
    let mut total = 0u64;
    let mut out = Vec::new();
    for p in list_files(models)? {
        let b = std::fs::read(&p).map_err(|_| "state file unreadable")?;
        total += b.len() as u64;
        if total > MAX_SAVEPOINT_BYTES {
            return Err("state files too large for a savepoint".into());
        }
        out.push((p, b));
    }
    Ok(out)
}

fn files_digest(models: &Path) -> String {
    let mut h = Sha256::new();
    if let Ok(list) = list_files(models) {
        for p in list {
            h.update(
                p.strip_prefix(models)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .as_bytes(),
            );
            h.update(b"\0");
            h.update(Sha256::digest(std::fs::read(&p).unwrap_or_default()));
        }
    }
    hex::encode(h.finalize())
}

fn write_atomic(p: &Path, b: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = p.with_extension(format!("xivsp-{}.tmp", std::process::id()));
    std::fs::write(&tmp, b)?;
    std::fs::rename(&tmp, p)
}

impl RuntimeSavepointHost {
    async fn state_digest(st: &RuntimeAppState) -> String {
        let v = serde_json::json!({
            "cognitive_git": &*st.cognitive_git.read().await,
            "dataset_ledger": &*st.dataset_ledger.read().await,
            "active_sweeps": &*st.active_sweeps.read().await,
            "distributed_clusters": &*st.distributed_clusters.read().await,
            "safeguards": &*st.safeguards.read().await,
            "runtime_config": &*st.runtime_config.read().await,
            "quorum_registry": &*st.quorum_registry.read().await,
            "governor_config": &*st.governor_config.read().await,
            "p2p_sweep_peers": &*st.p2p_sweep_peers.read().await,
        });
        let mut h = Sha256::new();
        // serde_json::Value objects are key-sorted maps here, so the bytes do not depend on HashMap order.
        h.update(serde_json::to_vec(&v).unwrap_or_default());
        h.update(crate::xiv_growth::plane_digest(&st.models_dir).as_bytes());
        // A poisoned lock digests as a fixed marker, so a restore can never be reported as exact over it.
        match st.latent_bus.lock() {
            Ok(b) => h.update(b.digest()),
            Err(_) => h.update(b"latent-bus-poisoned"),
        }
        h.update(files_digest(&st.models_dir).as_bytes());
        hex::encode(h.finalize())
    }
}

impl SavepointHost for RuntimeSavepointHost {
    fn snapshot(&self) -> BoxFut<'_, Result<(Snapshot, String), String>> {
        Box::pin(async move {
            let st = self.state.upgrade().ok_or("runtime stopped")?;
            let mut snap = RtSnap {
                cognitive_git: st.cognitive_git.read().await.clone(),
                dataset_ledger: st.dataset_ledger.read().await.clone(),
                active_sweeps: st.active_sweeps.read().await.clone(),
                distributed_clusters: st.distributed_clusters.read().await.clone(),
                safeguards: st.safeguards.read().await.clone(),
                runtime_config: st.runtime_config.read().await.clone(),
                quorum_registry: st.quorum_registry.read().await.clone(),
                governor_config: st.governor_config.read().await.clone(),
                p2p_sweep_peers: st.p2p_sweep_peers.read().await.clone(),
                plane: crate::xiv_growth::plane_save(&st.models_dir),
                // SECURITY: a poisoned lock fails the savepoint closed rather than snapshotting partial state.
                latent_bus: st
                    .latent_bus
                    .lock()
                    .map_err(|_| "latent bus unavailable")?
                    .clone(),
                files: read_files(&st.models_dir)?,
                state_json: None,
            };
            // Serialize from the cloned fields themselves (not a second read of the live state), so
            // the bytes and the in-memory snapshot can never disagree.
            if st.state_file.is_some() {
                snap.state_json = Some(crate::server::fourth_mode_state_json_parts(
                    &snap.cognitive_git,
                    &snap.dataset_ledger,
                    &snap.active_sweeps,
                    &snap.distributed_clusters,
                    &snap.safeguards,
                    &snap.runtime_config,
                    &snap.quorum_registry,
                    &snap.governor_config,
                    &snap.p2p_sweep_peers,
                )?);
            }
            let d = Self::state_digest(&st).await;
            Ok((Box::new(snap) as Snapshot, d))
        })
    }

    fn restore(&self, snap: Snapshot) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            let st = self.state.upgrade().ok_or("runtime stopped")?;
            let s = *snap.downcast::<RtSnap>().map_err(|_| "foreign snapshot")?;
            // Files first (the plane re-maps restored pack files).
            let keep: std::collections::BTreeSet<PathBuf> =
                s.files.iter().map(|(p, _)| p.clone()).collect();
            for p in list_files(&st.models_dir)? {
                if !keep.contains(&p) {
                    std::fs::remove_file(&p).map_err(|_| "cannot remove a new state file")?;
                }
            }
            for (p, b) in &s.files {
                if std::fs::read(p).map(|cur| &cur != b).unwrap_or(true) {
                    write_atomic(p, b).map_err(|_| "cannot restore a state file")?;
                }
            }
            crate::xiv_growth::plane_restore(&st.models_dir, s.plane)?;
            *st.cognitive_git.write().await = s.cognitive_git;
            *st.dataset_ledger.write().await = s.dataset_ledger;
            *st.active_sweeps.write().await = s.active_sweeps;
            *st.distributed_clusters.write().await = s.distributed_clusters;
            *st.safeguards.write().await = s.safeguards;
            *st.runtime_config.write().await = s.runtime_config;
            *st.quorum_registry.write().await = s.quorum_registry;
            *st.governor_config.write().await = s.governor_config;
            *st.p2p_sweep_peers.write().await = s.p2p_sweep_peers;
            *st.latent_bus.lock().map_err(|_| "latent bus unavailable")? = s.latent_bus;
            // The persisted state file must match the restored memory (no torn persistence after a revert).
            // The snapshot carries the bytes for exactly the restored fields; write them atomically.
            match s.state_json {
                Some(bytes) => st.write_fourth_mode_state_bytes(&bytes).await.map(|_| ()),
                None => st.persist_fourth_mode_state().await.map(|_| ()),
            }
            .map_err(|_| "cannot persist the restored state")?;
            Ok(())
        })
    }

    fn digest(&self) -> BoxFut<'_, String> {
        Box::pin(async move {
            match self.state.upgrade() {
                Some(st) => Self::state_digest(&st).await,
                None => String::new(),
            }
        })
    }
}

/// The sealed canary suite run on one model.
pub struct RuntimeCanary {
    state: Weak<RuntimeAppState>,
    model: String,
    suite: crate::fourth_mode_growth::CanarySuite,
    tolerance: f32,
    max_tokens: usize,
}

impl CanaryRunner for RuntimeCanary {
    fn run(&self) -> BoxFut<'_, Result<CanaryOutcome, String>> {
        Box::pin(async move {
            let st = self.state.upgrade().ok_or("runtime stopped")?;
            let engine = st
                .get_or_load_engine(&self.model)
                .await
                .map_err(|_| "canary model could not be loaded")?;
            let params = crate::GenParams {
                max_tokens: self.max_tokens,
                temperature: 0.0,
                top_k: 0,
                top_p: 1.0,
                seed: 0,
                ..crate::GenParams::default()
            };
            let suite = self.suite.clone();
            let tol = self.tolerance;
            let out = tokio::task::spawn_blocking(move || -> Result<CanaryOutcome, String> {
                let mut answers = HashMap::new();
                for (p, _) in &suite.prompts {
                    let a = engine
                        .generate(p, &params, |_, _| true)
                        .map_err(|_| "canary generation failed")?;
                    answers.insert(p.clone(), a.text);
                }
                let (passed, rate) = suite
                    .gate(tol, |p| answers.get(p).cloned().unwrap_or_default())
                    .map_err(|_| "canary suite tampered")?;
                Ok(CanaryOutcome {
                    passed,
                    pass_rate: rate,
                    baseline: suite.baseline_pass_rate,
                    prompts: suite.prompts.len(),
                    sealed_sha256: suite.sealed_sha256.clone(),
                })
            })
            .await
            .map_err(|_| "canary task failed")??;
            Ok(out)
        })
    }
}

/// Installs the sealed canary suite (exactly 128 prompts) for `model`; returns the sealed SHA-256.
///
/// Security: the model name is resolved strictly inside the models folder (CWE-22); a `sealed` hash that does not
/// match the prompts is refused (CWE-345).
pub fn install_canary(
    state: &Arc<RuntimeAppState>,
    model: &str,
    prompts: Vec<(String, String)>,
    baseline: f32,
    tolerance: f32,
    max_tokens: usize,
    sealed: Option<&str>,
) -> Result<String, String> {
    if prompts.len() != CANARY_PROMPTS
        || prompts
            .iter()
            .any(|(p, e)| p.is_empty() || p.len() > 4096 || e.len() > 4096)
    {
        return Err(format!(
            "the canary suite must hold exactly {CANARY_PROMPTS} prompts of 1..=4096 bytes"
        ));
    }
    if !(1..=256).contains(&max_tokens)
        || !tolerance.is_finite()
        || !(0.0..=1.0).contains(&tolerance)
    {
        return Err("max_tokens 1..=256, tolerance 0..=1".into());
    }
    crate::server::resolve_model_path(&state.models_dir, model)
        .map_err(|_| "canary model not found in the models folder")?;
    let suite = crate::fourth_mode_growth::CanarySuite::seal(prompts, baseline)
        .map_err(|_| "canary suite invalid")?;
    if let Some(h) = sealed {
        if !h.eq_ignore_ascii_case(&suite.sealed_sha256) {
            return Err("canary suite does not match its sealed hash".into());
        }
    }
    let sha = suite.sealed_sha256.clone();
    state
        .xiv_layer
        .engine
        .set_canary(Some(Arc::new(RuntimeCanary {
            state: Arc::downgrade(state),
            model: model.to_string(),
            suite,
            tolerance,
            max_tokens,
        })));
    Ok(sha)
}

#[derive(serde::Deserialize)]
struct SuiteFile {
    model: String,
    baseline_pass_rate: f32,
    #[serde(default)]
    tolerance: f32,
    #[serde(default = "default_tokens")]
    max_tokens: usize,
    sealed_sha256: Option<String>,
    prompts: Vec<SuiteItem>,
}

#[derive(serde::Deserialize)]
struct SuiteItem {
    prompt: String,
    expect: String,
}

fn default_tokens() -> usize {
    16
}

/// Wires the runtime into the layer: savepoint host always; canary suite from `NEXUS_XIV_CANARY_SUITE` when set.
pub fn install(state: &Arc<RuntimeAppState>) {
    state
        .xiv_layer
        .engine
        .set_savepoint_host(Arc::new(RuntimeSavepointHost {
            state: Arc::downgrade(state),
        }));
    if let Ok(path) = std::env::var("NEXUS_XIV_CANARY_SUITE") {
        let parsed = std::fs::metadata(&path)
            .ok()
            .filter(|m| m.is_file() && m.len() <= 4 * 1024 * 1024)
            .and_then(|_| std::fs::read(&path).ok())
            .and_then(|b| serde_json::from_slice::<SuiteFile>(&b).ok());
        let res = match parsed {
            Some(f) => install_canary(
                state,
                &f.model,
                f.prompts
                    .into_iter()
                    .map(|i| (i.prompt, i.expect))
                    .collect(),
                f.baseline_pass_rate,
                f.tolerance,
                f.max_tokens,
                f.sealed_sha256.as_deref(),
            )
            .map(|_| ()),
            None => Err("unreadable or not a canary suite file".into()),
        };
        if let Err(e) = res {
            eprintln!("xiv_engine: canary suite not installed: {e}");
        }
    }
}
