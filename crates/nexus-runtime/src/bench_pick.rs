//! File: crates/nexus-runtime/src/bench_pick.rs
//!
//! Security summary: CWE-345, CWE-636, CWE-59, CWE-400, CWE-770, CWE-20, CWE-200, NIST AC-3, SI-7, SI-10 (below).
//!
//! Purpose: `nexus-runtime serve` answers "which is the smallest model installed here that is good enough?"
//! (network benchmark scoring plan row NBS-47, section 8.9). It joins the rule of crate `nexus-bench`
//! (`host::local_score`) with the runtime's own models folder: the weight files are sorted by size, each is hashed to
//! its content id, and the first one whose own newest result on this computer meets the asked minimum is named.
//! A client (the desktop, a router, an agent) then uses that name in an ordinary request instead of a fixed model.
//!
//! Route: `GET /v1/nexus/bench/pick?benchmark=&min=[&min_items=&max_age_days=&confident=&hardware=]`
//! (management token).
//!
//! Inputs/outputs and trust boundaries:
//! - `--bench-pick-key` or `NEXUS_BENCH_PICK_KEY`: this computer's result-signing public key (64 hex).
//!   `--bench-pick-results` or `NEXUS_BENCH_PICK_RESULTS`: a folder of this computer's signed result records. Both come
//!   from the person who starts the runtime; without both the route answers 409 and reads nothing (off by default).
//! - Result files are untrusted until `HostResult::verify` passes. Query values are untrusted and range-checked.
//! - Output: model name, content id, size and the result that proved it; fixed reason codes for the others.
//!
//! Security controls:
//! - Integrity (CWE-345, NIST SI-7): only verified results signed by the configured key count; a model is identified
//!   by the hash of its bytes, never by its file name.
//! - Fail closed (CWE-636): no own result, an old one, too few items or a low score never gives a pick.
//! - Files (CWE-59): links and special files are skipped with lstat, in both folders.
//! - Resource limits (CWE-400, CWE-770): at most `MAX_RESULT_FILES` result files and `MAX_MODELS` models; hashing is
//!   streamed, remembered per file (size + change time), runs off the async threads and one request at a time;
//!   nothing is hashed when the key has no result for the benchmark at all.
//! - The route is on the management list (CWE-200): it shows what is installed and measured here.
//!
//! Dependencies: nexus-bench (rule and record checks), nexus-share (content id), nexus-pq-sign (policy), axum, tokio.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use nexus_bench::host::{local_score, HostResult, Met, MinScore};
use nexus_bench::registry::Registry;
use nexus_pq_sign::hybrid::Policy;

use crate::server::RuntimeAppState;

/// Most result files read from the results folder.
pub const MAX_RESULT_FILES: usize = 2_000;
/// Most weight files looked at in the models folder.
pub const MAX_MODELS: usize = 1_000;
/// Most remembered content ids.
const MAX_CACHE: usize = 4_096;

/// Who this computer is for the pick and where its results are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Lower-case 64-hex Ed25519 public key that signed this computer's results.
    pub key: String,
    /// Folder of signed result records.
    pub results: PathBuf,
}

/// Builds the settings from the two values (`None` = unset).
///
/// Returns `Ok(None)` when both are unset (the feature is off).
///
/// # Errors
/// `half_configured` when only one is set, `bad_key`, `bad_results_dir` (not absolute).
///
/// Security: a relative folder would depend on where the runtime was started (CWE-73), so it is refused.
pub fn settings_from(
    key: Option<String>,
    dir: Option<String>,
) -> Result<Option<Settings>, &'static str> {
    let (key, dir) = match (key.filter(|v| !v.is_empty()), dir.filter(|v| !v.is_empty())) {
        (None, None) => return Ok(None),
        (Some(k), Some(d)) => (k.to_ascii_lowercase(), PathBuf::from(d)),
        _ => return Err("half_configured"),
    };
    if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("bad_key");
    }
    if !dir.is_absolute() {
        return Err("bad_results_dir");
    }
    Ok(Some(Settings { key, results: dir }))
}

/// `--bench-pick-key` and `--bench-pick-results` of `nexus-runtime serve`.
static FROM_OPTIONS: OnceLock<(Option<String>, Option<String>)> = OnceLock::new();

/// Keeps the two settings from the command line; call it once, before the server starts.
///
/// They are not checked here: a wrong value must not stop the runtime, and [`handle_pick`] names it in its answer.
pub fn set_from_options(key: Option<String>, results: Option<String>) {
    let _ = FROM_OPTIONS.set((key, results));
}

/// Each setting from its option, else from its environment variable (`env`).
fn configured(
    options: Option<&(Option<String>, Option<String>)>,
    env: impl Fn(&str) -> Option<String>,
) -> Result<Option<Settings>, &'static str> {
    let (key, results) = options.cloned().unwrap_or_default();
    settings_from(
        key.or_else(|| env("NEXUS_BENCH_PICK_KEY")),
        results.or_else(|| env("NEXUS_BENCH_PICK_RESULTS")),
    )
}

/// Reads and verifies the result records directly in `dir`. Returns the valid ones and how many files were skipped.
///
/// Security: lstat first, so links, folders and oversized files are never opened (CWE-59, CWE-400); a file that
/// does not verify is counted, never used (CWE-345). Files are taken in name order, so the cap is stable.
pub fn load_results(dir: &Path, policy: Policy) -> (Vec<HostResult>, usize) {
    let mut files: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(d) => d.filter_map(|e| Some(e.ok()?.path())).collect(),
        Err(_) => return (Vec::new(), 0),
    };
    files.sort();
    let (mut out, mut skipped) = (Vec::new(), 0usize);
    for f in files.iter().take(MAX_RESULT_FILES) {
        let plain = std::fs::symlink_metadata(f)
            .is_ok_and(|m| m.is_file() && m.len() <= nexus_bench::record::MAX_RECORD as u64);
        match plain
            .then(|| std::fs::read(f).ok())
            .flatten()
            .and_then(|b| HostResult::verify(&b, policy).ok())
        {
            Some(r) => out.push(r),
            None => skipped += 1,
        }
    }
    (out, skipped + files.len().saturating_sub(MAX_RESULT_FILES))
}

/// One weight file or verified NXDB model folder in the models folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// File stem or NXDB folder name: the name the runtime serves it under.
    pub name: String,
    pub path: PathBuf,
    pub bytes: u64,
    check_len: u64,
    changed: Option<SystemTime>,
    nxdb: bool,
}

impl Installed {
    /// True while the file (or NXDB catalog `model.nxdbp`) still has the size and change time it was listed with.
    ///
    /// Security: lets a caller notice that the file or catalog it hashed was replaced before it was loaded (CWE-367). It is a
    /// check against ordinary changes (a finished download, an update); someone who can write to the folder and
    /// also set file times is not stopped by it.
    pub fn unchanged(&self) -> bool {
        if self.nxdb {
            return std::fs::symlink_metadata(&self.path).is_ok_and(|m| m.is_dir())
                && std::fs::symlink_metadata(self.path.join(nexus_nxdb::model::MODEL_FILE))
                    .is_ok_and(|m| {
                        m.is_file()
                            && m.len() == self.check_len
                            && m.modified().ok() == self.changed
                    });
        }
        std::fs::symlink_metadata(&self.path).is_ok_and(|m| {
            m.is_file() && m.len() == self.check_len && m.modified().ok() == self.changed
        })
    }
}

/// The single-file models and verified NXDB model folders directly in `models_dir`, smallest first (ties by name).
///
/// Security: plain files and real directories only (lstat, CWE-59); names must pass the runtime's own model-name check;
/// NXDB folders open only their `model.nxdbp` catalog (`Model::open`, CWE-345); at most `MAX_MODELS` (CWE-400).
pub fn installed(models_dir: &Path) -> Vec<Installed> {
    let Ok(dir) = std::fs::read_dir(models_dir) else {
        return Vec::new();
    };
    let mut out: Vec<Installed> = dir
        .filter_map(|e| {
            let path = e.ok()?.path();
            let m = std::fs::symlink_metadata(&path).ok()?;
            if m.is_dir() {
                let cat = path.join(nexus_nxdb::model::MODEL_FILE);
                let cm = std::fs::symlink_metadata(&cat).ok()?;
                if !cm.is_file() {
                    return None;
                }
                let name = path.file_name()?.to_str()?.to_string();
                crate::server::validate_model_name(&name).ok()?;
                let opened = nexus_nxdb::model::Model::open(&path).ok()?;
                return Some(Installed {
                    name,
                    path,
                    bytes: opened.schema.source.bytes,
                    check_len: cm.len(),
                    changed: cm.modified().ok(),
                    nxdb: true,
                });
            }
            if !m.is_file() {
                return None;
            }
            // The same list as `nexus-bench host pick`.
            if !nexus_bench::host::is_weight_file_name(&path) {
                return None;
            }
            let name = path.file_stem()?.to_str()?.to_string();
            crate::server::validate_model_name(&name).ok()?;
            Some(Installed {
                name,
                path,
                bytes: m.len(),
                check_len: m.len(),
                changed: m.modified().ok(),
                nxdb: false,
            })
        })
        .collect();
    out.sort_by(|a, b| (a.bytes, &a.name, &a.path).cmp(&(b.bytes, &b.name, &b.path)));
    out.truncate(MAX_MODELS);
    out
}

/// Remembered content ids, keyed by path and valid while size and change time stay the same.
#[derive(Debug, Default)]
pub struct CidCache(HashMap<PathBuf, (u64, Option<SystemTime>, String)>);

impl CidCache {
    /// The content id of `m` (`nexus-share cid` for flat files; verified catalog root CID for NXDB folders),
    /// hashing flat files when new or changed and never re-hashing NXDB layer partitions (NXDB-75).
    ///
    /// Returns the id and whether a flat weight file was hashed now.
    ///
    /// Security: the id is the hash/root of the bytes read here (CWE-345). A file changed without a new size or time
    /// would keep its old id until restart; the model loader still checks what it loads.
    fn cid(&mut self, m: &Installed) -> Option<(String, bool)> {
        if let Some((check_len, changed, cid)) = self.0.get(&m.path) {
            if *check_len == m.check_len && *changed == m.changed && changed.is_some() {
                return Some((cid.clone(), false));
            }
        }
        if m.nxdb {
            let opened = nexus_nxdb::model::Model::open(&m.path).ok()?;
            if opened.schema.source.bytes != m.bytes {
                return None;
            }
            let cid = nexus_bench::host::nxdb_root_cid(&opened.root).ok()?;
            if self.0.len() >= MAX_CACHE {
                self.0.clear();
            }
            self.0
                .insert(m.path.clone(), (m.check_len, m.changed, cid.clone()));
            return Some((cid, false));
        }
        let f = std::fs::File::open(&m.path).ok()?;
        let built = nexus_share::unixfs::add_file(
            std::io::BufReader::with_capacity(1 << 20, f),
            &mut nexus_share::unixfs::NullSink,
        )
        .ok()?;
        // SECURITY: a file that grew or shrank while it was read is not the file that was listed (CWE-367).
        if built.filesize != m.bytes {
            return None;
        }
        if self.0.len() >= MAX_CACHE {
            self.0.clear(); // bounded memory (CWE-770); the next calls hash again
        }
        let cid = built.cid.to_string();
        self.0
            .insert(m.path.clone(), (m.check_len, m.changed, cid.clone()));
        Some((cid, true))
    }
}

/// The answer of [`pick`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Name, content id, size and proof of the chosen model.
    pub pick: Option<(String, String, u64, Met)>,
    /// File of the chosen model, for a caller on this computer that loads it. Never sent to a client (CWE-200).
    pub path: Option<PathBuf>,
    /// Smaller models that did not pass, with the reason.
    pub refused: Vec<(String, &'static str)>,
    /// Files hashed in this call.
    pub hashed: usize,
}

/// Picks the smallest of `models` (already smallest first) whose own newest result meets `req`.
///
/// Models are hashed one by one and the search stops at the first that passes, so larger files are not read.
/// The pair is this computer's result key and, optionally, the only hardware text that counts.
///
/// # Errors
/// `unknown_benchmark`.
///
/// Security: fails closed (CWE-636); only results signed by `key` count (CWE-345); when `key` has no result for
/// the benchmark nothing is hashed at all (CWE-400).
pub fn pick(
    reg: &Registry,
    models: &[Installed],
    results: &[HostResult],
    (key, hardware): (&str, Option<&str>),
    req: &MinScore<'_>,
    now: i64,
    cache: &mut CidCache,
) -> Result<Outcome, &'static str> {
    reg.get(req.benchmark).ok_or("unknown_benchmark")?;
    let mut out = Outcome {
        pick: None,
        path: None,
        refused: Vec::new(),
        hashed: 0,
    };
    let any = results
        .iter()
        .any(|r| r.result.producer_key == key && r.result.record.benchmark == req.benchmark);
    for m in models {
        if !any {
            out.refused.push((m.name.clone(), "no_result"));
            continue;
        }
        let Some((cid, read)) = cache.cid(m) else {
            out.refused.push((m.name.clone(), "unreadable"));
            continue;
        };
        out.hashed += usize::from(read);
        match local_score(reg, results, key, &cid, hardware, req, now) {
            Ok(met) => {
                out.pick = Some((m.name.clone(), cid, m.bytes, met));
                out.path = Some(m.path.clone());
                break;
            }
            Err(why) => out.refused.push((m.name.clone(), why)),
        }
    }
    Ok(out)
}

/// Query of `GET /v1/nexus/bench/pick`; `nexus-runtime decide` fills the same fields from its `--next-*` options.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PickParams {
    /// Registry id, for example `gsm8k`.
    pub benchmark: String,
    /// Worst accepted value in the registry unit, inclusive (`0.75` = 75 %).
    pub min: f64,
    /// Smaller runs are refused. 1..10,000,000, default 100.
    pub min_items: Option<u32>,
    /// Older results are refused. 1..3650, default 30.
    pub max_age_days: Option<u32>,
    /// The lower end of the 95 % interval must reach `min`.
    pub confident: Option<bool>,
    /// Count only results measured on this hardware text.
    pub hardware: Option<String>,
}

impl PickParams {
    /// The rule for these values, after the range checks. The route and `nexus-runtime decide` both come through
    /// here, so they refuse the same values and share one set of defaults.
    ///
    /// # Errors
    /// `bad_args`: the minimum is not a number or beyond 1e9 either way, the item or day limit is out of range, or
    /// a text is empty or too long.
    ///
    /// Security: NaN, huge numbers and out-of-range limits must not become an open door (CWE-20).
    pub fn to_min(&self) -> Result<MinScore<'_>, &'static str> {
        let min_items = self.min_items.unwrap_or(100);
        let days = self.max_age_days.unwrap_or(30);
        if !self.min.is_finite()
            || self.min.abs() > 1e9
            || !(1..=10_000_000).contains(&min_items)
            || !(1..=3650).contains(&days)
            || self.benchmark.is_empty()
            || self.benchmark.len() > 64
            || self
                .hardware
                .as_ref()
                .is_some_and(|h| h.is_empty() || h.len() > 200)
        {
            return Err("bad_args");
        }
        Ok(MinScore {
            benchmark: &self.benchmark,
            limit_micro: (self.min * 1e6).round() as i64,
            min_items,
            max_age_secs: i64::from(days) * 86_400,
            confident: self.confident.unwrap_or(false),
            confirm: None,
        })
    }
}

/// The current time in whole seconds since 1970, for the age limit of results.
pub fn now_secs() -> i64 {
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    i64::try_from(since.map_or(0, |d| d.as_secs())).unwrap_or(i64::MAX)
}

fn err(code: StatusCode, e: &str) -> Response {
    (code, Json(json!({"ok": false, "error": e}))).into_response()
}

fn cache() -> &'static Arc<Mutex<CidCache>> {
    static C: OnceLock<Arc<Mutex<CidCache>>> = OnceLock::new();
    C.get_or_init(Default::default)
}

/// `GET /v1/nexus/bench/pick` (management token): the smallest installed model that meets a minimum score here.
///
/// Answers 409 when the two settings are not both set, 422 for a bad query, 200 with `pick` (or `null`) otherwise.
///
/// # Security
/// Query values are range-checked before any file is read (CWE-20); only fixed codes come back (CWE-209); the work
/// runs on a blocking thread and one pick at a time (the cache lock), so calls can't pile up hashing (CWE-400).
pub async fn handle_pick(
    State(state): State<Arc<RuntimeAppState>>,
    Query(p): Query<PickParams>,
) -> Response {
    let set = match configured(FROM_OPTIONS.get(), |name| std::env::var(name).ok()) {
        Ok(Some(s)) => s,
        Ok(None) => return err(StatusCode::CONFLICT, "not_configured"),
        Err(e) => return err(StatusCode::CONFLICT, e),
    };
    // SECURITY: refused before any file is read (CWE-20).
    if let Err(e) = p.to_min() {
        return err(StatusCode::UNPROCESSABLE_ENTITY, e);
    }
    let models_dir = state.models_dir.clone();
    let cache = cache().clone();
    let now = now_secs();
    let work = tokio::task::spawn_blocking(move || {
        let req = p.to_min()?;
        let reg = Registry::builtin();
        let (results, skipped) = load_results(&set.results, Policy::from_env());
        let models = installed(&models_dir);
        let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
        pick(
            &reg,
            &models,
            &results,
            (&set.key, p.hardware.as_deref()),
            &req,
            now,
            &mut cache,
        )
        .map(|o| (o, skipped, models.len(), p.benchmark.clone()))
    })
    .await;
    match work {
        Ok(Ok((o, skipped, models, benchmark))) => {
            let refused: Vec<_> = o
                .refused
                .iter()
                .map(|(n, why)| json!({"name": n, "reason": why}))
                .collect();
            let pick = o.pick.map(|(name, cid, bytes, met)| {
                json!({"name": name, "model_cid": cid, "bytes": bytes, "met": met})
            });
            Json(
                json!({"ok": true, "benchmark": benchmark, "pick": pick, "refused": refused,
                "models": models, "hashed": o.hashed, "skipped_files": skipped}),
            )
            .into_response()
        }
        Ok(Err(e)) => err(StatusCode::UNPROCESSABLE_ENTITY, e),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "join_failed"),
    }
}

// `pub(crate)`: the tests of `decide_escalate` use the same made-up models and signed results.
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use nexus_bench::record::{ResultRecord, RunConfig, RESULT_FORMAT};
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }
    pub(crate) fn hexkey(seed: u8) -> String {
        key(seed)
            .public_key()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
    pub(crate) fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-bench-pick-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("models")).unwrap();
        std::fs::create_dir_all(d.join("rec")).unwrap();
        d
    }
    pub(crate) fn model(d: &Path, name: &str, bytes: usize, fill: u8) -> String {
        let p = d.join("models").join(name);
        std::fs::write(&p, vec![fill; bytes]).unwrap();
        nexus_share::unixfs::add_file(&vec![fill; bytes][..], &mut nexus_share::unixfs::NullSink)
            .unwrap()
            .cid
            .to_string()
    }
    /// Writes a signed 100-item gsm8k result of key `seed` for `cid` with `ok` right answers.
    pub(crate) fn result(d: &Path, file: &str, seed: u8, cid: &str, ok: usize, at: &str) {
        let mut r = ResultRecord {
            format: RESULT_FORMAT.into(),
            model_cid: cid.into(),
            model_name: "m".into(),
            benchmark: "gsm8k".into(),
            benchmark_version: "1".into(),
            data_sha256: "a".repeat(64),
            config: RunConfig {
                shots: 0,
                chain_of_thought: true,
                tools: false,
                thinking: "off".into(),
                temperature_milli: 0,
                seed: 1,
                harness: "h".into(),
                harness_version: "1".into(),
            },
            value_micro: ok as i64 * 10_000,
            ci_low_micro: None,
            ci_high_micro: None,
            n_items: 100,
            item_scores_micro: (0..100)
                .map(|i| if i < ok { 1_000_000 } else { 0 })
                .collect(),
            hardware: "cpu".into(),
            created_at: at.into(),
            usage: None,
            sig: None,
        };
        std::fs::write(d.join("rec").join(file), r.sign(&key(seed), None).unwrap()).unwrap();
    }
    fn req(limit: i64) -> MinScore<'static> {
        MinScore {
            benchmark: "gsm8k",
            limit_micro: limit,
            min_items: 100,
            max_age_secs: 7 * 86_400,
            confident: false,
            confirm: None,
        }
    }
    pub(crate) const AT: &str = "2026-12-21T00:00:00Z";
    pub(crate) const NOW: i64 = 1_797_940_800; // 2026-12-22T12:00:00Z

    #[test]
    fn settings_are_all_or_nothing() {
        let dir_x = std::env::temp_dir().join("nexus-bench-pick-x");
        let dir_x_str = dir_x.to_string_lossy().into_owned();
        assert_eq!(settings_from(None, None), Ok(None));
        assert_eq!(settings_from(Some(String::new()), None), Ok(None));
        assert_eq!(settings_from(Some(hexkey(1)), None), Err("half_configured"));
        assert_eq!(
            settings_from(None, Some(dir_x_str.clone())),
            Err("half_configured")
        );
        assert_eq!(
            settings_from(Some("zz".into()), Some(dir_x_str.clone())),
            Err("bad_key")
        );
        assert_eq!(
            settings_from(Some(hexkey(1)), Some("rel".into())),
            Err("bad_results_dir")
        );
        let s = settings_from(Some(hexkey(1).to_uppercase()), Some(dir_x_str))
            .unwrap()
            .unwrap();
        assert_eq!(s.key, hexkey(1));
    }

    /// NEXUS Desktop starts the runtime without the variables, so the options must be enough on their own.
    #[test]
    fn options_win_over_the_variables() {
        let from_env = std::env::temp_dir().join("nexus-bench-pick-from-env");
        let from_env_str = from_env.to_string_lossy().into_owned();
        let from_option = std::env::temp_dir().join("nexus-bench-pick-from-option");
        let from_option_str = from_option.to_string_lossy().into_owned();
        let env = |name: &str| match name {
            "NEXUS_BENCH_PICK_KEY" => Some(hexkey(1)),
            _ => Some(from_env_str.clone()),
        };
        let none = |_: &str| None;
        assert_eq!(configured(None, none), Ok(None));
        let s = configured(None, env).unwrap().unwrap();
        assert_eq!((s.key, s.results), (hexkey(1), from_env.clone()));
        let options = (Some(hexkey(2)), Some(from_option_str));
        for s in [
            configured(Some(&options), none),
            configured(Some(&options), env),
        ] {
            let s = s.unwrap().unwrap();
            assert_eq!((s.key, s.results), (hexkey(2), from_option.clone()));
        }
        // One option next to the other variable, and a wrong option, which must not fall back to the variable.
        let key_only = (Some(hexkey(2)), None);
        let s = configured(Some(&key_only), env).unwrap().unwrap();
        assert_eq!(s.results, from_env);
        let bad = (Some("zz".to_string()), None);
        assert_eq!(configured(Some(&bad), env), Err("bad_key"));
    }

    #[test]
    fn asked_values_are_range_checked() {
        let ok = PickParams {
            benchmark: "gsm8k".into(),
            min: 0.75,
            min_items: None,
            max_age_days: None,
            confident: None,
            hardware: None,
        };
        let m = ok.to_min().unwrap();
        assert_eq!(
            (m.limit_micro, m.min_items, m.max_age_secs, m.confident),
            (750_000, 100, 30 * 86_400, false)
        );
        assert!(m.confirm.is_none());
        // SECURITY: each of these must be refused, not turned into a limit everyone passes (CWE-20).
        let with = |f: &dyn Fn(&mut PickParams)| {
            let mut p = ok.clone();
            f(&mut p);
            p.to_min().err()
        };
        let bad: [&dyn Fn(&mut PickParams); 11] = [
            &|p| p.min = f64::NAN,
            &|p| p.min = f64::NEG_INFINITY,
            &|p| p.min = 1.1e9,
            &|p| p.min_items = Some(0),
            &|p| p.min_items = Some(10_000_001),
            &|p| p.max_age_days = Some(0),
            &|p| p.max_age_days = Some(3_651),
            &|p| p.benchmark.clear(),
            &|p| p.benchmark = "b".repeat(65),
            &|p| p.hardware = Some(String::new()),
            &|p| p.hardware = Some("h".repeat(201)),
        ];
        for (i, f) in bad.iter().enumerate() {
            assert_eq!(with(f), Some("bad_args"), "case {i}");
        }
    }

    #[test]
    fn smallest_passing_model_is_picked_and_larger_files_are_not_read() {
        let d = scratch("pick");
        let small = model(&d, "small.gguf", 1_000, 1);
        let middle = model(&d, "middle.gguf", 300 * 1024, 2); // more than one 256 KiB chunk
        let large = model(&d, "large.safetensors", 600 * 1024, 3);
        std::fs::write(d.join("models/notes.txt"), "x").unwrap();
        std::fs::create_dir(d.join("models/folder.gguf")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            d.join("models/large.safetensors"),
            d.join("models/link.gguf"),
        )
        .unwrap();
        result(&d, "s.json", 1, &small, 40, AT);
        result(&d, "m.json", 1, &middle, 70, AT);
        result(&d, "l.json", 1, &large, 90, AT);
        result(&d, "other.json", 2, &small, 99, AT); // another computer's better run
        std::fs::write(d.join("rec/junk.json"), "{}").unwrap();
        let (results, skipped) = load_results(&d.join("rec"), Policy::default());
        assert_eq!((results.len(), skipped), (4, 1));
        let models = installed(&d.join("models"));
        let names: Vec<&str> = models.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["small", "middle", "large"]); // link, folder and notes are not models
                                                         // The same files as `nexus-bench host pick` takes, by its own rule.
        assert!(models
            .iter()
            .all(|m| nexus_bench::host::is_weight_file_name(&m.path)));
        let reg = Registry::builtin();
        let mut cache = CidCache::default();
        let go = |limit: i64, key: &str, cache: &mut CidCache| {
            pick(
                &reg,
                &models,
                &results,
                (key, None),
                &req(limit),
                NOW,
                cache,
            )
            .unwrap()
        };
        let o = go(650_000, &hexkey(1), &mut cache);
        let (name, cid, bytes, met) = o.pick.clone().unwrap();
        assert_eq!(
            (name.as_str(), cid, bytes, met.value_micro),
            ("middle", middle, 300 * 1024, 700_000)
        );
        assert_eq!(o.refused, vec![("small".to_string(), "below_minimum")]);
        assert_eq!(o.hashed, 2); // SECURITY: the search stopped; the large file was not read (CWE-400)
        assert_eq!(o.path, Some(d.join("models/middle.gguf")));
        let o = go(900_000, &hexkey(1), &mut cache);
        assert_eq!((o.pick.unwrap().0.as_str(), o.hashed), ("large", 1)); // the two others came from the cache
        let o = go(950_000, &hexkey(1), &mut cache);
        assert!(o.pick.is_none() && o.path.is_none() && o.refused.len() == 3 && o.hashed == 0);
        // SECURITY: each computer believes only its own key (CWE-345).
        assert_eq!(go(950_000, &hexkey(2), &mut cache).pick.unwrap().0, "small");
        // A key with no result for the benchmark: nothing is hashed.
        let mut fresh = CidCache::default();
        let o = go(1, &hexkey(9), &mut fresh);
        assert!(o.pick.is_none() && o.hashed == 0 && o.refused.iter().all(|r| r.1 == "no_result"));
        // A changed file gets a new id and loses its old score.
        assert!(models.iter().all(Installed::unchanged));
        std::fs::write(d.join("models/middle.gguf"), vec![7u8; 300 * 1024 + 1]).unwrap();
        assert!(!models[1].unchanged());
        let models2 = installed(&d.join("models"));
        let o = pick(
            &reg,
            &models2,
            &results,
            (&hexkey(1), None),
            &req(650_000),
            NOW,
            &mut cache,
        )
        .unwrap();
        assert_eq!(o.pick.unwrap().0, "large");
        assert!(o.refused.contains(&("middle".to_string(), "no_result")));
        let mut unknown = req(1);
        unknown.benchmark = "no-such-benchmark";
        assert_eq!(
            pick(
                &reg,
                &models2,
                &results,
                (&hexkey(1), None),
                &unknown,
                NOW,
                &mut cache
            )
            .err(),
            Some("unknown_benchmark")
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
