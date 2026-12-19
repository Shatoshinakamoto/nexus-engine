//! @security NIST SP 800-53 PT-2 / PT-4 / AC-3 / SI-10, CWE-200, CWE-359, CWE-20, CWE-400, CWE-22.
//! File: crates/nexus-runtime/src/diagnostics_public.rs
//!
//! Purpose: DIAG-6, decentralized public diagnostics (owner direction 2026-12-07,
//! docs/roadmap/DIAGNOSTICS-UPLOAD-DESIGN.md). Diagnostics stay on each person's own computer (DIAG-1 local log).
//! When the person turns the swarm switch `share_diag` on, this module builds a small, heavily redacted SUMMARY of
//! that log and shares it on the NEXUS swarm's one public diagnostics topic, where ANYONE running NEXUS can read it
//! (the owner, the person themselves, any open-source contributor). Nothing is sent to a central server. The same
//! module holds the strict validator the collector (`nexus-runtime diag-collect`) runs on every report it receives.
//!
//! Inputs: the local diagnostics log (numbers + model pseudonyms), coarse facts about this computer (OS family, CPU
//! architecture, CPU thread and RAM buckets), the last slice run's numbers. Reports received from strangers (collector
//! side) are untrusted bytes.
//! Outputs: a `nexus-public-diag/1` JSON report (at most 16 KiB here, 64 KiB swarm cap); the collector's files.
//!
//! What a public report NEVER contains (allow-list, not deny-list: only the fields of [`PublicReport`] exist):
//! prompts, outputs, model names or name hashes (models are per-report labels `m1`..`m16`), file names, paths, user
//! or host names, IP addresses, serial numbers, exact RAM or CPU model, exact timestamps (UTC day only), exact run
//! counts (buckets), the node's swarm id (never written into the report; the transport still shows it to the peer
//! that reads it, see the design's limitations).
//!
//! Security controls:
//!  - Off by default (CISA Secure by Design, NIST PT-4): needs the swarm consent AND `share_diag` AND the local log
//!    switch; turning `share_diag` off withdraws the shared report at the next tick (60 s) without restarting.
//!  - Redaction by construction (CWE-359 / CWE-200): the report is built from the typed log only; every number is
//!    rounded to 2 significant figures or bucketed; each publish gets a fresh random `report_id` (CSPRNG via
//!    `getrandom`), so reports are not linkable to each other by id.
//!  - Fail closed (CWE-20): the publisher re-validates its own report with [`validate`] before sharing; anything that
//!    does not pass is not shared.
//!  - Untrusted input (collector): size cap first, then a `deny_unknown_fields` typed parse, then allow-lists on
//!    every string and ranges on every number ([`validate`]); reports are never executed or opened, only re-serialized
//!    from the typed value; files are named by SHA-256 (CWE-22, CWE-73); hard caps on files, bytes, per-node files and
//!    time (CWE-400, CWE-770).
//!
//! Dependencies: serde / serde_json (typed parse), sha2 (file names), getrandom (report id), hex; nexus-swarm (topic);
//! all already used by this crate.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::diagnostics_store::DiagRecord;
use crate::server::RuntimeAppState;

/// Report schema name and version.
pub const SCHEMA: &str = "nexus-public-diag/1";
/// Largest report this runtime builds or accepts (the swarm cap is 64 KiB; reports are about 1-3 KiB).
pub const MAX_REPORT_BYTES: usize = 16 << 10;
/// Most models (labels) in one report.
pub const MAX_MODELS: usize = 16;
/// Fewest local runs (per model and in total) before anything is shared: a handful of runs says little and is
/// easier to tie to one session.
pub const MIN_RUNS: usize = 5;
/// How often the publisher looks at the switches.
const TICK: Duration = Duration::from_secs(60);
/// A new report (new id) at most this often, even when the numbers change.
const REPUBLISH_EVERY: Duration = Duration::from_secs(6 * 3600);

/// Run-count buckets (exact counts are not shared).
const COUNT_BUCKETS: [&str; 6] = ["5-9", "10-49", "50-99", "100-499", "500-999", "1000+"];
/// CPU thread buckets.
const THREAD_BUCKETS: [&str; 6] = ["1-4", "5-8", "9-16", "17-32", "33-64", "65+"];
/// RAM buckets, GiB.
const RAM_BUCKETS: [&str; 8] = [
    "<8", "8-16", "16-32", "32-64", "64-128", "128-256", "256-512", "512+",
];
const OSES: [&str; 4] = ["linux", "windows", "macos", "other"];
const ARCHES: [&str; 3] = ["x86_64", "aarch64", "other"];
const DRIVES: [&str; 3] = ["solid_state", "rotational", "unknown"];

/// p10 / p50 / p90 of one number, 2 significant figures.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spread {
    pub p10: f64,
    pub p50: f64,
    pub p90: f64,
}

/// Share of runs per finish reason, rounded to 0.05.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finish {
    pub stop: f64,
    pub length: f64,
    pub cancelled: f64,
    pub other: f64,
}

/// One model's numbers. The model is a label local to this report (`m1`..), never its name or a hash of it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelStats {
    pub label: String,
    /// Run-count bucket.
    pub runs: String,
    pub tokens_per_sec: Spread,
    pub ttft_ms: Spread,
    pub generated_tokens_p50: f64,
    pub prompt_tokens_p50: f64,
    /// Share of parameters active per token (MoE), p50.
    pub active_param_ratio_p50: f64,
    /// KV cache at the end of a run, MiB, p50 (a hint of model and context size).
    pub kv_cache_mib_p50: f64,
    pub finish: Finish,
}

/// The last slice run's numbers (drive-safety evidence, DRV-16).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SliceLoad {
    pub workers: u32,
    pub sweeps: u32,
    pub wrong_reads: u32,
    pub one_off_wrong_reads: u32,
    pub read_gib_per_s: f64,
    pub drive: String,
}

/// A public diagnostics report: every field that can ever be shared. Adding a field is a reviewed change to this
/// struct, the validator and the design's field table (allow-list).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicReport {
    pub schema: String,
    /// 32 lowercase hex, random per publish.
    pub report_id: String,
    /// UTC day the report was built, `YYYY-MM-DD`.
    pub day: String,
    pub nexus_version: String,
    pub os: String,
    pub arch: String,
    pub cpu_threads: String,
    pub ram_gib: String,
    /// Run-count bucket over all models.
    pub runs: String,
    pub models: Vec<ModelStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice_load: Option<SliceLoad>,
}

/// Coarse facts about this computer.
#[derive(Debug, Clone)]
pub struct Machine {
    pub os: &'static str,
    pub arch: &'static str,
    pub cpu_threads: usize,
    pub ram_bytes: u64,
}

impl Machine {
    /// This computer, read from the standard library and the runtime's memory sampler (no device ids).
    pub fn here() -> Self {
        Self {
            os: match std::env::consts::OS {
                "linux" => "linux",
                "windows" => "windows",
                "macos" => "macos",
                _ => "other",
            },
            arch: match std::env::consts::ARCH {
                "x86_64" => "x86_64",
                "aarch64" => "aarch64",
                _ => "other",
            },
            cpu_threads: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
            ram_bytes: nexus_ollama::big_model::mem_sample().total_phys,
        }
    }
}

/// Rounds to 2 significant figures (0 for non-finite or negative input).
pub fn round2(v: f64) -> f64 {
    if !v.is_finite() || v <= 0.0 {
        return 0.0;
    }
    let mag = 10f64.powi(v.log10().floor() as i32 - 1);
    (v / mag).round() * mag
}

fn count_bucket(n: usize) -> &'static str {
    match n {
        0..=9 => COUNT_BUCKETS[0],
        10..=49 => COUNT_BUCKETS[1],
        50..=99 => COUNT_BUCKETS[2],
        100..=499 => COUNT_BUCKETS[3],
        500..=999 => COUNT_BUCKETS[4],
        _ => COUNT_BUCKETS[5],
    }
}

fn thread_bucket(n: usize) -> &'static str {
    match n {
        0..=4 => THREAD_BUCKETS[0],
        5..=8 => THREAD_BUCKETS[1],
        9..=16 => THREAD_BUCKETS[2],
        17..=32 => THREAD_BUCKETS[3],
        33..=64 => THREAD_BUCKETS[4],
        _ => THREAD_BUCKETS[5],
    }
}

fn ram_bucket(bytes: u64) -> &'static str {
    let gib = bytes >> 30;
    match gib {
        0..=7 => RAM_BUCKETS[0],
        8..=15 => RAM_BUCKETS[1],
        16..=31 => RAM_BUCKETS[2],
        32..=63 => RAM_BUCKETS[3],
        64..=127 => RAM_BUCKETS[4],
        128..=255 => RAM_BUCKETS[5],
        256..=511 => RAM_BUCKETS[6],
        _ => RAM_BUCKETS[7],
    }
}

/// Nearest-rank percentile of sorted values.
fn pct(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let i = ((p * (sorted.len() - 1) as f64).round() as usize).min(sorted.len() - 1);
    sorted[i]
}

fn spread(mut v: Vec<f64>) -> Spread {
    v.sort_by(|a, b| a.total_cmp(b));
    Spread {
        p10: round2(pct(&v, 0.1)),
        p50: round2(pct(&v, 0.5)),
        p90: round2(pct(&v, 0.9)),
    }
}

fn p50(v: Vec<f64>) -> f64 {
    spread(v).p50
}

fn share(n: usize, of: usize) -> f64 {
    if of == 0 {
        return 0.0;
    }
    ((n as f64 / of as f64) * 20.0).round() / 20.0
}

/// UTC `YYYY-MM-DD` of Unix seconds (civil-from-days, H. Hinnant's algorithm; no time zone or locale involved).
pub fn utc_day(secs: u64) -> String {
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// A fresh random report id (16 bytes from the OS CSPRNG, hex).
fn fresh_id() -> Option<String> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).ok()?;
    Some(hex::encode(b))
}

/// Builds the public report from local records. `None` when there is too little to share (fewer than
/// [`MIN_RUNS`] runs) or no random id could be drawn (fail closed).
///
/// # Security
/// Only the fields of [`PublicReport`] exist; model pseudonyms are replaced by labels ordered by run count, so not
/// even the hash of a model name leaves the computer (CWE-359).
pub fn build(
    records: &[DiagRecord],
    now_secs: u64,
    m: &Machine,
    slice: Option<&crate::storage_reports::SliceRunFacts>,
) -> Option<PublicReport> {
    let mut by_model: BTreeMap<&str, Vec<&DiagRecord>> = BTreeMap::new();
    for r in records {
        by_model.entry(r.model.as_str()).or_default().push(r);
    }
    let mut groups: Vec<Vec<&DiagRecord>> = by_model
        .into_values()
        .filter(|g| g.len() >= MIN_RUNS)
        .collect();
    // Most-used first; the label order then says nothing about the names.
    groups.sort_by_key(|a| std::cmp::Reverse(a.len()));
    groups.truncate(MAX_MODELS);
    let total: usize = groups.iter().map(Vec::len).sum();
    if total < MIN_RUNS {
        return None;
    }
    let models = groups
        .iter()
        .enumerate()
        .map(|(i, g)| {
            let f = |k: &str| g.iter().filter(|r| r.finish == k).count();
            ModelStats {
                label: format!("m{}", i + 1),
                runs: count_bucket(g.len()).into(),
                tokens_per_sec: spread(g.iter().map(|r| r.tokens_per_sec).collect()),
                ttft_ms: spread(g.iter().map(|r| r.ttft_ms).collect()),
                generated_tokens_p50: p50(g.iter().map(|r| r.generated_tokens as f64).collect()),
                prompt_tokens_p50: p50(g.iter().map(|r| r.prompt_tokens as f64).collect()),
                active_param_ratio_p50: p50(g
                    .iter()
                    .map(|r| r.active_param_ratio.min(1.0))
                    .collect()),
                kv_cache_mib_p50: p50(g
                    .iter()
                    .map(|r| r.kv_cache_bytes as f64 / (1u64 << 20) as f64)
                    .collect()),
                finish: Finish {
                    stop: share(f("stop"), g.len()),
                    length: share(f("length"), g.len()),
                    cancelled: share(f("cancelled"), g.len()),
                    other: share(f("other"), g.len()),
                },
            }
        })
        .collect();
    let slice_load = slice.map(|s| SliceLoad {
        workers: s.workers.min(1024) as u32,
        sweeps: s.sweeps.min(1024) as u32,
        wrong_reads: s.wrong_reads.min(100_000) as u32,
        one_off_wrong_reads: s.one_off_wrong_reads.min(100_000) as u32,
        read_gib_per_s: round2(s.read_gib_per_s),
        drive: s.drive.into(),
    });
    Some(PublicReport {
        schema: SCHEMA.into(),
        report_id: fresh_id()?,
        day: utc_day(now_secs),
        nexus_version: env!("CARGO_PKG_VERSION").into(),
        os: m.os.into(),
        arch: m.arch.into(),
        cpu_threads: thread_bucket(m.cpu_threads).into(),
        ram_gib: ram_bucket(m.ram_bytes).into(),
        runs: count_bucket(total).into(),
        models,
        slice_load,
    })
}

/// Why a report was refused (fixed codes; the collector counts them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    TooLarge,
    NotJson,
    Schema,
    Field(&'static str),
}

impl Invalid {
    /// A fixed code.
    pub fn code(self) -> &'static str {
        match self {
            Invalid::TooLarge => "too_large",
            Invalid::NotJson => "not_json",
            Invalid::Schema => "schema",
            Invalid::Field(f) => f,
        }
    }
}

fn one_of(v: &str, set: &[&str], field: &'static str) -> Result<(), Invalid> {
    if set.contains(&v) {
        Ok(())
    } else {
        Err(Invalid::Field(field))
    }
}

fn num(v: f64, max: f64, field: &'static str) -> Result<(), Invalid> {
    if v.is_finite() && (0.0..=max).contains(&v) {
        Ok(())
    } else {
        Err(Invalid::Field(field))
    }
}

fn check(r: &PublicReport) -> Result<(), Invalid> {
    if r.schema != SCHEMA {
        return Err(Invalid::Schema);
    }
    if r.report_id.len() != 32
        || !r
            .report_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Invalid::Field("report_id"));
    }
    let d = r.day.as_bytes();
    let day_ok = d.len() == 10
        && d[4] == b'-'
        && d[7] == b'-'
        && d.iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit());
    if !day_ok {
        return Err(Invalid::Field("day"));
    }
    // SECURITY: free text is limited to a short version string of safe characters (CWE-116, log/markup injection).
    if r.nexus_version.is_empty()
        || r.nexus_version.len() > 32
        || !r
            .nexus_version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    {
        return Err(Invalid::Field("nexus_version"));
    }
    one_of(&r.os, &OSES, "os")?;
    one_of(&r.arch, &ARCHES, "arch")?;
    one_of(&r.cpu_threads, &THREAD_BUCKETS, "cpu_threads")?;
    one_of(&r.ram_gib, &RAM_BUCKETS, "ram_gib")?;
    one_of(&r.runs, &COUNT_BUCKETS, "runs")?;
    if r.models.is_empty() || r.models.len() > MAX_MODELS {
        return Err(Invalid::Field("models"));
    }
    for (i, m) in r.models.iter().enumerate() {
        if m.label != format!("m{}", i + 1) {
            return Err(Invalid::Field("label"));
        }
        one_of(&m.runs, &COUNT_BUCKETS, "model_runs")?;
        for s in [&m.tokens_per_sec, &m.ttft_ms] {
            for v in [s.p10, s.p50, s.p90] {
                num(v, 1e7, "spread")?;
            }
            if !(s.p10 <= s.p50 && s.p50 <= s.p90) {
                return Err(Invalid::Field("spread"));
            }
        }
        num(m.generated_tokens_p50, 1e7, "generated_tokens_p50")?;
        num(m.prompt_tokens_p50, 1e8, "prompt_tokens_p50")?;
        num(m.active_param_ratio_p50, 1.0, "active_param_ratio_p50")?;
        num(m.kv_cache_mib_p50, 1e8, "kv_cache_mib_p50")?;
        for v in [
            m.finish.stop,
            m.finish.length,
            m.finish.cancelled,
            m.finish.other,
        ] {
            num(v, 1.0, "finish")?;
        }
    }
    if let Some(s) = &r.slice_load {
        one_of(&s.drive, &DRIVES, "drive")?;
        num(s.read_gib_per_s, 1e4, "read_gib_per_s")?;
        if s.workers == 0
            || s.workers > 1024
            || s.sweeps > 1024
            || s.one_off_wrong_reads > s.wrong_reads
            || s.wrong_reads > 100_000
        {
            return Err(Invalid::Field("slice_load"));
        }
    }
    Ok(())
}

/// Parses and checks a report from untrusted bytes (collector side; the publisher runs it on its own report too).
///
/// # Errors
/// [`Invalid`] for anything outside the schema: too large, not JSON, unknown or missing fields, a string outside its
/// allow-list, a number out of range.
///
/// # Security
/// Size first, then a typed `deny_unknown_fields` parse (no free-form values survive), then allow-lists (CWE-20).
pub fn validate(bytes: &[u8]) -> Result<PublicReport, Invalid> {
    if bytes.len() > MAX_REPORT_BYTES {
        return Err(Invalid::TooLarge);
    }
    let r: PublicReport = serde_json::from_slice(bytes).map_err(|_| Invalid::NotJson)?;
    check(&r)?;
    Ok(r)
}

/// The report as it would be shared now, for the person to read before and while sharing (GET diagnostics route).
pub fn preview(state: &RuntimeAppState) -> Option<PublicReport> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let last = crate::storage_reports::last_slice_run();
    build(
        &state.diagnostics.records(),
        now,
        &Machine::here(),
        last.as_ref(),
    )
}

/// Whether `share_diag` is on in the saved swarm settings (with consent and the swarm on).
fn share_switch_on() -> bool {
    crate::swarm_api::default_settings_path()
        .and_then(|p| nexus_swarm::settings::load(&p).ok())
        .is_some_and(|s| s.switches(false).share_diag)
}

/// Status for the Diagnostics page.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ShareStatus {
    /// `share_diag` is on in the swarm settings.
    pub switch_on: bool,
    /// A report is being shared right now.
    pub sharing: bool,
    /// UTC day of the report being shared.
    pub shared_day: Option<String>,
    /// Why nothing is shared (fixed code) while the switch is on.
    pub note: Option<&'static str>,
}

static STATUS: std::sync::Mutex<Option<ShareStatus>> = std::sync::Mutex::new(None);

/// The publisher's last status.
pub fn status() -> ShareStatus {
    STATUS
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_default()
}

fn set_status(s: ShareStatus) {
    if let Ok(mut g) = STATUS.lock() {
        *g = Some(s);
    }
}

/// One publisher step: shares, refreshes or withdraws the report. Returns the new "published at" instant.
async fn tick(
    state: &Arc<RuntimeAppState>,
    published: Option<std::time::Instant>,
    last_body: &mut Option<String>,
) -> Option<std::time::Instant> {
    let switch_on = tokio::task::spawn_blocking(share_switch_on)
        .await
        .unwrap_or(false);
    let log_on = state
        .safeguards
        .read()
        .await
        .is_enabled(crate::diagnostics_store::SWITCH_ID);
    let withdraw = |note: Option<&'static str>| {
        crate::swarm_node::with_manager(|m| m.withdraw_diagnostics());
        set_status(ShareStatus {
            switch_on,
            sharing: false,
            shared_day: None,
            note,
        });
    };
    if !switch_on {
        // SECURITY: off means off at once, without waiting for a swarm restart (NIST PT-4).
        withdraw(None);
        *last_body = None;
        return None;
    }
    if !log_on {
        withdraw(Some("local_log_off"));
        *last_body = None;
        return None;
    }
    let Some(report) = preview(state) else {
        withdraw(Some("too_few_runs"));
        *last_body = None;
        return None;
    };
    // The numbers without the id: republish only when they changed and the last report is old enough.
    let mut same = report.clone();
    same.report_id.clear();
    let body = serde_json::to_string(&same).unwrap_or_default();
    let fresh_enough = published.is_some_and(|t| t.elapsed() < REPUBLISH_EVERY);
    if fresh_enough || last_body.as_deref() == Some(body.as_str()) && published.is_some() {
        return published;
    }
    let Ok(bytes) = serde_json::to_vec(&report) else {
        return published;
    };
    // SECURITY: fail closed: our own report must pass the same validator strangers' reports do (CWE-20).
    if validate(&bytes).is_err() {
        withdraw(Some("self_check_failed"));
        return None;
    }
    // SECURITY: the one wire-side secret check for outbound text (p2p porting plan C2, CWE-798); the report is
    // typed and should never hold one, so a hit means a bug upstream: share nothing.
    if crate::mesh_egress::guard_bytes(crate::mesh_egress::EgressPath::PublicDiagnostics, &bytes)
        .is_err()
    {
        withdraw(Some("self_check_failed"));
        return None;
    }
    match crate::swarm_node::with_manager(|m| m.publish_diagnostics(bytes)) {
        Some(Ok(_)) => {
            set_status(ShareStatus {
                switch_on,
                sharing: true,
                shared_day: Some(report.day.clone()),
                note: None,
            });
            *last_body = Some(body);
            Some(std::time::Instant::now())
        }
        // The running swarm started before the switch was turned on: it restarts at the next settings change.
        Some(Err(_)) => {
            set_status(ShareStatus {
                switch_on,
                sharing: false,
                shared_day: None,
                note: Some("swarm_restart_needed"),
            });
            None
        }
        None => {
            set_status(ShareStatus {
                switch_on,
                sharing: false,
                shared_day: None,
                note: Some("swarm_not_running"),
            });
            None
        }
    }
}

/// The publisher loop, started with the server.
pub async fn run_loop(state: Arc<RuntimeAppState>) {
    let mut published = None;
    let mut last_body = None;
    loop {
        published = tick(&state, published, &mut last_body).await;
        tokio::time::sleep(TICK).await;
    }
}

// ----------------------------------------------------------------------------------------------------------------
// Collector (the owner's "simple script", built in: `nexus-runtime diag-collect`).
// ----------------------------------------------------------------------------------------------------------------

/// Hard caps for one collection. Defaults are safe; each can be lowered and raised only up to its ceiling.
#[derive(Debug, Clone, PartialEq)]
pub struct CollectCaps {
    /// Most report files written (default 1,000, ceiling 100,000).
    pub max_files: usize,
    /// Most bytes written in report files (default 64 MiB, ceiling 1 GiB).
    pub max_bytes: u64,
    /// Most reports kept from one node (default 4, ceiling 64).
    pub max_per_node: usize,
    /// How long to collect (default 120 s, ceiling 3,600 s).
    pub seconds: u64,
}

impl Default for CollectCaps {
    fn default() -> Self {
        Self {
            max_files: 1000,
            max_bytes: 64 << 20,
            max_per_node: 4,
            seconds: 120,
        }
    }
}

impl CollectCaps {
    /// Checks the caps against their ceilings.
    ///
    /// # Errors
    /// A fixed text naming the cap that is zero or above its ceiling.
    pub fn checked(self) -> Result<Self, String> {
        if self.max_files == 0 || self.max_files > 100_000 {
            return Err("--max-files must be 1..=100000".into());
        }
        if self.max_bytes == 0 || self.max_bytes > 1 << 30 {
            return Err("--max-bytes must be 1..=1073741824".into());
        }
        if self.max_per_node == 0 || self.max_per_node > 64 {
            return Err("--max-per-node must be 1..=64".into());
        }
        if self.seconds == 0 || self.seconds > 3600 {
            return Err("--seconds must be 1..=3600".into());
        }
        Ok(self)
    }
}

/// What a collection did.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct CollectLog {
    pub kept: usize,
    pub bytes_written: u64,
    pub duplicates: usize,
    /// Refused reports by fixed reason code.
    pub refused: BTreeMap<String, usize>,
    /// Reports dropped because a node already gave `max_per_node`.
    pub over_per_node: usize,
    /// The cap that ended the collection early, if any: `max_files`, `max_bytes` or `seconds`.
    pub stopped_by: Option<&'static str>,
    /// Nodes that gave at least one kept report.
    pub nodes: usize,
}

/// Collects reports into `out` (a folder that must not exist yet or be empty).
///
/// Each received blob is validated; a valid report is re-serialized from its typed value (never written as received)
/// and saved as `<sha256 of those bytes>.json`. Stops at the first cap reached and records which one.
///
/// # Errors
/// A fixed text for an unusable output folder.
///
/// # Security
/// Untrusted input from strangers: validated, re-serialized, file names from our own hash, one folder only, files
/// created with `create_new` (never overwritten), every cap enforced before writing (CWE-20, CWE-22, CWE-400).
pub struct Collector {
    out: std::path::PathBuf,
    caps: CollectCaps,
    per_node: BTreeMap<[u8; 32], usize>,
    seen: std::collections::HashSet<[u8; 32]>,
    pub log: CollectLog,
    pub reports: Vec<PublicReport>,
}

impl Collector {
    /// Prepares the output folder.
    ///
    /// # Errors
    /// When the folder exists and is not empty, or cannot be created.
    pub fn new(out: &std::path::Path, caps: CollectCaps) -> Result<Self, String> {
        let caps = caps.checked()?;
        if out.exists() {
            let empty = std::fs::read_dir(out)
                .map_err(|_| "cannot read the output folder")?
                .next()
                .is_none();
            if !empty {
                return Err("the output folder must be new or empty".into());
            }
        }
        std::fs::create_dir_all(out.join("reports"))
            .map_err(|_| "cannot create the output folder")?;
        Ok(Self {
            out: out.to_path_buf(),
            caps,
            per_node: BTreeMap::new(),
            seen: Default::default(),
            log: CollectLog::default(),
            reports: Vec::new(),
        })
    }

    /// The caps in force.
    pub fn caps(&self) -> &CollectCaps {
        &self.caps
    }

    /// Takes one received blob. Returns `false` once a size cap is reached (stop collecting).
    pub fn take(&mut self, from_node: [u8; 32], bytes: &[u8]) -> bool {
        if self.log.stopped_by.is_some() {
            return false;
        }
        let report = match validate(bytes) {
            Ok(r) => r,
            Err(e) => {
                *self.log.refused.entry(e.code().into()).or_default() += 1;
                return true;
            }
        };
        // SECURITY: re-serialized from the typed value; the sender's bytes are never written (CWE-116).
        let Ok(clean) = serde_json::to_vec_pretty(&report) else {
            return true;
        };
        let sha: [u8; 32] =
            sha2::Digest::finalize(<sha2::Sha256 as sha2::Digest>::new_with_prefix(&clean)).into();
        if !self.seen.insert(sha) {
            self.log.duplicates += 1;
            return true;
        }
        let n = self.per_node.entry(from_node).or_default();
        if *n >= self.caps.max_per_node {
            self.log.over_per_node += 1;
            return true;
        }
        if self.log.kept >= self.caps.max_files {
            self.log.stopped_by = Some("max_files");
            return false;
        }
        if self.log.bytes_written + clean.len() as u64 > self.caps.max_bytes {
            self.log.stopped_by = Some("max_bytes");
            return false;
        }
        // SECURITY: our own hash names the file; `create_new` never replaces a file (CWE-22, CWE-73).
        let path = self
            .out
            .join("reports")
            .join(format!("{}.json", hex::encode(sha)));
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, &clean));
        if written.is_err() {
            *self.log.refused.entry("write_failed".into()).or_default() += 1;
            return true;
        }
        if *n == 0 {
            self.log.nodes += 1;
        }
        *n += 1;
        self.log.kept += 1;
        self.log.bytes_written += clean.len() as u64;
        self.reports.push(report);
        true
    }

    /// Writes `summary.json` (aggregate over the kept reports) and `collect-log.json`, then returns the summary.
    ///
    /// # Errors
    /// A fixed text when a file cannot be written.
    pub fn finish(&self) -> Result<serde_json::Value, String> {
        let summary = summarize(&self.reports);
        let write = |name: &str, v: &serde_json::Value| {
            let bytes = serde_json::to_vec_pretty(v).map_err(|_| "cannot encode".to_string())?;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(self.out.join(name))
                .and_then(|mut f| std::io::Write::write_all(&mut f, &bytes))
                .map_err(|_| format!("cannot write {name}"))
        };
        write("summary.json", &summary)?;
        let caps = serde_json::json!({
            "max_files": self.caps.max_files, "max_bytes": self.caps.max_bytes,
            "max_per_node": self.caps.max_per_node, "seconds": self.caps.seconds,
        });
        write(
            "collect-log.json",
            &serde_json::json!({"caps": caps, "log": self.log}),
        )?;
        Ok(summary)
    }
}

/// Aggregate over reports: counts per OS / arch / RAM / threads bucket, tokens-per-second p50 spread over all model
/// entries, and the slice-load wrong-read totals.
pub fn summarize(reports: &[PublicReport]) -> serde_json::Value {
    let by = |f: &dyn Fn(&PublicReport) -> &str| {
        let mut m: BTreeMap<String, usize> = BTreeMap::new();
        for r in reports {
            *m.entry(f(r).to_string()).or_default() += 1;
        }
        m
    };
    let os = by(&|r| &r.os);
    let arch = by(&|r| &r.arch);
    let ram = by(&|r| &r.ram_gib);
    let threads = by(&|r| &r.cpu_threads);
    let tps: Vec<f64> = reports
        .iter()
        .flat_map(|r| r.models.iter().map(|m| m.tokens_per_sec.p50))
        .collect();
    let loads: Vec<&SliceLoad> = reports
        .iter()
        .filter_map(|r| r.slice_load.as_ref())
        .collect();
    serde_json::json!({
        "schema": "nexus-public-diag-summary/1",
        "reports": reports.len(),
        "os": os, "arch": arch, "ram_gib": ram, "cpu_threads": threads,
        "model_entries": tps.len(),
        "tokens_per_sec_p50": spread(tps),
        "slice_loads": loads.len(),
        "slice_load_wrong_reads": loads.iter().map(|s| u64::from(s.wrong_reads)).sum::<u64>(),
        "slice_load_one_off_wrong_reads": loads.iter().map(|s| u64::from(s.one_off_wrong_reads)).sum::<u64>(),
        "slice_loads_multi_worker_with_wrong_reads": loads.iter().filter(|s| s.workers > 1 && s.wrong_reads > 0).count(),
        "slice_loads_single_worker_with_wrong_reads": loads.iter().filter(|s| s.workers == 1 && s.wrong_reads > 0).count(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(model: &str, tps: f64, finish: &str) -> DiagRecord {
        DiagRecord {
            schema: 1,
            ts: 1_765_000_000,
            model: crate::diagnostics_store::model_pseudonym(model),
            prompt_tokens: 37,
            generated_tokens: 120,
            ttft_ms: 180.0,
            total_ms: 4000.0,
            tokens_per_sec: tps,
            active_param_ratio: 1.0,
            kv_cache_bytes: 3 << 20,
            ssm_state_bytes: 0,
            peak_process_bytes: 5 << 30,
            finish: finish.into(),
        }
    }

    fn machine() -> Machine {
        Machine {
            os: "linux",
            arch: "x86_64",
            cpu_threads: 24,
            ram_bytes: 96 << 30,
        }
    }

    #[test]
    fn report_is_redacted_rounded_and_valid() {
        let mut rs: Vec<DiagRecord> = (0..12)
            .map(|i| rec("secret-private-finetune", 20.0 + i as f64 * 0.37, "stop"))
            .collect();
        rs.extend((0..3).map(|_| rec("rare-model", 5.0, "length")));
        let r = build(&rs, 1_765_065_600, &machine(), None).unwrap();
        let text = serde_json::to_string(&r).unwrap();
        // No name and no name hash of either model; the rare model (under MIN_RUNS) is left out.
        assert!(!text.contains("secret"));
        assert!(!text.contains(&crate::diagnostics_store::model_pseudonym(
            "secret-private-finetune"
        )));
        assert_eq!(r.models.len(), 1);
        assert_eq!(r.models[0].label, "m1");
        assert_eq!(r.runs, "10-49");
        assert_eq!(r.ram_gib, "64-128");
        assert_eq!(r.cpu_threads, "17-32");
        assert_eq!(r.day, "2025-12-07");
        assert_eq!(
            r.models[0].tokens_per_sec.p50,
            round2(r.models[0].tokens_per_sec.p50)
        );
        assert_eq!(r.models[0].finish.stop, 1.0);
        assert!(text.len() < 2048, "{}", text.len());
        assert_eq!(validate(text.as_bytes()).unwrap(), r);
        // A fresh id on every build.
        assert_ne!(
            build(&rs, 1_765_065_600, &machine(), None)
                .unwrap()
                .report_id,
            r.report_id
        );
        // Too few runs: nothing to share.
        assert!(build(&rs[..4], 0, &machine(), None).is_none());
    }

    #[test]
    fn validator_refuses_anything_outside_the_schema() {
        let rs: Vec<DiagRecord> = (0..6).map(|_| rec("a", 10.0, "stop")).collect();
        let r = build(&rs, 0, &machine(), None).unwrap();
        let good = serde_json::to_value(&r).unwrap();
        let mutate = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut v = good.clone();
            f(&mut v);
            validate(&serde_json::to_vec(&v).unwrap())
                .map(|_| ())
                .unwrap_err()
                .code()
        };
        assert_eq!(
            mutate(&|v| v["hostname"] = "pc-of-alice".into()),
            "not_json",
            "unknown field"
        );
        assert_eq!(mutate(&|v| v["schema"] = "x".into()), "schema");
        assert_eq!(
            mutate(&|v| v["report_id"] = "../../etc/passwd".into()),
            "report_id"
        );
        assert_eq!(mutate(&|v| v["os"] = "<script>".into()), "os");
        assert_eq!(
            mutate(&|v| v["nexus_version"] = "1.0\n<b>".into()),
            "nexus_version"
        );
        assert_eq!(mutate(&|v| v["day"] = "2025-1x-01".into()), "day");
        assert_eq!(
            mutate(&|v| v["models"][0]["label"] = "llama".into()),
            "label"
        );
        assert_eq!(
            mutate(&|v| v["models"][0]["tokens_per_sec"]["p10"] = 1e9.into()),
            "spread"
        );
        assert_eq!(
            mutate(&|v| v["models"][0]["finish"]["stop"] = (-1.0).into()),
            "finish"
        );
        assert_eq!(mutate(&|v| v["models"] = serde_json::json!([])), "models");
        assert_eq!(
            validate(&vec![b' '; MAX_REPORT_BYTES + 1]).unwrap_err(),
            Invalid::TooLarge
        );
        assert_eq!(validate(b"\xff\xfe").unwrap_err(), Invalid::NotJson);
    }

    #[test]
    fn collector_keeps_caps_and_names_files_by_hash() {
        let dir = std::env::temp_dir().join(format!("nexus_diag_collect_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let caps = CollectCaps {
            max_files: 3,
            max_bytes: 1 << 20,
            max_per_node: 2,
            seconds: 5,
        };
        let mut c = Collector::new(&dir, caps).unwrap();
        let rs: Vec<DiagRecord> = (0..6).map(|_| rec("a", 10.0, "stop")).collect();
        let report = || serde_json::to_vec(&build(&rs, 0, &machine(), None).unwrap()).unwrap();
        let (n1, n2, n3) = ([1; 32], [2; 32], [3; 32]);
        let first = report();
        assert!(c.take(n1, &first));
        assert!(c.take(n1, &first), "duplicate is counted, not kept");
        assert!(c.take(n1, &report()));
        assert!(
            c.take(n1, &report()),
            "third from one node is over the per-node cap"
        );
        assert!(c.take(n2, b"{\"evil\":1}"));
        assert!(c.take(n2, &report()));
        assert!(!c.take(n3, &report()), "max_files reached");
        assert_eq!(c.log.kept, 3);
        assert_eq!(c.log.duplicates, 1);
        assert_eq!(c.log.over_per_node, 1);
        assert_eq!(c.log.refused.get("not_json"), Some(&1));
        assert_eq!(c.log.stopped_by, Some("max_files"));
        assert_eq!(c.log.nodes, 2);
        let s = c.finish().unwrap();
        assert_eq!(s["reports"], 3);
        let files: Vec<String> = std::fs::read_dir(dir.join("reports"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(files.len(), 3);
        for f in &files {
            let bytes = std::fs::read(dir.join("reports").join(f)).unwrap();
            let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes));
            assert_eq!(f, &format!("{sha}.json"));
        }
        assert!(
            Collector::new(&dir, CollectCaps::default()).is_err(),
            "non-empty folder refused"
        );
        assert!(CollectCaps {
            max_files: 0,
            ..Default::default()
        }
        .checked()
        .is_err());
        assert!(CollectCaps {
            max_bytes: 2 << 30,
            ..Default::default()
        }
        .checked()
        .is_err());
        assert!(CollectCaps {
            seconds: 7200,
            ..Default::default()
        }
        .checked()
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rounding_and_days() {
        assert_eq!(round2(23.456), 23.0);
        assert_eq!(round2(0.01234), 0.012);
        assert_eq!(round2(f64::NAN), 0.0);
        assert_eq!(utc_day(0), "1970-01-01");
        assert_eq!(utc_day(951_782_400), "2000-02-29");
    }
}
