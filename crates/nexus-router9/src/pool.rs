//! File: crates/nexus-router9/src/pool.rs
//!
//! Purpose: the warm pool (NEXUS addition to the 9router port). 9router loads a local model when a request needs it
//! and lets Ollama unload it later, so a combo of local models keeps loading and unloading. The warm pool instead:
//!  1. probes this machine's memory (`probe_host`),
//!  2. reads each installed model's facts from Ollama (`card`): size on disk, layers and KV width, capabilities,
//!  3. plans which models fit together with their context windows (`plan`), as many as the person asks for (or the
//!     best number when they ask for "auto"), giving each a role (lead / worker / fast / code / vision),
//!  4. keeps that set loaded (`keeper_tick`, run by a background task in server.rs) and re-warms evicted members.
//! Inputs: Ollama `/api/tags`, `/api/show`, `/api/ps` answers (local server, semi-trusted), the person's pool settings.
//! Outputs: plans and keeper status as JSON for the 9router tab.
//! Security:
//!  - Planning never loads anything; loading happens only after the person applies a plan (management call with
//!    the desktop approval dialog) (NIST AC-6, CM-7).
//!  - Memory is planned with headroom and the keeper never loads models outside the plan, so it cannot fill memory
//!    or start a load storm: re-warms are rate-limited and a member evicted 3 times is parked for 10 minutes with
//!    a warning (CWE-400).
//!  - Host probing reads /proc/meminfo, calls GlobalMemoryStatusEx (Windows) or runs `sysctl -n hw.memsize` with a
//!    fixed argument list (macOS); nothing from the network reaches a command line (CWE-78).
//!  - GPU: the router never touches a GPU itself; Ollama decides placement. Graphics memory is a number the person
//!    gives (Ollama does not report it), so planning does not probe the display GPU (owner GPU safety rule).
//! Dependencies: serde_json (plan JSON), crate::ollama.

use crate::config::PoolMember;
use crate::ollama::{self, ModelInfo};
use serde::Serialize;
use std::time::{Duration, Instant};

/// Most candidate models the planner looks at (subset search is exponential in this).
pub const MAX_CANDIDATES: usize = 18;
/// Fixed runtime overhead Ollama adds per loaded model (compute buffers, runner process), bytes.
const OVERHEAD_BYTES: u64 = 400 * 1024 * 1024;

/// This machine's memory, as far as the router can see it without touching a GPU.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Host {
    pub ram_total: u64,
    pub ram_avail: u64,
    /// RAM held by other programs' file cache and memory-mapped files (for example a big model being read or
    /// compiled) that the OS could free, bytes. Not counted in `ram_avail`. Only measured on Windows today; 0
    /// elsewhere (Linux `MemAvailable` already includes most of it).
    pub ram_cache: u64,
    pub cpus: usize,
    pub os: &'static str,
}

/// Reads total and available RAM. Returns zeros when the platform gives nothing (planning then needs vram_gb or
/// refuses with a clear reason).
pub fn probe_host() -> Host {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let (ram_total, ram_avail, ram_cache) = probe_ram().unwrap_or((0, 0, 0));
    Host {
        ram_total,
        ram_avail,
        ram_cache,
        cpus,
        os: std::env::consts::OS,
    }
}

#[cfg(target_os = "linux")]
fn probe_ram() -> Option<(u64, u64, u64)> {
    let t = std::fs::read_to_string("/proc/meminfo").ok()?;
    parse_meminfo(&t).map(|(t, a)| (t, a, 0))
}

/// Parses `/proc/meminfo` text into (total, available) bytes. Pure for tests.
pub fn parse_meminfo(t: &str) -> Option<(u64, u64)> {
    let kib = |key: &str| -> Option<u64> {
        t.lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .map(|v| v * 1024)
    };
    let total = kib("MemTotal:")?;
    let avail = kib("MemAvailable:").unwrap_or(total);
    Some((total, avail.min(total)))
}

#[cfg(windows)]
#[repr(C)]
struct MemoryStatusEx {
    dw_length: u32,
    dw_memory_load: u32,
    ull_total_phys: u64,
    ull_avail_phys: u64,
    ull_total_page_file: u64,
    ull_avail_page_file: u64,
    ull_total_virtual: u64,
    ull_avail_virtual: u64,
    ull_avail_extended_virtual: u64,
}

#[cfg(windows)]
extern "system" {
    fn GlobalMemoryStatusEx(buffer: *mut MemoryStatusEx) -> i32;
}

/// Splits Windows memory counters into (total, available, reclaimable cache) bytes. Pure for tests.
///
/// Windows counts pages of memory-mapped files that a running program has touched as in use, so `avail_phys`
/// can be tiny while most of RAM is only cache (seen on the owner's PC: 6 of 96 GiB "available" while a 671B
/// compile held ~67 GB of mapped model file). Committed private memory (`total_page_file - avail_page_file`) can't
/// be dropped without paging; whatever physical memory is neither available nor committed is file-backed and
/// reclaimable. The estimate is conservative: commit charge may exceed physical RAM (page file), which gives 0.
pub fn split_windows_mem(
    total_phys: u64,
    avail_phys: u64,
    total_commit: u64,
    avail_commit: u64,
) -> (u64, u64, u64) {
    let avail = avail_phys.min(total_phys);
    let committed = total_commit.saturating_sub(avail_commit);
    let not_committed = total_phys.saturating_sub(committed);
    (total_phys, avail, not_committed.saturating_sub(avail))
}

#[cfg(windows)]
fn probe_ram() -> Option<(u64, u64, u64)> {
    let mut st = MemoryStatusEx {
        dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
        dw_memory_load: 0,
        ull_total_phys: 0,
        ull_avail_phys: 0,
        ull_total_page_file: 0,
        ull_avail_page_file: 0,
        ull_total_virtual: 0,
        ull_avail_virtual: 0,
        ull_avail_extended_virtual: 0,
    };
    // SAFETY: `st` is a correctly sized MEMORYSTATUSEX with `dw_length` set, as the API requires; it only writes into it.
    let ok = unsafe { GlobalMemoryStatusEx(&mut st) };
    (ok != 0 && st.ull_total_phys > 0).then(|| {
        split_windows_mem(
            st.ull_total_phys,
            st.ull_avail_phys,
            st.ull_total_page_file,
            st.ull_avail_page_file,
        )
    })
}

#[cfg(target_os = "macos")]
fn probe_ram() -> Option<(u64, u64, u64)> {
    // SECURITY: fixed program and arguments, no shell (CWE-78).
    let out = std::process::Command::new("sysctl")
        .args(["-n", "hw.memsize"])
        .output()
        .ok()?;
    let total = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u64>()
        .ok()?;
    Some((total, total / 2, 0)) // available is not cheap to read here; plan with half as a safe guess
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn probe_ram() -> Option<(u64, u64, u64)> {
    None
}

/// What the planner knows about one installed local model.
#[derive(Clone, Debug, Serialize)]
pub struct Card {
    /// `provider/model`.
    pub model: String,
    pub file_bytes: u64,
    pub params: Option<u64>,
    pub family: String,
    pub caps: Vec<String>,
    pub ctx_max: Option<u32>,
    #[serde(skip)]
    pub info: ModelInfo,
    /// Tags from the name and capabilities: `code`, `vision`, `reasoning`, `tools`.
    pub tags: Vec<String>,
    /// Benchmark pass rate 0..1 when a benchmark has run.
    pub bench: Option<f64>,
    /// Memory Ollama really used for this model in the last benchmark: (num_ctx it ran with, bytes). Beats the
    /// estimate (a real PC run measured qwen2.5:14b at 18.4 GB against a 12.6 GB estimate).
    #[serde(skip)]
    pub measured: Option<(u32, u64)>,
    /// KV cache copies Ollama keeps per model: `OLLAMA_NUM_PARALLEL` (each parallel slot gets its own window).
    #[serde(skip)]
    pub kv_mult: u32,
}

impl Card {
    pub fn new(model: String, file_bytes: u64, info: ModelInfo) -> Card {
        let low = model.to_lowercase();
        let mut tags = Vec::new();
        if low.contains("coder")
            || low.contains("code")
            || low.contains("devstral")
            || low.contains("starcoder")
        {
            tags.push("code".to_string());
        }
        for (cap, tag) in [
            ("vision", "vision"),
            ("thinking", "reasoning"),
            ("tools", "tools"),
        ] {
            if info.can(cap) {
                tags.push(tag.to_string());
            }
        }
        Card {
            model,
            file_bytes,
            params: info.params,
            family: info.family.clone(),
            caps: info.caps.clone(),
            ctx_max: info.ctx_max,
            info,
            tags,
            bench: None,
            measured: None,
            kv_mult: 1,
        }
    }

    /// Billions of parameters (from the count, else guessed from the file size at ~4.5 bits per weight).
    pub fn params_b(&self) -> f64 {
        match self.params {
            Some(p) => p as f64 / 1e9,
            None => self.file_bytes as f64 * 8.0 / 4.5 / 1e9,
        }
    }

    /// Estimated memory with a `num_ctx` window: weights + KV cache (f16, times the parallel slots) + fixed
    /// overhead. A benchmark measurement at the same window replaces the estimate.
    pub fn est_bytes(&self, num_ctx: u32) -> u64 {
        if let Some((ctx, bytes)) = self.measured {
            if ctx == num_ctx && bytes > 0 {
                return bytes;
            }
        }
        let kv = ollama::kv_bytes(&self.info, num_ctx).unwrap_or_else(|| {
            // Unknown shape: assume ~0.1 MiB per token per billion parameters (typical GQA models).
            (self.params_b() * 0.1 * 1024.0 * 1024.0 * num_ctx as f64) as u64
        });
        self.file_bytes + kv.saturating_mul(self.kv_mult.max(1) as u64) + OVERHEAD_BYTES
    }

    /// Value used to compare models: benchmark pass rate when known, else a size-based guess (bigger knows more,
    /// with diminishing returns).
    pub fn value(&self) -> f64 {
        let size = (1.0 + self.params_b()).log2();
        match self.bench {
            Some(b) => b * 4.0 + size * 0.5,
            None => size,
        }
    }

    pub fn chat_capable(&self) -> bool {
        self.caps.is_empty() || self.info.can("completion")
    }
}

/// A planned pool member with its estimate.
#[derive(Clone, Debug, Serialize)]
pub struct Planned {
    pub model: String,
    pub role: String,
    pub num_ctx: u32,
    pub est_bytes: u64,
    pub params_b: f64,
    pub tags: Vec<String>,
    /// Comparison value (benchmark pass rate when known, else size).
    pub value: f64,
}

/// A plan the person can apply.
#[derive(Clone, Debug, Serialize)]
pub struct Plan {
    pub members: Vec<Planned>,
    pub total_bytes: u64,
    pub budget_bytes: u64,
    /// What the person asked for (0 = auto).
    pub target: usize,
    pub achieved: usize,
    pub why: String,
    pub warnings: Vec<String>,
    /// Settings Ollama needs for this many models at once (it cannot be changed through its API).
    pub ollama_env: Vec<String>,
}

impl Plan {
    pub fn to_members(&self) -> Vec<PoolMember> {
        self.members
            .iter()
            .map(|m| PoolMember {
                model: m.model.clone(),
                role: m.role.clone(),
                num_ctx: m.num_ctx,
            })
            .collect()
    }
}

/// Memory a pool of several models may use when the person gave the graphics memory: Ollama keeps a model only
/// where it was placed, and when a new model does not fit on the GPU next to the loaded ones it unloads them
/// rather than spill to system RAM (seen on a real PC: 3 models planned in 64 GiB of RAM+VRAM, a 20 GB GPU,
/// Ollama kept one at a time). So a multi-model pool must fit in graphics memory alone.
pub fn gpu_budget(vram_gb: f64, headroom_pct: u32) -> u64 {
    let raw = (vram_gb.max(0.0) * 1024.0 * 1024.0 * 1024.0) as u64;
    raw - raw / 100 * headroom_pct.min(90) as u64
}

/// Memory the pool may use: (available RAM + graphics memory the person gave) minus headroom. With `use_cache`,
/// RAM that other programs hold only as file cache counts too: loading the pool then makes the OS drop that cache,
/// which slows those programs (they read their files from disk again) but does not break them.
pub fn budget(host: &Host, vram_gb: f64, headroom_pct: u32, use_cache: bool) -> u64 {
    let vram = (vram_gb.max(0.0) * 1024.0 * 1024.0 * 1024.0) as u64;
    let ram = if use_cache {
        host.ram_avail
            .saturating_add(host.ram_cache)
            .min(host.ram_total.max(host.ram_avail))
    } else {
        host.ram_avail
    };
    let raw = ram.saturating_add(vram);
    raw - raw / 100 * headroom_pct.min(90) as u64
}

/// Roles: the most capable model leads (benchmark score when known, else size; a model that can call tools is
/// preferred because the lead must call the delegate tool), models under ~2.5B are fast helpers, others work.
fn roles(chosen: &mut [Planned]) {
    if chosen.is_empty() {
        return;
    }
    let rank = |m: &Planned| {
        m.value
            + if m.tags.iter().any(|t| t == "tools") {
                0.5
            } else {
                0.0
            }
    };
    chosen.sort_by(|a, b| {
        rank(b)
            .partial_cmp(&rank(a))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let n = chosen.len();
    for (i, m) in chosen.iter_mut().enumerate() {
        m.role = if i == 0 && n > 1 {
            "lead".into()
        } else if m.tags.iter().any(|t| t == "vision") {
            "vision".into()
        } else if m.tags.iter().any(|t| t == "code") {
            "code".into()
        } else if m.params_b <= 2.5 {
            "fast".into()
        } else {
            "worker".into()
        };
    }
    if n == 1 {
        chosen[0].role = "lead".into();
    }
}

/// Score of one candidate set: model value, plus coverage of a lead, a fast helper, tools and specialities.
fn score(set: &[&Card]) -> f64 {
    let mut s: f64 = set.iter().map(|c| c.value()).sum();
    let big = set.iter().map(|c| c.params_b()).fold(0.0, f64::max);
    s += big.max(0.1).log2().max(0.0) * 0.8; // a stronger lead matters more than one more small model
    if set.len() > 1 && set.iter().any(|c| c.params_b() <= 2.5) {
        s += 1.0; // a fast helper/router
    }
    if set.iter().any(|c| c.tags.iter().any(|t| t == "tools")) {
        s += 1.0;
    }
    for t in ["code", "vision", "reasoning"] {
        if set.iter().any(|c| c.tags.iter().any(|x| x == t)) {
            s += 0.5;
        }
    }
    // Same family + size twice adds little.
    let mut seen = std::collections::HashSet::new();
    for c in set {
        if !seen.insert((c.family.clone(), (c.params_b() * 2.0).round() as i64)) {
            s -= 1.0;
        }
    }
    s
}

/// Plans a pool. `target` = how many models the person wants loaded together (0 = choose the best number, up to
/// 6). `num_ctx` = window per model. Larger sets that do not fit are never proposed.
/// Chooses at most `MAX_CANDIDATES` models for the subset search (it is exponential). Only models that fit the
/// budget on their own count. Most slots go to the most valuable models, but a few are kept for the smallest ones:
/// with many big models installed (49 on the owner's PC) the small helpers that let a second or third model fit
/// beside the lead were cut before, so a plan right after a benchmark found 1 model where the benchmark found 2.
fn pick_candidates(mut all: Vec<&Card>, num_ctx: u32, budget_bytes: u64) -> Vec<&Card> {
    let ctx_for = |c: &Card| {
        c.ctx_max
            .map(|m| m.min(num_ctx))
            .unwrap_or(num_ctx)
            .max(2048)
    };
    all.retain(|c| c.est_bytes(ctx_for(c)) <= budget_bytes);
    if all.len() <= MAX_CANDIDATES {
        return all;
    }
    all.sort_by(|a, b| {
        b.value()
            .partial_cmp(&a.value())
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    const SMALL_SLOTS: usize = 6;
    let mut out: Vec<&Card> = all[..MAX_CANDIDATES - SMALL_SLOTS].to_vec();
    let mut rest: Vec<&Card> = all[MAX_CANDIDATES - SMALL_SLOTS..].to_vec();
    // Smallest first; among equal sizes the more valuable one.
    rest.sort_by(|a, b| {
        a.est_bytes(ctx_for(a)).cmp(&b.est_bytes(ctx_for(b))).then(
            b.value()
                .partial_cmp(&a.value())
                .unwrap_or(std::cmp::Ordering::Equal),
        )
    });
    out.extend(rest.into_iter().take(SMALL_SLOTS));
    out
}

pub fn plan(cards: &[Card], target: usize, num_ctx: u32, budget_bytes: u64) -> Plan {
    let all: Vec<&Card> = cards.iter().filter(|c| c.chat_capable()).collect();
    let cands = pick_candidates(all, num_ctx, budget_bytes);
    let mut warnings = Vec::new();
    let ctx_for = |c: &Card| {
        c.ctx_max
            .map(|m| m.min(num_ctx))
            .unwrap_or(num_ctx)
            .max(2048)
    };
    let max_k = if target == 0 {
        cands.len().min(6)
    } else {
        target.min(cands.len()).min(crate::config::MAX_POOL)
    };
    let mut best: Option<(f64, Vec<usize>, u64)> = None;
    let n = cands.len();
    // Subsets of size 1..=max_k (bitmask search over at most 18 candidates = 262k masks).
    for mask in 1u32..(1u32 << n) {
        let k = mask.count_ones() as usize;
        if k > max_k {
            continue;
        }
        let idx: Vec<usize> = (0..n).filter(|i| mask & (1 << i) != 0).collect();
        let bytes: u64 = idx
            .iter()
            .map(|&i| cands[i].est_bytes(ctx_for(cands[i])))
            .sum();
        if bytes > budget_bytes {
            continue;
        }
        let set: Vec<&Card> = idx.iter().map(|&i| cands[i]).collect();
        // With a fixed target, a set of the asked size always beats a smaller one.
        let size_bonus = if target > 0 { k as f64 * 100.0 } else { 0.0 };
        let sc = score(&set) + size_bonus;
        if best.as_ref().is_none_or(|b| sc > b.0) {
            best = Some((sc, idx, bytes));
        }
    }
    let (members, total) = match best {
        Some((_, idx, bytes)) => {
            let mut m: Vec<Planned> = idx
                .iter()
                .map(|&i| {
                    let c = cands[i];
                    Planned {
                        model: c.model.clone(),
                        role: String::new(),
                        num_ctx: ctx_for(c),
                        est_bytes: c.est_bytes(ctx_for(c)),
                        params_b: (c.params_b() * 100.0).round() / 100.0,
                        tags: c.tags.clone(),
                        value: c.value(),
                    }
                })
                .collect();
            roles(&mut m);
            (m, bytes)
        }
        None => (Vec::new(), 0),
    };
    let achieved = members.len();
    if cands.is_empty() {
        warnings.push("no installed local chat models were found".into());
    } else if achieved == 0 {
        warnings.push("not even one model fits the memory budget with this context; lower num_ctx or raise vram_gb".into());
    } else if target > 0 && achieved < target {
        warnings.push(format!(
            "only {achieved} of the {target} models you asked for fit in memory together"
        ));
    }
    if !members.iter().any(|m| m.tags.iter().any(|t| t == "tools")) && achieved > 0 {
        warnings.push(
            "no model in the plan reports tool support; agents like Claude Code need it".into(),
        );
    }
    let why = if achieved == 0 {
        "nothing fits".into()
    } else {
        format!(
            "{achieved} model(s) using about {:.1} of {:.1} GiB; lead {}",
            total as f64 / GIB,
            budget_bytes as f64 / GIB,
            members.first().map(|m| m.model.as_str()).unwrap_or("-")
        )
    };
    let ollama_env = if achieved > 1 {
        vec![
            format!("OLLAMA_MAX_LOADED_MODELS={achieved}"),
            "OLLAMA_NUM_PARALLEL=1".into(),
        ]
    } else {
        Vec::new()
    };
    Plan {
        members,
        total_bytes: total,
        budget_bytes,
        target,
        achieved,
        why,
        warnings,
        ollama_env,
    }
}

pub const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

/// Keeper state of one pool member.
#[derive(Clone, Debug, Default, Serialize)]
pub struct MemberState {
    pub model: String,
    /// `warm`, `loading`, `cold`, `parked`, `failed`.
    pub state: String,
    pub loads: u32,
    pub evictions: u32,
    pub last_load_ms: Option<u128>,
    pub measured_bytes: Option<u64>,
    pub note: String,
    #[serde(skip)]
    pub parked_until: Option<Instant>,
    #[serde(skip)]
    pub was_warm: bool,
}

/// Keeper status for the tab.
#[derive(Clone, Debug, Default, Serialize)]
pub struct KeeperStatus {
    pub members: Vec<MemberState>,
    pub last_check_unix: u64,
    pub warnings: Vec<String>,
}

impl KeeperStatus {
    /// Brings the member list in line with the configured pool (keeps counters of models still in it).
    pub fn sync(&mut self, members: &[PoolMember]) {
        let old = std::mem::take(&mut self.members);
        self.members = members
            .iter()
            .map(|m| {
                old.iter()
                    .find(|o| o.model == m.model)
                    .cloned()
                    .unwrap_or(MemberState {
                        model: m.model.clone(),
                        state: "cold".into(),
                        ..Default::default()
                    })
            })
            .collect();
    }

    /// Records the memory each loaded member really uses, without changing states or eviction counts.
    pub fn record_sizes(&mut self, loaded: &[(String, u64)]) {
        for m in &mut self.members {
            let model = m
                .model
                .split_once('/')
                .map(|x| x.1)
                .unwrap_or(&m.model)
                .to_string();
            if let Some((_, bytes)) = loaded.iter().find(|(n, _)| ollama::same_model(n, &model)) {
                m.measured_bytes = Some(*bytes);
            }
        }
    }

    /// Records one observation of `/api/ps`; returns the members that need a (re)load now.
    pub fn observe(&mut self, loaded: &[(String, u64)]) -> Vec<String> {
        let now = Instant::now();
        let mut need = Vec::new();
        for m in &mut self.members {
            let model = m
                .model
                .split_once('/')
                .map(|x| x.1)
                .unwrap_or(&m.model)
                .to_string();
            let hit = loaded.iter().find(|(n, _)| ollama::same_model(n, &model));
            match hit {
                Some((_, bytes)) => {
                    m.state = "warm".into();
                    m.measured_bytes = Some(*bytes);
                    m.was_warm = true;
                    m.note.clear();
                }
                None => {
                    if m.was_warm {
                        m.evictions += 1;
                        m.was_warm = false;
                        m.note = "unloaded by Ollama".into();
                    }
                    if m.evictions >= 3 && m.parked_until.is_none() {
                        m.parked_until = Some(now + Duration::from_secs(600));
                        m.state = "parked".into();
                        m.note = "evicted 3 times: Ollama keeps fewer models than the pool (check OLLAMA_MAX_LOADED_MODELS and memory); retry in 10 min".into();
                    }
                    match m.parked_until {
                        Some(t) if now < t => {}
                        Some(_) => {
                            m.parked_until = None;
                            m.evictions = 0;
                            m.state = "cold".into();
                            need.push(m.model.clone());
                        }
                        None => {
                            m.state = "cold".into();
                            need.push(m.model.clone());
                        }
                    }
                }
            }
        }
        self.warnings = self
            .members
            .iter()
            .filter(|m| m.state == "parked")
            .map(|m| format!("{}: {}", m.model, m.note))
            .collect();
        need
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measured_size_and_parallel_slots_change_the_estimate() {
        let mut c = card("ollama-local/m:14b", 14.0, true);
        let base = c.est_bytes(16384);
        c.kv_mult = 3;
        assert!(c.est_bytes(16384) > base, "3 parallel slots keep 3 windows");
        c.measured = Some((16384, 18_351_820_635));
        assert_eq!(
            c.est_bytes(16384),
            18_351_820_635,
            "a measurement at the same window wins"
        );
        assert_ne!(
            c.est_bytes(8192),
            18_351_820_635,
            "a measurement at another window is not reused"
        );
        // GPU budget ignores system RAM.
        assert_eq!(gpu_budget(20.0, 0), 20 * (1u64 << 30));
    }

    #[test]
    fn small_helpers_survive_candidate_cut() {
        // 25 big models that fit alone but not two together, plus one small measured helper of low value.
        let g = 1u64 << 30;
        let mut cards: Vec<Card> = (0..25)
            .map(|i| {
                let mut c = card(&format!("big{i}:20b"), 20.0, true);
                c.measured = Some((16384, 12 * g));
                c
            })
            .collect();
        let mut small = card("tiny:3b", 3.0, true);
        small.measured = Some((16384, 4 * g));
        cards.push(small);
        let p = plan(&cards, 3, 16384, 17 * g);
        assert_eq!(p.achieved, 2, "lead + small helper fit: {:?}", p.why);
        assert!(p.members.iter().any(|m| m.model == "ollama-local/tiny:3b"));
    }

    #[test]
    fn windows_cache_counted_separately() {
        let g = 1u64 << 30;
        // Owner's PC case: 96 GiB, 6 free, ~20 committed, the rest a mapped model file.
        let (t, a, c) = split_windows_mem(96 * g, 6 * g, 110 * g, 90 * g);
        assert_eq!((t, a, c), (96 * g, 6 * g, 70 * g));
        // Commit above physical RAM (page file in use): no cache claimed.
        assert_eq!(split_windows_mem(16 * g, 2 * g, 64 * g, 30 * g).2, 0);
        let host = Host {
            ram_total: 96 * g,
            ram_avail: 6 * g,
            ram_cache: 70 * g,
            cpus: 8,
            os: "windows",
        };
        assert!(budget(&host, 0.0, 0, true) > budget(&host, 0.0, 0, false));
        assert_eq!(budget(&host, 0.0, 0, true), 76 * g);
    }

    fn card(name: &str, params_b: f64, tools: bool) -> Card {
        let info = ModelInfo {
            ctx_max: Some(32768),
            caps: if tools {
                vec!["completion".into(), "tools".into()]
            } else {
                vec!["completion".into()]
            },
            missing: false,
            params: Some((params_b * 1e9) as u64),
            layers: Some(28),
            kv_dim: Some(1024),
            family: name.split(':').next().unwrap_or("").into(),
        };
        Card::new(
            format!("ollama-local/{name}"),
            (params_b * 0.6e9) as u64,
            info,
        )
    }

    #[test]
    fn meminfo_parses() {
        let t = "MemTotal:       16000000 kB\nMemFree:  100 kB\nMemAvailable:   12000000 kB\n";
        assert_eq!(
            parse_meminfo(t),
            Some((16_000_000 * 1024, 12_000_000 * 1024))
        );
    }

    #[test]
    fn plan_fits_target_and_gives_roles() {
        let cards = vec![
            card("big:14b", 14.0, true),
            card("mid:7b", 7.0, true),
            card("small:1.5b", 1.5, true),
            card("tiny:0.5b", 0.5, false),
        ];
        // 8k window: KV = 2*28*8192*1024*2 = 0.94 GB each.
        let p = plan(&cards, 3, 8192, 30 * 1024 * 1024 * 1024);
        assert_eq!(p.achieved, 3, "{p:?}");
        assert_eq!(p.members[0].role, "lead");
        assert!(p.members[0].model.contains("big"));
        assert!(p.members.iter().any(|m| m.role == "fast"));
        assert!(p.total_bytes <= p.budget_bytes);
        assert_eq!(p.ollama_env[0], "OLLAMA_MAX_LOADED_MODELS=3");
        // Tight budget: the 14B no longer fits with others; never proposes a set over budget.
        let p2 = plan(&cards, 3, 8192, 9 * 1024 * 1024 * 1024);
        assert!(p2.total_bytes <= p2.budget_bytes);
        assert!(p2.achieved <= 3);
        // Nothing fits.
        let p3 = plan(&cards, 2, 8192, 100 * 1024 * 1024);
        assert_eq!(p3.achieved, 0);
        assert!(!p3.warnings.is_empty());
    }

    #[test]
    fn keeper_parks_after_three_evictions() {
        let mut k = KeeperStatus::default();
        k.sync(&[PoolMember {
            model: "ollama-local/a:1b".into(),
            role: "fast".into(),
            num_ctx: 8192,
        }]);
        assert_eq!(k.observe(&[]), vec!["ollama-local/a:1b".to_string()]);
        for _ in 0..3 {
            assert!(k.observe(&[("a:1b".into(), 10)]).is_empty());
            k.observe(&[]);
        }
        assert_eq!(k.members[0].state, "parked");
        assert!(k.observe(&[]).is_empty(), "parked members are not reloaded");
        assert!(!k.warnings.is_empty());
    }
}
