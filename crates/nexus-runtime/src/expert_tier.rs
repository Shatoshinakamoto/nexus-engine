// =============================================================================
// Security references in this file: CWE-129, CWE-400, NIST SC-5, CWE-119, CWE-1188, CWE-73, CWE-59, CWE-20 (cited in the comments below).
//
// expert_tier.rs — BSL-9 / BSL-10: a decaying hot-expert tier for MoE models run from a memory map (opt-in)
// =============================================================================
//
// Purpose
//   A routed MoE model larger than RAM (Qwen3-30B-A3B on a small machine, the 671B slices on the owner's PC) runs
//   from a memory map. Every token reads k experts per layer; the OS page cache keeps whatever was read last, so a
//   rarely used expert pushes out an expert the next token needs again. The DRV-5 hot cache (`hot_cache.rs`) copies an
//   expert on its n-th read and never forgets it, so after a topic change its budget stays filled with experts that are
//   no longer hot. This module keeps a small, *decaying* tier of hot experts per layer and lets the page cache drop
//   everything else straight after use:
//     - an expert outside the tier earns a place after `promote_uses` uses (default 1; Basalt 12); use counts halve
//       every `half_life` routing steps of its layer (default 32; Basalt 128), so the tier follows topic changes;
//     - a full layer gives up the member that was looked up least (ties: used longest ago), never one the current
//       step routes to, and only when it yields before the newcomer;
//     - pages of an expert that was used from the file tier (or was just demoted) are handed back to the OS
//       (`madvise(MADV_DONTNEED)` / `VirtualUnlock`) at that layer's next routing step unless it is routed again, so
//       the memory the OS keeps goes to tier members;
//     - BSL-10: a profile (layer -> experts ranked by routing frequency over a whole trace) fills the tier at load,
//       so the first tokens find their experts already in place.
//   The tier changes only WHERE weights live (page placement), never which bytes are read: results are identical.
//
// Design source and credit
//   Attribution: the admission rule (promote after 12 uses, counts halving every 128 tokens), the victim order (fewer
//   lookups first, capped at 15, then least recently used, never a busy expert) and the profile warm start follow the
//   design of Basalt's `include/basalt/core/tier_policy.hpp` and expert profile (https://github.com/jesdga95/basalt,
//   MIT, (c) 2026 Jesús Gulfo, pinned commit in third_party/basalt.UPSTREAM.json). No code was copied: Basalt's tier
//   moves experts between GPU, pinned RAM and the file; this one steers the OS page cache of a CPU-only memory map.
//   Licence text: third_party/licenses/basalt-MIT.txt.
//
// Inputs / outputs / trust boundaries
//   - Environment (operator): NEXUS_EXPERT_TIER, NEXUS_EXPERT_TIER_MB, NEXUS_EXPERT_TIER_PROMOTE,
//     NEXUS_EXPERT_TIER_HALF_LIFE, NEXUS_EXPERT_TIER_RELEASE, NEXUS_EXPERT_PROFILE (file), NEXUS_EXPERT_TRACE (file).
//     All parsed against allow-lists and ranges; a bad value turns the feature off with one log line (fail safe).
//   - Router choices from the engine (already bounds-checked against the router's own rows, CWE-129); ids outside a
//     layer's expert count are ignored here as well.
//   - Profile file: untrusted JSON, size-capped, schema-checked, ids range-checked.
//   - Output: lists of experts whose pages the engine may hand back to the OS; counters (numbers only).
//
// Security controls
//   - CWE-400 / NIST SC-5: fixed-size per-layer arrays sized from the model's own expert count; the trace stops after
//     MAX_TRACE_LINES; the profile file is read only up to MAX_PROFILE_BYTES.
//   - CWE-119 / CWE-1188: the engine releases pages only of tensors `NexusFile::tensor_is_file_backed` confirms are
//     in a read-only file map (re-read from the file on the next touch), via `tensor_file_bytes`, never a RAM copy;
//     the tier refuses to start beside DRV-5 copies or NNS-9 elastic precision (same RAM question, other answers).
//   - CWE-73 / CWE-59: the trace file is created with `create_new` (never overwrites, never follows a planted final
//     symlink) and mode 0600 on Unix; nothing else is written.
//   - CWE-20 / NIST SI-10: env values and profile JSON are allow-list/range checked; unknown keys are refused.
//   - CWE-200: counters only in the stats JSON (no paths, no token ids).
//
// Dependencies: std, serde_json (already a dependency). No new crates.
// =============================================================================

use std::io::Write;

/// Most lookups an expert's count holds (Basalt `kLookCap`): an expert that was hot long ago gives way within a few
/// halvings.
pub const LOOK_CAP: u16 = 15;
/// Default uses that earn an expert a tier place. Basalt uses 12 (`kPromoteUses`) because its promotion is a PCIe copy
/// into VRAM; here admission only means "stop handing its pages back", which costs nothing, and the trace replay
/// (`examples/bsl9_tier_replay.rs`, Granite 4 Tiny, 2026-12-13) gave the best hit rate at 1 (12 lost 4-6 points).
pub const DEFAULT_PROMOTE_USES: u16 = 1;
/// Default routing steps of a layer after which its use counts halve. Basalt uses 128 (`kUseHalfLife`); the replay
/// was best at 32 on a 950-token answer (+1.5 to +2.7 points over LRU) and no worse than 128 on short answers.
pub const DEFAULT_HALF_LIFE: u64 = 32;
/// Most lines the routing trace writes (about 1 GB at 50 bytes a line); later steps are not written.
pub const MAX_TRACE_LINES: u64 = 20_000_000;
/// Largest profile file read.
pub const MAX_PROFILE_BYTES: u64 = 4 << 20;
/// Profile format tag.
pub const PROFILE_FORMAT: &str = "nexus-expert-profile-v1";

/// What the tier does with pages outside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseMode {
    /// Hand back pages of experts used from the file and of demoted experts (default when the tier is on).
    Cold,
    /// Only keep counts (no `madvise`): for A/B runs and for reading the hit rate alone.
    Off,
}

/// Operator settings of the tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierConfig {
    /// Bytes of expert weights the tier may hold across all MoE layers.
    pub budget_bytes: u64,
    /// Uses that earn an expert a place (1..=1000).
    pub promote_uses: u16,
    /// Routing steps of a layer after which its counts halve (0 = never).
    pub half_life: u64,
    /// Whether pages outside the tier are handed back.
    pub release: ReleaseMode,
}

impl TierConfig {
    /// Reads the tier settings: `NEXUS_EXPERT_TIER=1|on|true` turns it on (default off), `NEXUS_EXPERT_TIER_MB`
    /// (64..=16,777,216; default a quarter of the machine's RAM), `NEXUS_EXPERT_TIER_PROMOTE` (1..=1000, default 1),
    /// `NEXUS_EXPERT_TIER_HALF_LIFE` (0..=1,000,000, default 32), `NEXUS_EXPERT_TIER_RELEASE=cold|0` (default cold).
    /// Returns `None` when off or when any value is out of range (one log line; fail safe = old behaviour).
    pub fn from_env() -> Option<Self> {
        let on = std::env::var("NEXUS_EXPERT_TIER").ok();
        if !matches!(on.as_deref().map(str::trim), Some("1" | "on" | "true")) {
            return None;
        }
        let total = nexus_ollama::big_model::mem_sample().total_phys;
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Self::parse(
            get("NEXUS_EXPERT_TIER_MB").as_deref(),
            get("NEXUS_EXPERT_TIER_PROMOTE").as_deref(),
            get("NEXUS_EXPERT_TIER_HALF_LIFE").as_deref(),
            get("NEXUS_EXPERT_TIER_RELEASE").as_deref(),
            total,
        )
        .map_err(|e| eprintln!("[nexus-runtime] NEXUS_EXPERT_TIER ignored: {e}"))
        .ok()
    }

    /// Pure parse of the tier settings (see [`Self::from_env`]); `total_ram` sizes the default budget.
    ///
    /// # Errors
    /// A fixed message naming the variable that is out of range (CWE-20; the value itself is not echoed).
    pub fn parse(
        mb: Option<&str>,
        promote: Option<&str>,
        half_life: Option<&str>,
        release: Option<&str>,
        total_ram: u64,
    ) -> std::result::Result<Self, &'static str> {
        let budget_bytes = match mb {
            Some(v) => {
                let n: u64 = v
                    .trim()
                    .parse()
                    .map_err(|_| "NEXUS_EXPERT_TIER_MB must be a whole number")?;
                if !(64..=16_777_216).contains(&n) {
                    return Err("NEXUS_EXPERT_TIER_MB must be 64..=16777216");
                }
                n << 20
            }
            // A quarter of RAM by default; 1 GiB when the machine's size is unknown.
            None if total_ram > 0 => total_ram / 4,
            None => 1 << 30,
        };
        let promote_uses = match promote {
            Some(v) => v
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|n| (1..=1000).contains(n))
                .ok_or("NEXUS_EXPERT_TIER_PROMOTE must be 1..=1000")?,
            None => DEFAULT_PROMOTE_USES,
        };
        let half_life = match half_life {
            Some(v) => v
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|n| *n <= 1_000_000)
                .ok_or("NEXUS_EXPERT_TIER_HALF_LIFE must be 0..=1000000")?,
            None => DEFAULT_HALF_LIFE,
        };
        let release = match release.map(str::trim) {
            None | Some("cold") => ReleaseMode::Cold,
            Some("0" | "off") => ReleaseMode::Off,
            Some(_) => return Err("NEXUS_EXPERT_TIER_RELEASE must be cold or 0"),
        };
        Ok(Self {
            budget_bytes,
            promote_uses,
            half_life,
            release,
        })
    }
}

/// Counters of the tier, all monotonic except `members`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct TierStats {
    /// Routed expert uses served by a tier member.
    pub hits: u64,
    /// Routed expert uses served from the file tier.
    pub misses: u64,
    /// Experts admitted (including profile seeds).
    pub promotions: u64,
    /// Members given up for a newcomer.
    pub demotions: u64,
    /// Admissions refused because every member was busy or looked up more often than the newcomer.
    pub refused: u64,
    /// Expert releases handed to the engine (each one expert's gate/up/down pages).
    pub releases: u64,
    /// Bytes of pages the OS accepted back.
    pub released_bytes: u64,
    /// Experts seeded from a profile.
    pub seeded: u64,
    /// Tier members now.
    pub members: u64,
    /// Tier places across all layers.
    pub slots: u64,
}

/// One layer's state. Arrays are indexed by expert id and sized from the model.
#[derive(Debug, Clone)]
struct LayerTier {
    slots: usize,
    members: usize,
    uses: Vec<u16>,
    looks: Vec<u16>,
    stamp: Vec<u64>,
    in_tier: Vec<bool>,
    /// Experts used from the file at the previous step; released at the next one unless routed again.
    cold_pending: Vec<usize>,
    ticks: u64,
}

impl LayerTier {
    fn new(n_experts: usize, slots: usize) -> Self {
        Self {
            slots: slots.min(n_experts),
            members: 0,
            uses: vec![0; n_experts],
            looks: vec![0; n_experts],
            stamp: vec![0; n_experts],
            in_tier: vec![false; n_experts],
            cold_pending: Vec::new(),
            ticks: 0,
        }
    }
}

/// Basalt `yields_before`: whether a member with `looks_a` lookups last used at `stamp_a` gives way before one with
/// `looks_b` and `stamp_b` (fewer lookups first; among equals, the one used longest ago).
pub fn yields_before(looks_a: u16, stamp_a: u64, looks_b: u16, stamp_b: u64) -> bool {
    if looks_a != looks_b {
        looks_a < looks_b
    } else {
        stamp_a < stamp_b
    }
}

/// The tier policy, free of any engine type so tests can drive it with synthetic id streams.
#[derive(Debug, Clone)]
pub struct TierPolicy {
    layers: Vec<Option<LayerTier>>,
    promote_uses: u16,
    half_life: u64,
    stats: TierStats,
}

impl TierPolicy {
    /// A tier for `experts[l]` experts in layer `l` (0 = not a MoE layer) with `slots[l]` places each.
    pub fn new(experts: &[usize], slots: &[usize], promote_uses: u16, half_life: u64) -> Self {
        let layers: Vec<Option<LayerTier>> = experts
            .iter()
            .enumerate()
            .map(|(l, &n)| (n > 0).then(|| LayerTier::new(n, slots.get(l).copied().unwrap_or(0))))
            .collect();
        let total_slots = layers.iter().flatten().map(|t| t.slots as u64).sum();
        Self {
            layers,
            promote_uses: promote_uses.max(1),
            half_life,
            stats: TierStats {
                slots: total_slots,
                ..TierStats::default()
            },
        }
    }

    /// Places per layer for a byte budget: the budget split evenly over the MoE layers, each place one expert's
    /// bytes in that layer (`expert_bytes[l]`, 0 = not MoE), capped at the layer's expert count.
    pub fn slots_for_budget(budget: u64, experts: &[usize], expert_bytes: &[u64]) -> Vec<usize> {
        let moe = experts
            .iter()
            .zip(expert_bytes)
            .filter(|(n, b)| **n > 0 && **b > 0)
            .count() as u64;
        if moe == 0 {
            return vec![0; experts.len()];
        }
        let per_layer = budget / moe;
        experts
            .iter()
            .zip(expert_bytes)
            .map(|(&n, &b)| {
                if n == 0 || b == 0 {
                    0
                } else {
                    ((per_layer / b) as usize).min(n)
                }
            })
            .collect()
    }

    /// BSL-10: makes `ranked` (most routed first) members of layer `layer` up to its places. Ids out of range and
    /// repeats are skipped. Returns how many were seeded.
    pub fn seed(&mut self, layer: usize, ranked: &[usize]) -> usize {
        let Some(Some(t)) = self.layers.get_mut(layer) else {
            return 0;
        };
        let mut n = 0;
        for &e in ranked {
            if t.members >= t.slots {
                break;
            }
            // SECURITY: profile ids are untrusted; range-check before indexing (CWE-129).
            if e < t.in_tier.len() && !t.in_tier[e] {
                t.in_tier[e] = true;
                // One lookup so a seed that is never routed gives way to the first real newcomer.
                t.looks[e] = 1;
                t.members += 1;
                n += 1;
            }
        }
        self.stats.promotions += n as u64;
        self.stats.seeded += n as u64;
        self.stats.members += n as u64;
        n
    }

    /// One routing step of `layer` choosing `experts`. Returns the experts of this layer whose pages may now be handed
    /// back: last step's file-tier experts not routed again, and members just given up. Unknown layers and ids are
    /// ignored (the engine has already refused out-of-range router choices).
    pub fn observe(&mut self, layer: usize, experts: &[usize]) -> Vec<usize> {
        let promote = self.promote_uses;
        let half_life = self.half_life;
        let Some(Some(t)) = self.layers.get_mut(layer) else {
            return Vec::new();
        };
        let n = t.in_tier.len();
        t.ticks += 1;
        if half_life > 0 && t.ticks % half_life == 0 {
            for u in t.uses.iter_mut() {
                *u /= 2;
            }
            for l in t.looks.iter_mut() {
                *l /= 2;
            }
        }
        let busy = |e: usize| experts.contains(&e);
        let mut release = Vec::new();
        let mut cold_now = Vec::new();
        for &e in experts {
            if e >= n {
                continue;
            }
            if t.looks[e] < LOOK_CAP {
                t.looks[e] += 1;
            }
            t.stamp[e] = t.ticks;
            if t.in_tier[e] {
                self.stats.hits += 1;
                continue;
            }
            self.stats.misses += 1;
            t.uses[e] = t.uses[e].saturating_add(1);
            if t.uses[e] >= promote && t.slots > 0 {
                t.uses[e] = 0;
                if t.members < t.slots {
                    t.in_tier[e] = true;
                    t.members += 1;
                    self.stats.promotions += 1;
                    self.stats.members += 1;
                } else {
                    // The member that gives way first and is not routed this step.
                    let victim = (0..n)
                        .filter(|&v| t.in_tier[v] && !busy(v))
                        .min_by(|&a, &b| {
                            if yields_before(t.looks[a], t.stamp[a], t.looks[b], t.stamp[b]) {
                                std::cmp::Ordering::Less
                            } else if yields_before(t.looks[b], t.stamp[b], t.looks[a], t.stamp[a])
                            {
                                std::cmp::Ordering::Greater
                            } else {
                                a.cmp(&b)
                            }
                        });
                    match victim {
                        Some(v)
                            if yields_before(t.looks[v], t.stamp[v], t.looks[e], t.stamp[e]) =>
                        {
                            t.in_tier[v] = false;
                            t.in_tier[e] = true;
                            self.stats.demotions += 1;
                            self.stats.promotions += 1;
                            release.push(v);
                        }
                        _ => self.stats.refused += 1,
                    }
                }
            }
            if !t.in_tier[e] {
                cold_now.push(e);
            }
        }
        for &e in &t.cold_pending {
            if !t.in_tier[e] && !busy(e) && !release.contains(&e) {
                release.push(e);
            }
        }
        t.cold_pending = cold_now;
        self.stats.releases += release.len() as u64;
        release
    }

    /// Whether expert `e` of `layer` is a member now.
    pub fn is_member(&self, layer: usize, e: usize) -> bool {
        matches!(self.layers.get(layer), Some(Some(t)) if t.in_tier.get(e).copied().unwrap_or(false))
    }

    /// Adds bytes the OS accepted back to the counters.
    pub fn add_released_bytes(&mut self, bytes: u64) {
        self.stats.released_bytes = self.stats.released_bytes.saturating_add(bytes);
    }

    /// Counters so far.
    pub fn stats(&self) -> TierStats {
        let members = self.layers.iter().flatten().map(|t| t.members as u64).sum();
        TierStats {
            members,
            ..self.stats
        }
    }
}

/// BSL-10: parses a profile (`{"format": "nexus-expert-profile-v1", "layers": {"<layer>": [expert ids, most routed
/// first]}}`) into `(layer, ranked ids)` pairs. Ids are range-checked later by [`TierPolicy::seed`].
///
/// # Errors
/// A fixed message for a wrong format tag, an unknown top-level key, a non-numeric layer key or a non-integer id
/// (CWE-20). At most 4,096 layers and 65,536 ids a layer are accepted (CWE-400).
pub fn parse_profile(text: &str) -> std::result::Result<Vec<(usize, Vec<usize>)>, &'static str> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| "profile is not JSON")?;
    let obj = v.as_object().ok_or("profile must be a JSON object")?;
    for k in obj.keys() {
        if !matches!(k.as_str(), "format" | "layers" | "source" | "tokens") {
            return Err("profile has an unknown key");
        }
    }
    if obj.get("format").and_then(|f| f.as_str()) != Some(PROFILE_FORMAT) {
        return Err("profile format must be nexus-expert-profile-v1");
    }
    let layers = obj
        .get("layers")
        .and_then(|l| l.as_object())
        .ok_or("profile needs a layers object")?;
    if layers.len() > 4096 {
        return Err("profile has too many layers");
    }
    let mut out = Vec::with_capacity(layers.len());
    for (k, ids) in layers {
        let layer: usize = k
            .parse()
            .map_err(|_| "profile layer keys must be numbers")?;
        let ids = ids.as_array().ok_or("profile layer must be a list")?;
        if ids.len() > 65_536 {
            return Err("profile layer has too many ids");
        }
        let mut ranked = Vec::with_capacity(ids.len());
        for id in ids {
            let e = id.as_u64().ok_or("profile ids must be whole numbers")?;
            ranked.push(usize::try_from(e).map_err(|_| "profile id too large")?);
        }
        out.push((layer, ranked));
    }
    out.sort_by_key(|(l, _)| *l);
    Ok(out)
}

/// Reads and parses a profile file (see [`parse_profile`]).
///
/// # Errors
/// A fixed message when the file cannot be read, is larger than [`MAX_PROFILE_BYTES`], or does not parse.
pub fn read_profile(
    path: &std::path::Path,
) -> std::result::Result<Vec<(usize, Vec<usize>)>, &'static str> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|_| "profile file cannot be opened")?;
    let mut text = String::new();
    // SECURITY: read at most the cap plus one byte so an oversized file is refused, not buffered (CWE-400).
    f.take(MAX_PROFILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|_| "profile file is not UTF-8 text")?;
    if text.len() as u64 > MAX_PROFILE_BYTES {
        return Err("profile file is larger than 4 MiB");
    }
    parse_profile(&text)
}

/// The routing trace (`NEXUS_EXPERT_TRACE=<new file>`): one line per routing step, `layer e1 e2 ...`, for the
/// offline simulator and the profile builder (`scripts/research/bsl9_tier_sim.py`). Independent of the tier.
pub struct RoutingTrace {
    out: std::io::BufWriter<std::fs::File>,
    lines: u64,
}

impl RoutingTrace {
    /// Creates the trace file named by `NEXUS_EXPERT_TRACE`, or `None` when unset or when it cannot be created
    /// (one log line).
    ///
    /// # Security
    /// `create_new` refuses an existing path, including a planted symlink at the final component (CWE-73 / CWE-59);
    /// the file is private to the user on Unix (mode 0600).
    pub fn from_env() -> Option<Self> {
        let path = std::env::var_os("NEXUS_EXPERT_TRACE").filter(|p| !p.is_empty())?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(std::path::Path::new(&path)) {
            Ok(f) => Some(Self {
                out: std::io::BufWriter::new(f),
                lines: 0,
            }),
            Err(_) => {
                eprintln!("[nexus-runtime] NEXUS_EXPERT_TRACE ignored: the file could not be created (it must not exist yet)");
                None
            }
        }
    }

    /// Appends one routing step; silently stops after [`MAX_TRACE_LINES`].
    pub fn record(&mut self, layer: usize, experts: &[usize]) {
        if self.lines >= MAX_TRACE_LINES {
            return;
        }
        self.lines += 1;
        let mut line = layer.to_string();
        for e in experts {
            line.push(' ');
            line.push_str(&e.to_string());
        }
        line.push('\n');
        let _ = self.out.write_all(line.as_bytes());
    }

    /// Writes buffered lines out.
    pub fn flush(&mut self) {
        let _ = self.out.flush();
    }
}

impl Drop for RoutingTrace {
    fn drop(&mut self) {
        self.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_is_range_checked_and_off_values_refuse() {
        let c = TierConfig::parse(Some("512"), Some("4"), Some("0"), Some("0"), 0).unwrap();
        assert_eq!(
            c,
            TierConfig {
                budget_bytes: 512 << 20,
                promote_uses: 4,
                half_life: 0,
                release: ReleaseMode::Off
            }
        );
        let d = TierConfig::parse(None, None, None, None, 16 << 30).unwrap();
        assert_eq!(
            (d.budget_bytes, d.promote_uses, d.half_life, d.release),
            (4 << 30, 1, 32, ReleaseMode::Cold)
        );
        assert!(TierConfig::parse(Some("1"), None, None, None, 0).is_err());
        assert!(TierConfig::parse(Some("abc"), None, None, None, 0).is_err());
        assert!(TierConfig::parse(None, Some("0"), None, None, 0).is_err());
        assert!(TierConfig::parse(None, None, Some("-1"), None, 0).is_err());
        assert!(TierConfig::parse(None, None, None, Some("all"), 0).is_err());
    }

    #[test]
    fn promotes_after_uses_and_releases_cold_experts_next_step() {
        // One layer, 8 experts, 2 places, promote after 3 uses, no decay.
        let mut p = TierPolicy::new(&[8], &[2], 3, 0);
        assert!(p.observe(0, &[1, 2]).is_empty());
        // 1 and 2 were used from the file; step two routes 1 again, so only 2 is released.
        assert_eq!(p.observe(0, &[1, 3]), vec![2]);
        // Third use of 1 promotes it: never released while a member.
        assert_eq!(p.observe(0, &[1]), vec![3]);
        assert!(p.is_member(0, 1));
        assert!(p.observe(0, &[4]).is_empty());
        assert_eq!(p.observe(0, &[1]), vec![4]);
        let s = p.stats();
        assert_eq!((s.promotions, s.members, s.hits), (1, 1, 1));
    }

    #[test]
    fn full_layer_swaps_out_the_least_looked_member_but_never_a_busy_one() {
        let mut p = TierPolicy::new(&[6], &[2], 2, 0);
        // Fill: 0 (looked 4x) and 1 (looked 2x).
        for _ in 0..4 {
            p.observe(0, &[0]);
        }
        p.observe(0, &[1]);
        p.observe(0, &[1]);
        assert!(p.is_member(0, 0) && p.is_member(0, 1));
        // Expert 5 earns a try on its second use. Member 1 is routed in the same step (busy), and member 0 has more
        // lookups (4) than the newcomer (2), so the admission is refused.
        p.observe(0, &[5, 1]);
        let r = p.observe(0, &[5, 1]);
        assert!(!p.is_member(0, 5) && p.is_member(0, 1) && p.is_member(0, 0));
        assert!(!r.contains(&1) && !r.contains(&0));
        assert_eq!(p.stats().refused, 1);
        // Routed alone, 5 tries again two uses later with 4 lookups: 0 and 1 also have 4, and 0 was used longest ago,
        // so 0 gives way.
        for _ in 0..4 {
            p.observe(0, &[5]);
        }
        assert!(
            p.is_member(0, 5) && !p.is_member(0, 0) && p.is_member(0, 1),
            "the oldest equal member gives way"
        );
        assert_eq!(p.stats().demotions, 1);
    }

    #[test]
    fn half_life_lets_the_tier_follow_a_topic_change() {
        // Topic A uses experts 0..4, topic B uses 4..8; 4 places; decay every 16 steps.
        let mut p = TierPolicy::new(&[8], &[4], 3, 16);
        for _ in 0..200 {
            p.observe(0, &[0, 1, 2, 3]);
        }
        let h0 = p.stats().hits;
        let mut released = Vec::new();
        for _ in 0..200 {
            released.extend(p.observe(0, &[4, 5, 6, 7]));
        }
        let topic_b_hits = p.stats().hits - h0;
        assert!(
            topic_b_hits > 600,
            "the tier moves to topic B within a few dozen steps: {topic_b_hits}"
        );
        assert!((4..8).all(|e| p.is_member(0, e)) && (0..4).all(|e| !p.is_member(0, e)));
        // Every topic A member was handed back once it was given up.
        assert!((0..4).all(|e| released.contains(&e)));
    }

    #[test]
    fn seeds_from_a_profile_and_ignores_bad_ids() {
        let prof =
            parse_profile(r#"{"format":"nexus-expert-profile-v1","layers":{"1":[3,99,3,2,1]}}"#)
                .unwrap();
        assert_eq!(prof, vec![(1, vec![3, 99, 3, 2, 1])]);
        let mut p = TierPolicy::new(&[0, 4], &[0, 2], 12, 128);
        assert_eq!(p.seed(1, &prof[0].1), 2);
        assert!(p.is_member(1, 3) && p.is_member(1, 2) && !p.is_member(1, 1));
        assert_eq!(p.seed(0, &[0]), 0, "not a MoE layer");
        assert_eq!(p.seed(7, &[0]), 0, "no such layer");
        assert!(p.observe(1, &[3]).is_empty());
        assert_eq!(p.stats().hits, 1);
        assert!(parse_profile(r#"{"format":"other","layers":{}}"#).is_err());
        assert!(
            parse_profile(r#"{"format":"nexus-expert-profile-v1","layers":{"x":[1]}}"#).is_err()
        );
        assert!(
            parse_profile(r#"{"format":"nexus-expert-profile-v1","layers":{"1":[-1]}}"#).is_err()
        );
        assert!(
            parse_profile(r#"{"format":"nexus-expert-profile-v1","layers":{},"evil":1}"#).is_err()
        );
    }

    #[test]
    fn slots_split_the_budget_over_moe_layers() {
        let s = TierPolicy::slots_for_budget(1000, &[0, 8, 8, 4], &[0, 100, 50, 10]);
        // 333 bytes a MoE layer: 3 of 100, 6 of 50, all 4 of 10.
        assert_eq!(s, vec![0, 3, 6, 4]);
        assert_eq!(
            TierPolicy::slots_for_budget(1000, &[0, 0], &[0, 0]),
            vec![0, 0]
        );
    }

    #[test]
    fn out_of_range_ids_and_layers_are_ignored() {
        let mut p = TierPolicy::new(&[4], &[1], 1, 0);
        assert!(p.observe(0, &[9]).is_empty());
        assert!(p.observe(3, &[1]).is_empty());
        assert_eq!(p.stats().misses, 0);
    }
}
