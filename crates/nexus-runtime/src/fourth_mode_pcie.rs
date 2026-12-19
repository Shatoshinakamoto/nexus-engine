// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_pcie.rs
// @security NIST SP 800-53 SC-5 / SI-10 / SI-7 / AU-10, OWASP ASVS L2 V5.1, CWE-20 / CWE-400 / CWE-345 / CWE-770
// Purpose: Fourth Model Mode Domains I-II logic that sits next to a GPU but does not need one to be
//          checked (opt-in; nothing in the default runtime path calls it). Built 2026-12-12.
//   CAP-022 / grid column 6  PCIe congestion valve ([`CongestionValve`]) + adaptive host-CPU fallback
//                            ([`execute_cold_cell`]): when the DMA queue latency passes 2 ms the cold cell runs
//                            on the host and only the `d_model * 2` byte f16 output vector crosses the link.
//   CAP-021                  NUMA-aware hybrid CPU + iGPU + dGPU + NPU placement map ([`plan_placement`],
//                            [`run_layer_parallel`]).
//   Grid A topic 9           three-tier VRAM-L1 / DRAM-L2 / NVMe-L3 waterfall cache ([`WaterfallCache`]).
//   CAP-057                  parallel LAN swarm sweeping: weighted contiguous slice partition, per-node sweep with
//                            zero per-token traffic, Merkle-CRDT merge of the findings ledgers at the end
//                            ([`plan_lan_partition`], [`LedgerExport`], [`serve_export`], [`fetch_export`]).
// HONEST SCOPE: the PCIe probe, the VRAM tier and the iGPU / dGPU / NPU engines are TRAITS here. The tests drive
//          them with scripted stand-ins that run the same math on the CPU. No GPU device is created or touched
//          (owner rule 2026-12-01). Real DMA-queue latency, real VRAM and real adapters are PC checks FM-PC-33.
// Inputs:  numbers, tiles, findings, TCP bytes from LAN peers (untrusted: length-capped, SHA-256 checked).
// Dependencies: sha2/hex/serde_json (already in the crate). No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::fourth_mode::SweepFinding;
use crate::fourth_mode_grid::TopicTile;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

// =============================================================================
// CAP-022: PCIe link, congestion valve, host-CPU fallback
// =============================================================================

/// A PCIe link as sysfs reports it (`current_link_speed`, `current_link_width`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PcieLink {
    pub gts: f64,
    pub lanes: u16,
}

impl PcieLink {
    /// Parses sysfs text such as `"16.0 GT/s PCIe"` and `"16"`. Fails closed on anything else.
    pub fn parse_sysfs(speed: &str, width: &str) -> Result<Self> {
        // SECURITY: strict allow-list of generations and widths; sysfs text is not trusted blindly (CWE-20).
        let gts: f64 = speed
            .split_whitespace()
            .next()
            .ok_or_else(|| bad("empty link speed"))?
            .parse()
            .map_err(|_| bad("link speed not a number"))?;
        if ![2.5, 5.0, 8.0, 16.0, 32.0, 64.0].contains(&gts) {
            return Err(bad("unknown PCIe transfer rate"));
        }
        let lanes: u16 = width
            .trim()
            .parse()
            .map_err(|_| bad("link width not a number"))?;
        if ![1, 2, 4, 8, 12, 16, 32].contains(&lanes) {
            return Err(bad("unknown PCIe link width"));
        }
        Ok(Self { gts, lanes })
    }
    /// PCIe generation (3 = 8 GT/s, 4 = 16 GT/s, 5 = 32 GT/s ...).
    pub fn generation(&self) -> u8 {
        match self.gts as u32 {
            2 => 1,
            5 => 2,
            8 => 3,
            16 => 4,
            32 => 5,
            _ => 6,
        }
    }
    /// Raw one-direction payload bandwidth in GB/s after line coding (8b/10b below gen 3, 128b/130b above).
    pub fn gb_per_s(&self) -> f64 {
        let eff = if self.gts <= 5.0 { 0.8 } else { 128.0 / 130.0 };
        self.gts * eff / 8.0 * f64::from(self.lanes)
    }
    /// Reads the link of one PCI device directory (Linux). `None` when sysfs has no such files.
    pub fn read_sysfs(dev_dir: &std::path::Path) -> Option<Self> {
        let s = std::fs::read_to_string(dev_dir.join("current_link_speed")).ok()?;
        let w = std::fs::read_to_string(dev_dir.join("current_link_width")).ok()?;
        Self::parse_sysfs(&s, &w).ok()
    }
}

/// Source of the DMA queue latency in milliseconds. The real one is a driver counter (PC check);
/// tests use scripted values.
pub trait DmaQueueProbe {
    fn queue_latency_ms(&mut self) -> f64;
}

/// Where a cold cell runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// Cell is streamed over PCIe and runs on the device.
    Device,
    /// Cell runs in place on the host CPU; only the output vector crosses the link.
    Host,
}

/// Hysteretic backpressure valve: switches to [`Route::Host`] when the smoothed DMA queue latency passes
/// `threshold_ms` (2 ms) and back to [`Route::Device`] only after it falls under half of it.
#[derive(Debug, Clone)]
pub struct CongestionValve {
    pub threshold_ms: f64,
    alpha: f64,
    ema: Option<f64>,
    route: Route,
}

impl CongestionValve {
    pub fn new(threshold_ms: f64) -> Result<Self> {
        if !threshold_ms.is_finite() || threshold_ms <= 0.0 {
            return Err(bad("threshold must be a positive number of milliseconds"));
        }
        Ok(Self {
            threshold_ms,
            alpha: 0.5,
            ema: None,
            route: Route::Device,
        })
    }
    /// Takes one probe sample and returns the route for the next cell.
    pub fn observe(&mut self, probe: &mut dyn DmaQueueProbe) -> Route {
        let raw = probe.queue_latency_ms();
        // SECURITY: a NaN / negative / absurd reading from a broken counter must not hold the valve open
        // on the device path; treat it as congested and fail to the host (fail closed, CWE-20).
        let sample = if raw.is_finite() && raw >= 0.0 {
            raw
        } else {
            self.threshold_ms * 4.0
        };
        let e = match self.ema {
            None => sample,
            Some(p) => self.alpha * sample + (1.0 - self.alpha) * p,
        };
        self.ema = Some(e);
        match self.route {
            Route::Device if e > self.threshold_ms => self.route = Route::Host,
            Route::Host if e < self.threshold_ms * 0.5 => self.route = Route::Device,
            _ => {}
        }
        self.route
    }
    pub fn route(&self) -> Route {
        self.route
    }
}

/// Counts what crosses the link.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LinkMeter {
    pub bytes_over_link: u64,
    pub cells_on_device: u64,
    pub cells_on_host: u64,
}

/// IEEE 754 binary16 bits of `v` (round to nearest even). Written out here so no new crate is needed.
pub fn f32_to_f16_bits(v: f32) -> u16 {
    let b = v.to_bits();
    let sign = ((b >> 16) & 0x8000) as u16;
    let exp = ((b >> 23) & 0xFF) as i32;
    let man = b & 0x007F_FFFF;
    if exp == 0xFF {
        return sign | 0x7C00 | if man != 0 { 0x0200 } else { 0 };
    }
    let e = exp - 127 + 15;
    if e >= 0x1F {
        return sign | 0x7C00;
    }
    if e <= 0 {
        if e < -10 {
            return sign;
        }
        let m = (man | 0x0080_0000) >> (1 - e);
        let round = (m >> 12) & 1;
        let sticky = m & 0x0FFF != 0;
        let mut h = (m >> 13) as u16;
        if round == 1 && (sticky || h & 1 == 1) {
            h += 1;
        }
        return sign | h;
    }
    let mut h = ((e as u32) << 10 | (man >> 13)) as u16;
    let round = (man >> 12) & 1;
    let sticky = man & 0x0FFF != 0;
    if round == 1 && (sticky || h & 1 == 1) {
        h += 1;
    }
    sign | h
}

/// Inverse of [`f32_to_f16_bits`].
pub fn f16_bits_to_f32(h: u16) -> f32 {
    let sign = ((h & 0x8000) as u32) << 16;
    let exp = ((h >> 10) & 0x1F) as u32;
    let man = (h & 0x03FF) as u32;
    let bits = if exp == 0 {
        if man == 0 {
            sign
        } else {
            let mut e = 127 - 15 + 1;
            let mut m = man;
            while m & 0x0400 == 0 {
                m <<= 1;
                e -= 1;
            }
            sign | ((e as u32) << 23) | ((m & 0x03FF) << 13)
        }
    } else if exp == 0x1F {
        sign | 0x7F80_0000 | (man << 13)
    } else {
        sign | ((exp + 127 - 15) << 23) | (man << 13)
    };
    f32::from_bits(bits)
}

/// Runs one cold cell (`y = cell · x`) on the route the valve chose.
/// * `Device`: the whole cell crosses the link (`rows * cols * 4` bytes), the device computes `y`.
/// * `Host`: the host computes `y` in place; only `rows * 2` bytes (f16 output vector) cross the link.
///
/// Returns `y` as f16 bits in both cases so the two routes are comparable.
pub fn execute_cold_cell(
    cell: &TopicTile,
    x: &[f32],
    route: Route,
    link: &mut LinkMeter,
) -> Result<Vec<u16>> {
    if x.len() != cell.cols {
        return Err(bad("input length must equal cell columns"));
    }
    if x.iter().any(|v| !v.is_finite()) || cell.data.iter().any(|v| !v.is_finite()) {
        return Err(bad("non-finite value"));
    }
    // The math is identical on both routes (the "device" is the same CPU code in this stand-in).
    let y: Vec<u16> = (0..cell.rows)
        .map(|r| {
            let acc: f64 = cell
                .row(r)
                .iter()
                .zip(x)
                .map(|(a, b)| f64::from(*a) * f64::from(*b))
                .sum();
            f32_to_f16_bits(acc as f32)
        })
        .collect();
    match route {
        Route::Device => {
            link.bytes_over_link += (cell.rows * cell.cols * 4) as u64;
            link.cells_on_device += 1;
        }
        Route::Host => {
            link.bytes_over_link += (cell.rows * 2) as u64;
            link.cells_on_host += 1;
        }
    }
    Ok(y)
}

// =============================================================================
// CAP-021: heterogeneous placement map
// =============================================================================

/// A compute engine of the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Engine {
    /// CPU cores of one NUMA node.
    Cpu {
        numa: u8,
    },
    IGpu,
    DGpu,
    Npu,
}

/// Which engine takes which kind of work in one layer pass.
#[derive(Debug, Clone, PartialEq)]
pub struct Placement {
    /// `SEG 3` core trunk attention.
    pub attention: Engine,
    /// O(1) SSM state scans.
    pub ssm: Engine,
    /// Streamed cold micro-cells: one CPU group per NUMA node.
    pub cold: Vec<Engine>,
}

/// Decides the placement. Attention -> dGPU, else iGPU, else first CPU node. SSM scans -> NPU, else iGPU
/// (when the iGPU is not already carrying attention), else CPU. Cold cells -> every CPU NUMA node.
pub fn plan_placement(engines: &[Engine]) -> Result<Placement> {
    let cpus: Vec<Engine> = engines
        .iter()
        .copied()
        .filter(|e| matches!(e, Engine::Cpu { .. }))
        .collect();
    if cpus.is_empty() {
        return Err(bad("a machine needs at least one CPU node"));
    }
    let has = |e: Engine| engines.contains(&e);
    let attention = if has(Engine::DGpu) {
        Engine::DGpu
    } else if has(Engine::IGpu) {
        Engine::IGpu
    } else {
        cpus[0]
    };
    let ssm = if has(Engine::Npu) {
        Engine::Npu
    } else if has(Engine::IGpu) && attention != Engine::IGpu {
        Engine::IGpu
    } else {
        cpus[0]
    };
    let mut cold = cpus;
    cold.sort();
    cold.dedup();
    Ok(Placement {
        attention,
        ssm,
        cold,
    })
}

/// Result of one parallel layer pass.
#[derive(Debug, Clone, PartialEq)]
pub struct LayerReport {
    pub attention_out: Vec<f32>,
    pub ssm_out: Vec<f32>,
    pub cold_out: Vec<f32>,
    /// Engines that executed something (no assigned engine may sit idle).
    pub busy: Vec<Engine>,
}

/// Runs the three kinds of work of one layer concurrently on the placed engines. Each engine function is
/// a closure so the real device back-ends plug in on the PC; the stand-ins run the same math on CPU threads.
/// Cold cells are split by home NUMA node (`cell index % nodes`), so no node reads another node's cells.
pub fn run_layer_parallel(
    p: &Placement,
    attention: &(dyn Fn(Engine) -> Vec<f32> + Sync),
    ssm: &(dyn Fn(Engine) -> Vec<f32> + Sync),
    cold_cells: &[Vec<f32>],
    cold: &(dyn Fn(Engine, &[f32]) -> f32 + Sync),
) -> LayerReport {
    let nodes = p.cold.len().max(1);
    let (a, s, parts) = std::thread::scope(|sc| {
        let ha = sc.spawn(|| attention(p.attention));
        let hs = sc.spawn(|| ssm(p.ssm));
        let hc: Vec<_> = p
            .cold
            .iter()
            .enumerate()
            .map(|(n, e)| {
                let e = *e;
                sc.spawn(move || {
                    cold_cells
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| i % nodes == n)
                        .map(|(i, c)| (i, cold(e, c)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let parts: Vec<Vec<(usize, f32)>> = hc
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect();
        (
            ha.join().unwrap_or_default(),
            hs.join().unwrap_or_default(),
            parts,
        )
    });
    let mut cold_out = vec![0f32; cold_cells.len()];
    for (i, v) in parts.into_iter().flatten() {
        cold_out[i] = v;
    }
    let mut busy = vec![p.attention, p.ssm];
    busy.extend(p.cold.iter().copied());
    busy.sort();
    busy.dedup();
    LayerReport {
        attention_out: a,
        ssm_out: s,
        cold_out,
        busy,
    }
}

// =============================================================================
// Grid A topic 9: VRAM-L1 / DRAM-L2 / NVMe-L3 waterfall cache
// =============================================================================

/// The cold tier (NVMe in production; a byte vector in the topic tile builder, a file in tests).
pub trait ColdStore {
    fn put(&mut self, id: u32, bytes: &[u8]) -> Result<()>;
    fn get(&mut self, id: u32) -> Result<Vec<u8>>;
}

/// In-memory cold tier.
#[derive(Default)]
pub struct MemColdStore(HashMap<u32, Vec<u8>>);

impl ColdStore for MemColdStore {
    fn put(&mut self, id: u32, bytes: &[u8]) -> Result<()> {
        self.0.insert(id, bytes.to_vec());
        Ok(())
    }
    fn get(&mut self, id: u32) -> Result<Vec<u8>> {
        self.0
            .get(&id)
            .cloned()
            .ok_or_else(|| bad("cell not in cold tier"))
    }
}

/// One-directory file cold tier (the NVMe tier).
pub struct FileColdStore {
    dir: std::path::PathBuf,
}

impl FileColdStore {
    pub fn new(dir: &std::path::Path) -> Result<Self> {
        std::fs::create_dir_all(dir).map_err(|e| bad(format!("cold dir: {e}")))?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }
}

impl ColdStore for FileColdStore {
    fn put(&mut self, id: u32, bytes: &[u8]) -> Result<()> {
        // SECURITY: the file name is built from a u32 only, never from caller text (CWE-22).
        std::fs::write(self.dir.join(format!("cell_{id}.bin")), bytes)
            .map_err(|e| bad(format!("cold write: {e}")))
    }
    fn get(&mut self, id: u32) -> Result<Vec<u8>> {
        std::fs::read(self.dir.join(format!("cell_{id}.bin")))
            .map_err(|e| bad(format!("cold read: {e}")))
    }
}

/// The L1 (device) tier. [`HostTier`] keeps cells in host memory (the cloud stand-in);
/// `fourth_mode_webgpu_paging::GpuTier` keeps them in a real GPU storage-buffer page pool (PC, opt-in).
pub trait DeviceTier {
    fn contains(&self, id: u32) -> bool;
    fn read(&mut self, id: u32) -> Result<Vec<u8>>;
    fn write(&mut self, id: u32, bytes: &[u8]) -> Result<()>;
    fn take(&mut self, id: u32) -> Result<Vec<u8>>;
    fn ids(&self) -> Vec<u32>;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Host-memory L1 tier (stand-in for VRAM when no GPU is allowed).
#[derive(Default)]
pub struct HostTier(BTreeMap<u32, Vec<u8>>);

impl DeviceTier for HostTier {
    fn contains(&self, id: u32) -> bool {
        self.0.contains_key(&id)
    }
    fn read(&mut self, id: u32) -> Result<Vec<u8>> {
        self.0
            .get(&id)
            .cloned()
            .ok_or_else(|| bad("cell not in L1"))
    }
    fn write(&mut self, id: u32, bytes: &[u8]) -> Result<()> {
        self.0.insert(id, bytes.to_vec());
        Ok(())
    }
    fn take(&mut self, id: u32) -> Result<Vec<u8>> {
        self.0.remove(&id).ok_or_else(|| bad("cell not in L1"))
    }
    fn ids(&self) -> Vec<u32> {
        self.0.keys().copied().collect()
    }
    fn len(&self) -> usize {
        self.0.len()
    }
}

/// Which tier a cell is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    L1Device,
    L2Dram,
    L3Nvme,
}

/// Exclusive three-tier cache. A cell lives in exactly one tier. Heat = `velocity * (1 + frequency)`:
/// hot cells rise toward L1, the coldest cell of a full tier is demoted one level.
pub struct WaterfallCache {
    cap_l1: usize,
    cap_l2: usize,
    l1: Box<dyn DeviceTier>,
    l2: BTreeMap<u32, Vec<u8>>,
    cold: Box<dyn ColdStore>,
    heat: HashMap<u32, (f32, u32)>,
    known: BTreeMap<u32, usize>,
}

impl WaterfallCache {
    pub fn new(cap_l1: usize, cap_l2: usize, cold: Box<dyn ColdStore>) -> Result<Self> {
        Self::with_device_tier(cap_l1, cap_l2, cold, Box::new(HostTier::default()))
    }
    /// Same cache with a caller-chosen L1 tier (for example a GPU page pool on the PC).
    pub fn with_device_tier(
        cap_l1: usize,
        cap_l2: usize,
        cold: Box<dyn ColdStore>,
        l1: Box<dyn DeviceTier>,
    ) -> Result<Self> {
        if cap_l1 == 0 || cap_l2 == 0 || cap_l1 > 1 << 20 || cap_l2 > 1 << 22 {
            return Err(bad("tier capacities must be 1..=limits"));
        }
        Ok(Self {
            cap_l1,
            cap_l2,
            l1,
            l2: BTreeMap::new(),
            cold,
            heat: HashMap::new(),
            known: BTreeMap::new(),
        })
    }
    fn score(&self, id: u32) -> f32 {
        let (v, f) = self.heat.get(&id).copied().unwrap_or((0.0, 0));
        v * (1.0 + f as f32)
    }
    /// Records activation velocity for a cell (rising = recently more active).
    pub fn observe(&mut self, id: u32, velocity: f32) {
        let e = self.heat.entry(id).or_insert((0.0, 0));
        e.0 = if velocity.is_finite() {
            velocity.max(0.0)
        } else {
            0.0
        };
        e.1 = e.1.saturating_add(1);
    }
    pub fn tier_of(&self, id: u32) -> Option<Tier> {
        if self.l1.contains(id) {
            Some(Tier::L1Device)
        } else if self.l2.contains_key(&id) {
            Some(Tier::L2Dram)
        } else if self.known.contains_key(&id) {
            Some(Tier::L3Nvme)
        } else {
            None
        }
    }
    /// Inserts a new cell into the cold tier (every cell starts on NVMe).
    pub fn insert_cold(&mut self, id: u32, bytes: &[u8]) -> Result<()> {
        self.cold.put(id, bytes)?;
        self.known.insert(id, bytes.len());
        Ok(())
    }
    /// Reads a cell, promoting it one tier when it is hotter than the coldest resident of the tier above.
    pub fn get(&mut self, id: u32) -> Result<Vec<u8>> {
        match self.tier_of(id) {
            None => Err(bad("unknown cell")),
            Some(Tier::L1Device) => self.l1.read(id),
            Some(Tier::L2Dram) => {
                let b = self.l2[&id].clone();
                self.maybe_promote_l2(id)?;
                Ok(b)
            }
            Some(Tier::L3Nvme) => {
                let b = self.cold.get(id)?;
                if b.len() != self.known[&id] {
                    return Err(bad("cold cell length changed"));
                }
                self.promote_l3(id, &b)?;
                Ok(b)
            }
        }
    }
    fn promote_l3(&mut self, id: u32, b: &[u8]) -> Result<()> {
        if self.l2.len() >= self.cap_l2 {
            let victim = *self
                .l2
                .keys()
                .min_by(|a, c| self.score(**a).total_cmp(&self.score(**c)).then(a.cmp(c)))
                .unwrap();
            if self.score(victim) > self.score(id) {
                return Ok(()); // the cell stays on NVMe; the resident is hotter
            }
            let vb = self.l2.remove(&victim).unwrap();
            self.cold.put(victim, &vb)?;
        }
        self.l2.insert(id, b.to_vec());
        Ok(())
    }
    fn maybe_promote_l2(&mut self, id: u32) -> Result<()> {
        if self.l1.len() >= self.cap_l1 {
            let ids = self.l1.ids();
            let victim = *ids
                .iter()
                .min_by(|a, c| self.score(**a).total_cmp(&self.score(**c)).then(a.cmp(c)))
                .ok_or_else(|| bad("empty L1"))?;
            if self.score(victim) >= self.score(id) {
                return Ok(());
            }
            let vb = self.l1.take(victim)?;
            self.l2.insert(victim, vb);
        }
        if let Some(b) = self.l2.remove(&id) {
            self.l1.write(id, &b)?;
        }
        Ok(())
    }
    /// Clamps the DRAM tier so that its resident bytes fit in `free_pages` 4 KiB pages (no swap).
    /// Returns the new L2 capacity in cells; excess cells are demoted to the cold tier.
    pub fn clamp_to_free_pages(&mut self, free_pages: usize, cell_bytes: usize) -> Result<usize> {
        if cell_bytes == 0 {
            return Err(bad("cell size must be positive"));
        }
        let cells = ((free_pages * 4096) / cell_bytes).max(1);
        self.cap_l2 = cells;
        while self.l2.len() > self.cap_l2 {
            let victim = *self
                .l2
                .keys()
                .min_by(|a, c| self.score(**a).total_cmp(&self.score(**c)).then(a.cmp(c)))
                .unwrap();
            let vb = self.l2.remove(&victim).unwrap();
            self.cold.put(victim, &vb)?;
        }
        Ok(self.cap_l2)
    }
    pub fn resident(&self) -> (usize, usize) {
        (self.l1.len(), self.l2.len())
    }
}

// =============================================================================
// CAP-057: parallel LAN swarm sweeping
// =============================================================================

/// A contiguous inclusive slice range owned by one node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRange {
    pub node: String,
    pub first: usize,
    pub last: usize,
}

/// Splits `total_slices` (1-based ids `1..=total`) over nodes in proportion to `weight`. Ranges are contiguous,
/// disjoint, cover every slice exactly once, and every node with weight > 0 gets at least one slice.
pub fn plan_lan_partition(nodes: &[(&str, u32)], total_slices: usize) -> Result<Vec<NodeRange>> {
    if nodes.is_empty()
        || nodes.len() > 256
        || total_slices < nodes.len()
        || total_slices > 10_000_000
    {
        return Err(bad("need 1..=256 nodes and at least one slice per node"));
    }
    if nodes
        .iter()
        .any(|(n, w)| *w == 0 || n.is_empty() || n.len() > 64)
    {
        return Err(bad("node names 1..=64 chars and weights > 0"));
    }
    let wsum: u64 = nodes.iter().map(|(_, w)| u64::from(*w)).sum();
    let mut out = Vec::new();
    let mut next = 1usize;
    let mut acc = 0u64;
    for (i, (name, w)) in nodes.iter().enumerate() {
        acc += u64::from(*w);
        let end = if i + 1 == nodes.len() {
            total_slices
        } else {
            ((total_slices as u64 * acc) / wsum) as usize
        };
        // keep at least one slice for every node still to come
        let end = end.max(next).min(total_slices - (nodes.len() - 1 - i));
        out.push(NodeRange {
            node: (*name).to_string(),
            first: next,
            last: end,
        });
        next = end + 1;
    }
    Ok(out)
}

/// A findings ledger as sent over the LAN: rows keyed by a content hash so that merging is a set union.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LedgerExport {
    pub rows: BTreeMap<String, SweepFinding>,
}

fn row_key(f: &SweepFinding) -> String {
    let mut h = Sha256::new();
    h.update(b"NEXUS_LAN_FINDING_V1:");
    h.update(serde_json::to_vec(f).unwrap_or_default());
    hex::encode(h.finalize())
}

impl LedgerExport {
    pub fn from_findings(findings: &[SweepFinding]) -> Self {
        Self {
            rows: findings.iter().map(|f| (row_key(f), f.clone())).collect(),
        }
    }
    /// Merkle-CRDT merge: union by content hash. Commutative, associative and idempotent.
    pub fn merge(&mut self, other: &LedgerExport) {
        for (k, v) in &other.rows {
            self.rows.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    /// Root over the sorted row keys; equal roots mean equal ledgers.
    pub fn root(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"NEXUS_LAN_LEDGER_ROOT_V1:");
        for k in self.rows.keys() {
            h.update(k.as_bytes());
        }
        hex::encode(h.finalize())
    }
    /// Re-derives every key; an export whose key does not match its row is refused.
    pub fn verify(&self) -> bool {
        self.rows.iter().all(|(k, f)| *k == row_key(f))
    }
}

const MAX_EXPORT_BYTES: u64 = 64 * 1024 * 1024;

/// Serves one export once on `127.0.0.1:0`-style address and returns the bound address. Frame:
/// `u64 BE length | 32-byte SHA-256 | JSON`. The server thread exits after one client.
pub fn serve_export(
    bind: SocketAddr,
    export: LedgerExport,
) -> Result<(SocketAddr, std::thread::JoinHandle<u64>)> {
    let l = TcpListener::bind(bind).map_err(|e| bad(format!("bind: {e}")))?;
    let addr = l.local_addr().map_err(|e| bad(format!("addr: {e}")))?;
    let body = serde_json::to_vec(&export).map_err(|e| bad(format!("encode: {e}")))?;
    let h = std::thread::spawn(move || {
        let Ok((mut s, _)) = l.accept() else { return 0 };
        let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
        let digest = Sha256::digest(&body);
        let mut n = 0u64;
        if s.write_all(&(body.len() as u64).to_be_bytes()).is_ok()
            && s.write_all(&digest).is_ok()
            && s.write_all(&body).is_ok()
        {
            n = 8 + 32 + body.len() as u64;
        }
        n
    });
    Ok((addr, h))
}

/// Fetches and verifies one export. Returns the export and the bytes received.
pub fn fetch_export(addr: SocketAddr) -> Result<(LedgerExport, u64)> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| bad(format!("connect: {e}")))?;
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| bad(format!("timeout: {e}")))?;
    let mut len = [0u8; 8];
    s.read_exact(&mut len)
        .map_err(|e| bad(format!("read length: {e}")))?;
    let len = u64::from_be_bytes(len);
    // SECURITY: a peer cannot make us allocate more than the cap (CWE-770).
    if len > MAX_EXPORT_BYTES {
        return Err(bad("export too large"));
    }
    let mut want = [0u8; 32];
    s.read_exact(&mut want)
        .map_err(|e| bad(format!("read digest: {e}")))?;
    let mut body = vec![0u8; len as usize];
    s.read_exact(&mut body)
        .map_err(|e| bad(format!("read body: {e}")))?;
    // SECURITY: integrity check before parsing (CWE-345).
    if Sha256::digest(&body).as_slice() != want {
        return Err(bad("export digest mismatch"));
    }
    let ex: LedgerExport =
        serde_json::from_slice(&body).map_err(|e| bad(format!("decode: {e}")))?;
    if !ex.verify() {
        return Err(bad("export row keys do not match their rows"));
    }
    Ok((ex, 8 + 32 + len))
}
