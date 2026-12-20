// =============================================================================
// File: crates/nexus-mesh/src/diloco.rs
// Purpose: OpenDiLoCo-style low-communication federated training of micro-cells (encyclopedia
//          CAP-212): each node runs H inner steps on its own data, then sends only a 1.58-bit
//          ternary pseudo-gradient ("outer delta") per cell, packed 5 trits per byte plus one f32
//          scale per 128 parameters (a 16 384-parameter cell = 3 277 + 512 bytes, under 4 KiB), signed by the node and carried in
//          an NXMF frame; the coordinator averages the deltas and applies an outer momentum step.
//          Error feedback keeps the quantisation error on the sender for the next round.
//          Cross-tenant exports need a DP receipt charged to the privacy ledger (CAP-213, dp.rs).
// Inputs:  local f32 parameters, signed outer-delta frames from peers (untrusted bytes).
// Outputs: signed outer-delta frames; the updated global parameters.
// Security controls: Ed25519 origin signature with domain separation (Purpose::OuterDelta,
//          NIST SC-13); round number inside the signature (no replay into another round,
//          CWE-294); trusted-origin allow-list (AC-3); strict decoding: trit bytes >= 243,
//          non-finite scales, wrong lengths and oversize cells are refused (CWE-20 / CWE-400).
// Dependencies: none beyond the crate (frame.rs, identity.rs, dp.rs).
// =============================================================================

use crate::frame::{self, FieldReader, FrameKind};
use crate::identity::{verify, MeshIdentity, Purpose};
use crate::skill::DpReceipt;
use crate::store::Store;
use crate::{MeshError, Result};

/// Parameters in one micro-cell (4 KiB at 2 bits per parameter of storage).
pub const CELL_PARAMS: usize = 16_384;
/// Default inner steps between outer syncs.
pub const DEFAULT_INNER_STEPS: u32 = 500;
/// Default outer sync interval (30 minutes).
pub const DEFAULT_OUTER_INTERVAL_MS: u64 = 30 * 60 * 1000;
/// Largest accepted outer-delta frame.
pub const MAX_FRAME: usize = 64 * 1024;

/// Parameters sharing one scale (128 scales per 16 384-parameter cell = 512 bytes).
pub const BLOCK: usize = 128;

/// A ternary-quantised delta: value_i = scales[i / BLOCK] * trit_i, trit in {-1, 0, 1}.
#[derive(Debug, Clone, PartialEq)]
pub struct TernaryDelta {
    /// Number of parameters.
    pub n: u32,
    /// Per-block scales (mean absolute value of the error-corrected delta in the block).
    pub scales: Vec<f32>,
    /// Trits packed five per byte in base 3 (digit = trit + 1).
    pub packed: Vec<u8>,
}

/// Packs trits five per byte (3^5 = 243 <= 256 values).
pub fn pack(trits: &[i8]) -> Vec<u8> {
    trits
        .chunks(5)
        .map(|c| c.iter().rev().fold(0u8, |acc, t| acc * 3 + (t + 1) as u8))
        .collect()
}

/// Unpacks `n` trits. Errors: `bad_trits` (byte >= 243 or wrong length).
pub fn unpack(packed: &[u8], n: usize) -> Result<Vec<i8>> {
    if packed.len() != n.div_ceil(5) {
        return Err(MeshError("bad_trits"));
    }
    let mut out = Vec::with_capacity(n);
    for &b in packed {
        if b >= 243 {
            return Err(MeshError("bad_trits"));
        }
        let mut v = b;
        for _ in 0..5 {
            if out.len() == n {
                break;
            }
            out.push((v % 3) as i8 - 1);
            v /= 3;
        }
    }
    Ok(out)
}

/// Quantises `delta + residual` to ternary with per-block absmean scales and stores the new
/// quantisation error back into `residual` (error feedback).
pub fn ternarize(delta: &[f32], residual: &mut [f32]) -> TernaryDelta {
    let x: Vec<f32> = delta
        .iter()
        .zip(residual.iter())
        .map(|(d, r)| d + r)
        .collect();
    let scales: Vec<f32> = x
        .chunks(BLOCK)
        .map(|b| b.iter().map(|v| v.abs()).sum::<f32>() / b.len() as f32)
        .collect();
    let trits: Vec<i8> = x
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let s = scales[i / BLOCK];
            if s > 0.0 {
                (v / s).round().clamp(-1.0, 1.0) as i8
            } else {
                0
            }
        })
        .collect();
    for (i, ((r, v), t)) in residual.iter_mut().zip(&x).zip(&trits).enumerate() {
        *r = v - scales[i / BLOCK] * *t as f32;
    }
    TernaryDelta {
        n: x.len() as u32,
        scales,
        packed: pack(&trits),
    }
}

impl TernaryDelta {
    /// Dequantises to f32. Errors: `bad_trits`, `bad_scales`.
    pub fn decode(&self) -> Result<Vec<f32>> {
        if self.scales.len() != (self.n as usize).div_ceil(BLOCK) {
            return Err(MeshError("bad_scales"));
        }
        Ok(unpack(&self.packed, self.n as usize)?
            .into_iter()
            .enumerate()
            .map(|(i, t)| t as f32 * self.scales[i / BLOCK])
            .collect())
    }
}

/// A verified outer delta from one node.
#[derive(Debug, Clone, PartialEq)]
pub struct OuterDelta {
    /// Cell id.
    pub cell_id: String,
    /// Outer round.
    pub round: u64,
    /// Origin node key.
    pub origin: [u8; 32],
    /// The quantised pseudo-gradient.
    pub delta: TernaryDelta,
    /// DP receipt when the delta left a tenant boundary.
    pub dp: Option<DpReceipt>,
}

fn body(cell: &str, round: u64, d: &TernaryDelta, dp: &[u8], origin: &[u8; 32]) -> Result<Vec<u8>> {
    let mut b = Vec::new();
    frame::put_field(&mut b, cell.as_bytes())?;
    frame::put_field(&mut b, &round.to_le_bytes())?;
    frame::put_field(&mut b, &d.n.to_le_bytes())?;
    let sc: Vec<u8> = d.scales.iter().flat_map(|v| v.to_le_bytes()).collect();
    frame::put_field(&mut b, &sc)?;
    frame::put_field(&mut b, &d.packed)?;
    frame::put_field(&mut b, dp)?;
    frame::put_field(&mut b, origin)?;
    Ok(b)
}

/// Seals an outer delta into a signed NXMF frame.
pub fn seal(
    id: &MeshIdentity,
    cell_id: &str,
    round: u64,
    d: &TernaryDelta,
    dp: Option<&DpReceipt>,
) -> Result<Vec<u8>> {
    if cell_id.is_empty() || cell_id.len() > 128 || d.n as usize > CELL_PARAMS {
        return Err(MeshError("bad_outer_delta"));
    }
    let dpb = match dp {
        Some(r) => serde_json::to_vec(r).map_err(|_| MeshError("encode"))?,
        None => vec![],
    };
    let mut b = body(cell_id, round, d, &dpb, &id.public_key())?;
    let sig = id.sign(Purpose::OuterDelta, &b);
    frame::put_field(&mut b, &sig)?;
    let out = frame::encode(FrameKind::OuterDelta, &b)?;
    crate::telemetry::emit(
        "mesh.diloco",
        cell_id,
        crate::telemetry::Kind::Progress,
        out.len() as f64,
        Some(f64::from(d.n)),
        true,
    );
    Ok(out)
}

fn arr<const N: usize>(b: &[u8]) -> Result<[u8; N]> {
    b.try_into().map_err(|_| MeshError("bad_outer_delta"))
}

/// Opens and verifies a frame for `expect_round` from a trusted origin.
///
/// Errors: frame errors, `bad_outer_delta`, `outer_sig`, `untrusted_origin`, `wrong_round`.
pub fn open(
    bytes: &[u8],
    expect_round: u64,
    trusted: &dyn Fn(&[u8; 32]) -> bool,
) -> Result<OuterDelta> {
    let p = frame::decode(bytes, FrameKind::OuterDelta, MAX_FRAME)?;
    let mut r = FieldReader::new(p);
    let cell = std::str::from_utf8(r.field()?)
        .map_err(|_| MeshError("bad_outer_delta"))?
        .to_string();
    let round = u64::from_le_bytes(arr(r.field()?)?);
    let n = u32::from_le_bytes(arr(r.field()?)?);
    let sc = r.field()?;
    let packed = r.field()?.to_vec();
    let dpb = r.field()?.to_vec();
    let origin: [u8; 32] = arr(r.field()?)?;
    let sig = r.field()?.to_vec();
    if !r.done() || n as usize > CELL_PARAMS || sc.len() != (n as usize).div_ceil(BLOCK) * 4 {
        return Err(MeshError("bad_outer_delta"));
    }
    let scales: Vec<f32> = sc
        .chunks(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    // SECURITY: non-finite or negative scales would poison the global model (CWE-20).
    if scales.iter().any(|v| !v.is_finite() || *v < 0.0) {
        return Err(MeshError("bad_outer_delta"));
    }
    let d = TernaryDelta { n, scales, packed };
    if !verify(
        &origin,
        Purpose::OuterDelta,
        &body(&cell, round, &d, &dpb, &origin)?,
        &sig,
    ) {
        return Err(MeshError("outer_sig"));
    }
    if !trusted(&origin) {
        return Err(MeshError("untrusted_origin"));
    }
    if round != expect_round {
        return Err(MeshError("wrong_round"));
    }
    unpack(&d.packed, n as usize)?;
    let dp = if dpb.is_empty() {
        None
    } else {
        Some(serde_json::from_slice(&dpb).map_err(|_| MeshError("bad_outer_delta"))?)
    };
    Ok(OuterDelta {
        cell_id: cell,
        round,
        origin,
        delta: d,
        dp,
    })
}

/// Exports an outer delta from namespace `ns`. When the namespace is marked `cross_tenant` in
/// `nexus-mesh.toml` a DP receipt is required and charged to the privacy ledger first (fail
/// closed, CAP-213). Errors: `unknown_namespace`, `dp_required`, ledger errors.
pub fn export(
    store: &mut Store,
    ns: &str,
    cell_id: &str,
    round: u64,
    d: &TernaryDelta,
    dp: Option<&DpReceipt>,
) -> Result<Vec<u8>> {
    let cross_tenant = store
        .config()
        .namespaces
        .get(ns)
        .map(|n| n.cross_tenant)
        .ok_or(MeshError("unknown_namespace"))?;
    if cross_tenant {
        let r = dp.ok_or(MeshError("dp_required"))?;
        store.dp_charge(ns, r)?;
    }
    let f = seal(store.identity(), cell_id, round, d, dp)?;
    store.audit("outer_delta_export", "", ns, serde_json::json!({"cell": cell_id, "round": round, "bytes": f.len(), "cross_tenant": cross_tenant}))?;
    Ok(f)
}

/// Outer optimiser: average the pseudo-gradients, then SGD with (Nesterov) momentum.
#[derive(Debug, Clone)]
pub struct OuterOptimizer {
    /// Global parameters.
    pub theta: Vec<f32>,
    momentum: Vec<f32>,
    /// Outer learning rate.
    pub lr: f32,
    /// Momentum factor (0 = plain averaging).
    pub mu: f32,
    /// Nesterov look-ahead.
    pub nesterov: bool,
}

impl OuterOptimizer {
    /// New optimiser over `theta`.
    pub fn new(theta: Vec<f32>, lr: f32, mu: f32, nesterov: bool) -> Self {
        let n = theta.len();
        Self {
            theta,
            momentum: vec![0.0; n],
            lr,
            mu,
            nesterov,
        }
    }

    /// Optimiser resuming from a saved momentum (same length as `theta`).
    /// Errors: `delta_len` when the lengths differ, `non_finite` for NaN / inf.
    pub fn with_momentum(
        theta: Vec<f32>,
        momentum: Vec<f32>,
        lr: f32,
        mu: f32,
        nesterov: bool,
    ) -> Result<Self> {
        if momentum.len() != theta.len() {
            return Err(MeshError("delta_len"));
        }
        if theta.iter().chain(&momentum).any(|x| !x.is_finite()) {
            return Err(MeshError("non_finite"));
        }
        Ok(Self {
            theta,
            momentum,
            lr,
            mu,
            nesterov,
        })
    }

    /// Current outer momentum (to persist it with the parameters).
    pub fn momentum(&self) -> &[f32] {
        &self.momentum
    }

    /// Applies one outer step with the given decoded pseudo-gradients (theta_global - theta_local).
    /// Errors: `no_deltas`, `delta_len`.
    pub fn apply(&mut self, deltas: &[Vec<f32>]) -> Result<()> {
        if deltas.is_empty() {
            return Err(MeshError("no_deltas"));
        }
        if deltas.iter().any(|d| d.len() != self.theta.len()) {
            return Err(MeshError("delta_len"));
        }
        let k = deltas.len() as f32;
        for i in 0..self.theta.len() {
            let g = deltas.iter().map(|d| d[i]).sum::<f32>() / k;
            self.momentum[i] = self.mu * self.momentum[i] + g;
            let step = if self.nesterov {
                g + self.mu * self.momentum[i]
            } else {
                self.momentum[i]
            };
            self.theta[i] -= self.lr * step;
        }
        Ok(())
    }
}

/// Outer sync schedule (default every 30 minutes).
#[derive(Debug, Clone, Copy)]
pub struct Schedule {
    /// Interval.
    pub interval_ms: u64,
    /// Last sync time.
    pub last_ms: u64,
}

impl Schedule {
    /// True when an outer sync is due; records it.
    pub fn due(&mut self, now_ms: u64) -> bool {
        if now_ms >= self.last_ms.saturating_add(self.interval_ms) {
            self.last_ms = now_ms;
            true
        } else {
            false
        }
    }
}
