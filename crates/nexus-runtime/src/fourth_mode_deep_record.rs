//! Fourth mode deep grids: generic framed-record streaming engine for the shared harness.
//!
//! Purpose: every domain's deep rows are "engine #n x quality column" cells
//! (`fourth_mode_deep_grid`). A domain only has to say which real primitive a record runs; this
//! module turns that into a `DeepEngine` the 25 harness columns can drive. It is the generic form
//! of the XII-XIII engine (`fourth_mode_world_swe_deep::WsDeepEngine`) and uses the same record
//! framing (`frame_record` / `output_records`, marker `0x1E "NXWR"`), so one stream format serves
//! every domain.
//!
//! How an engine works: input is a byte stream. A recurrent byte scorer (8 floats of state, 8x8
//! weights, tanh) runs over every byte and emits one hex "novelty" nibble per byte, so every
//! output depends on every byte and on the weights (the harness's canary, Merkle, CoW, tenant and
//! savepoint columns need that). The bytes are also scanned for framed records; a completed record
//! `{"op", "in"}` is handed to the topic's real primitive (`RecordTopic::run_op`) and one JSON line
//! `{"seq", "op", "novelty", "out"}` is emitted. Processing is byte-at-a-time, so a stream split
//! into chunks gives exactly the output of one pass (the SSM-coupling column).
//!
//! Trust boundaries: every input byte, record and saved state is untrusted.
//! Security controls:
//! * The frame length is exactly 8 hex digits and capped at `MAX_RECORD` (256 KiB); garbage is
//!   skipped byte by byte (CWE-400, CWE-20).
//! * Only the topic's allow-listed ops run; nothing from the input is executed (CWE-94).
//! * `load_state` checks magic, version, exact length and finite, bounded floats before using
//!   anything (CWE-502, CWE-20).
//! * A primitive error becomes an `{"error"}` line instead of a panic (fail closed; CWE-209).
//!
//! Dependencies: sha2 and serde_json (already used by the runtime). No new crates.

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_deep_grid::{DeepConfig, DeepEngine};
use crate::fourth_mode_world_swe_deep::{frame_record, MAGIC, MAX_RECORD};
use crate::fourth_mode_world_swe_profiles::canonical_floats;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn bad(m: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(m.into())
}
fn sec(m: impl Into<String>) -> RuntimeError {
    RuntimeError::Security(m.into())
}

/// Scorer width (recurrent state floats).
pub const D: usize = 8;
const HEADER: usize = 5 + 8 + 1;
const STATE_MAGIC: &[u8; 4] = b"NXRD";
const HEXCH: &[u8; 16] = b"0123456789abcdef";

/// What a domain supplies for one deep topic.
pub trait RecordTopic: Copy + std::fmt::Debug + Send + Sync + 'static {
    /// (domain, deep topic index 0..=4).
    fn domain_topic(self) -> (u8, u8);
    /// Short slug for names and telemetry topics (lowercase, `[a-z0-9_]`).
    fn slug(self) -> &'static str;
    /// Ops a record of this topic may name (allow-list).
    fn ops(self) -> &'static [&'static str];
    /// Copy `copy` (1..=8) configuration: its own seed and numeric parameters.
    fn config(self, copy: u8) -> Result<DeepConfig>;
    /// Runs the real primitive for `op` on `input`.
    fn run_op(self, op: &str, input: &Value) -> Result<Value>;
    /// The k-th record `{"op", "in"}` fed to an engine with `cfg` (fixtures, tests, examples).
    fn record(self, cfg: &DeepConfig, k: u64) -> Result<Value>;
    /// Independent check of one output: re-derives what it can and checks the topic invariant.
    fn verify(self, op: &str, input: &Value, output: &Value) -> Result<()>;
}

/// Reads a numeric config parameter.
pub fn param(cfg: &DeepConfig, k: &str) -> Result<f64> {
    cfg.params
        .get(k)
        .copied()
        .ok_or_else(|| bad(format!("deep: config param `{k}` missing")))
}

/// One deep engine copy for topic `T`.
#[derive(Debug, Clone)]
pub struct RecordEngine<T: RecordTopic> {
    topic: T,
    cfg: DeepConfig,
    name: String,
    emb: Vec<[f32; D]>,
    w: Vec<f32>,
    w_ref: Vec<f32>,
    h: Vec<f32>,
    records: u64,
    pending: Vec<u8>,
}

fn xorshift(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

fn step(w: &[f32], emb: &[[f32; D]], h: &mut [f32], b: u8) -> u8 {
    let mut n = [0f32; D];
    for (i, ni) in n.iter_mut().enumerate() {
        let mut a = emb[b as usize][i];
        for j in 0..D {
            a += w[i * D + j] * h[j];
        }
        *ni = a.tanh();
    }
    h.copy_from_slice(&n);
    ((h[0] + 1.0) * 8.0).clamp(0.0, 15.0) as u8
}

impl<T: RecordTopic> RecordEngine<T> {
    /// Builds copy `copy` (1..=8) of `topic`; the scorer weights and byte embeddings are derived
    /// from the copy's seed, so the eight copies differ.
    pub fn new(topic: T, copy: u8) -> Result<Self> {
        let cfg = topic.config(copy)?;
        if cfg.copy != copy {
            return Err(bad("deep: topic config returned the wrong copy"));
        }
        let gain = cfg.params.get("gain").copied().unwrap_or(0.5) as f32;
        let mut s = cfg.seed ^ 0x9E37_79B9_7F4A_7C15;
        let w: Vec<f32> = (0..D * D)
            .map(|_| ((xorshift(&mut s) >> 40) as f32 / (1u64 << 24) as f32 - 0.5) * gain)
            .collect();
        let emb = (0..256u16)
            .map(|b| {
                let d = Sha256::digest([cfg.seed.to_le_bytes().as_slice(), &[b as u8]].concat());
                let mut e = [0f32; D];
                for (i, x) in e.iter_mut().enumerate() {
                    *x = d[i] as f32 / 255.0 - 0.5;
                }
                e
            })
            .collect();
        Ok(Self {
            topic,
            name: format!("{} #{copy}", topic.slug()),
            cfg,
            emb,
            w_ref: w.clone(),
            w,
            h: vec![0.0; D],
            records: 0,
            pending: Vec::new(),
        })
    }
    pub fn topic_kind(&self) -> T {
        self.topic
    }
    /// Records completed so far (part of the state).
    pub fn records(&self) -> u64 {
        self.records
    }
    /// Drops leading bytes until `pending` is a prefix of a frame; returns a complete payload.
    fn try_frame(&mut self) -> Option<Vec<u8>> {
        loop {
            let n = self.pending.len().min(MAGIC.len());
            if self.pending[..n] != MAGIC[..n] {
                self.pending.remove(0);
                if self.pending.is_empty() {
                    return None;
                }
                continue;
            }
            if self.pending.len() < HEADER {
                return None;
            }
            // SECURITY: the length is exactly 8 hex digits followed by ':' and is capped (CWE-400).
            let len = std::str::from_utf8(&self.pending[5..13])
                .ok()
                .filter(|s| s.bytes().all(|c| c.is_ascii_hexdigit()))
                .and_then(|s| usize::from_str_radix(s, 16).ok());
            match len {
                Some(l) if l <= MAX_RECORD && self.pending[13] == b':' => {
                    if self.pending.len() < HEADER + l {
                        return None;
                    }
                    let payload = self.pending[HEADER..].to_vec();
                    self.pending.clear();
                    return Some(payload);
                }
                _ => {
                    self.pending.remove(0);
                    if self.pending.is_empty() {
                        return None;
                    }
                }
            }
        }
    }
    fn process(&mut self, payload: &[u8], novelty: u8) -> Vec<u8> {
        let seq = self.records;
        self.records += 1;
        let res = (|| -> Result<(String, Value)> {
            let v: Value =
                serde_json::from_slice(payload).map_err(|_| bad("record is not JSON"))?;
            let op = v
                .get("op")
                .and_then(Value::as_str)
                .ok_or_else(|| bad("record has no op"))?
                .to_string();
            // SECURITY: only this topic's ops run (allow-list, CWE-20 / CWE-94).
            if !self.topic.ops().contains(&op.as_str()) {
                return Err(bad(format!("op `{op}` is not served by this engine")));
            }
            let out = self
                .topic
                .run_op(&op, v.get("in").ok_or_else(|| bad("record has no input"))?)?;
            Ok((op, canonical_floats(out)))
        })();
        let line = match res {
            Ok((op, out)) => json!({"seq": seq, "op": op, "novelty": novelty, "out": out}),
            Err(e) => json!({"seq": seq, "novelty": novelty, "error": e.to_string()}),
        };
        serde_json::to_vec(&line).unwrap_or_default()
    }
}

impl<T: RecordTopic> DeepEngine for RecordEngine<T> {
    fn domain(&self) -> u8 {
        self.topic.domain_topic().0
    }
    fn topic(&self) -> u8 {
        self.topic.domain_topic().1
    }
    fn name(&self) -> &str {
        &self.name
    }
    fn config(&self) -> &DeepConfig {
        &self.cfg
    }
    fn run(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(input.len() + 64);
        for &b in input {
            let nib = step(&self.w, &self.emb, &mut self.h, b);
            out.push(HEXCH[nib as usize]);
            self.pending.push(b);
            if let Some(p) = self.try_frame() {
                out.push(b'\n');
                let line = self.process(&p, nib);
                out.extend(line);
                out.push(b'\n');
            }
        }
        Ok(out)
    }
    fn save_state(&self) -> Vec<u8> {
        let mut v = STATE_MAGIC.to_vec();
        v.push(1);
        v.push(D as u8);
        v.extend(self.records.to_le_bytes());
        for x in self.w.iter().chain(&self.h) {
            v.extend(x.to_le_bytes());
        }
        v.extend((self.pending.len() as u32).to_le_bytes());
        v.extend(&self.pending);
        v
    }
    fn load_state(&mut self, s: &[u8]) -> Result<()> {
        let fixed = 4 + 2 + 8 + (D * D + D) * 4 + 4;
        // SECURITY: strict format check before anything is used (CWE-502, CWE-20).
        if s.len() < fixed || &s[..4] != STATE_MAGIC || s[4] != 1 || s[5] != D as u8 {
            return Err(sec("deep state: bad header"));
        }
        let plen =
            u32::from_le_bytes([s[fixed - 4], s[fixed - 3], s[fixed - 2], s[fixed - 1]]) as usize;
        if plen > HEADER + MAX_RECORD || s.len() != fixed + plen {
            return Err(sec("deep state: bad length"));
        }
        let f: Vec<f32> = s[14..fixed - 4]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        if f.iter().any(|x| !x.is_finite() || x.abs() > 1e6) {
            return Err(sec("deep state: non-finite or out-of-range float"));
        }
        self.records = u64::from_le_bytes(s[6..14].try_into().map_err(|_| sec("deep state"))?);
        self.w = f[..D * D].to_vec();
        self.h = f[D * D..].to_vec();
        self.pending = s[fixed..].to_vec();
        Ok(())
    }
    fn quality(&mut self, probe: &[u8]) -> Result<f64> {
        let (mut agree, mut total) = (0usize, 0usize);
        for sample in [
            probe,
            b"calibration: the quick brown fox 0123456789".as_slice(),
        ] {
            let (mut h, mut hr) = (vec![0f32; D], vec![0f32; D]);
            for &b in sample.iter().take(1 << 16) {
                let a = step(&self.w, &self.emb, &mut h, b);
                let r = step(&self.w_ref, &self.emb, &mut hr, b);
                agree += (a == r) as usize;
                total += 1;
            }
        }
        Ok(agree as f64 / total.max(1) as f64)
    }
    fn weights_mut(&mut self) -> Option<&mut Vec<f32>> {
        Some(&mut self.w)
    }
    fn recurrent_state_mut(&mut self) -> Option<&mut Vec<f32>> {
        Some(&mut self.h)
    }
}

/// The framed stream of records `k0..k0+n` for an engine copy.
pub fn record_stream<T: RecordTopic>(
    topic: T,
    cfg: &DeepConfig,
    k0: u64,
    n: u64,
) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    for k in k0..k0 + n {
        v.extend(frame_record(&topic.record(cfg, k)?)?);
    }
    Ok(v)
}
