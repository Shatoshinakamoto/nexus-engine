// =============================================================================
// File: crates/nexus-mesh/src/deep.rs
// Purpose: the five Domain VI "deep engines" of the fourth mode deep grid (encyclopedia
//          CAP-6861..7860 = 5 engines x 8 copies x 25 qualities; id = 6861 + 200*topic +
//          25*(copy-1) + column). Each engine runs a REAL mesh operation on bytes and carries a
//          serialisable state, so the shared harness (nexus-runtime fourth_mode_deep_grid.rs)
//          can apply its column checks (zero-copy pages, Merkle attestation, CoW overlays,
//          verifier gate, tenancy, power, savepoints, divergence, SQLite, canary, novelty,
//          bitemporal, scrub, quarantine, receipts, SLA, attribution, tombstone unlearning).
//
//          Engines (topic):
//            0 Noise transport: the Noise_IK transport phase after Split(): ChaCha20-Poly1305
//              frames with the Noise nonce (32 zero bits + 64-bit LE counter) and the 2-byte
//              big-endian length prefix; the session key and counter live in the state.
//            1 Merkle-CRDT sync: lines become claims in a real `Store` (`:memory:`); output is
//              the changed Merkle buckets and the new root; quality = a peer that imports this
//              node's signed `.nxbundle` reaches the same root.
//            2 .nxskill packager: lines become claims of a signed `.nxskill` capsule built by
//              `skill::Builder`, parsed back and mounted (capsule id chained into the state).
//            3 OpenDiLoCo: a linear worker trained byte by byte; every H bytes the pseudo-
//              gradient is ternarised with error feedback (`diloco::ternarize`), applied by the
//              Nesterov `OuterOptimizer` and sealed as a signed outer delta (`diloco::seal`).
//              Weights and the recurrent accumulator are exposed for the ternary / SSM columns.
//            4 .nxbundle tombstone: lines are contributed by two peers through real signed
//              bundles; `revoke <n>` lines make the cluster CA tombstone peer n, which removes its
//              items (`Store::apply_tombstone`).
//
// Inputs:  `run` bytes (untrusted: lossy UTF-8, at most MAX_INPUT bytes, lines capped) and
//          `load_state` bytes (untrusted: magic, length bound, SHA-256 trailer, field checks).
// Outputs: deterministic bytes per (config, state, input).
// Security: CWE-20 / CWE-400 bounds on input, lines, items and vectors; CWE-345 state integrity
//          trailer (a corrupted state is refused, fail closed); keys here are TEST FIXTURE keys
//          derived from a public seed (they never touch a node's key files) - never use them for
//          a real mesh node. Nonces are never reused for one key (strict counter, CWE-323).
// Dependencies: ring (ChaCha20-Poly1305 AEAD), serde_json, and the mesh modules themselves.
// =============================================================================

use std::collections::BTreeMap;

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::profile::{config_text, ident, seeded_identity, store_for, sub_seed};
use crate::store::{Claim, Store, Tombstone};
use crate::{bundle, diloco, skill, MeshError, Result};

/// Largest input one `run` accepts.
pub const MAX_INPUT: usize = 1 << 20;
/// Largest number of items (claims) a sync / bundle / skill engine keeps.
pub const MAX_ITEMS: usize = 256;
/// Longest line kept as a claim (longer lines are cut).
pub const MAX_LINE: usize = 512;
/// Largest serialised state accepted by `load_state`.
pub const MAX_STATE_BYTES: usize = 4 << 20;
const MAGIC: &[u8; 5] = b"NXMD1";
const NS: &str = "team";

/// The five Domain VI deep engines (deep-grid topic index = discriminant).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeepTopic {
    /// Noise_IK transport phase.
    NoiseTransport = 0,
    /// Merkle-CRDT `.nxdataset` delta sync.
    MerkleSync = 1,
    /// Signed `.nxskill` capsule packager and mount.
    SkillCapsule = 2,
    /// OpenDiLoCo ternary outer-momentum sync.
    Diloco = 3,
    /// Air-gapped `.nxbundle` sneakernet with peer tombstones.
    NxBundle = 4,
}

impl DeepTopic {
    /// All five, in grid order.
    pub const ALL: [DeepTopic; 5] = [DeepTopic::NoiseTransport, DeepTopic::MerkleSync, DeepTopic::SkillCapsule, DeepTopic::Diloco, DeepTopic::NxBundle];
    /// Grid topic index (0..5).
    pub fn index(self) -> u8 {
        self as u8
    }
    /// Short engine name.
    pub fn label(self) -> &'static str {
        match self {
            DeepTopic::NoiseTransport => "noise-transport",
            DeepTopic::MerkleSync => "merkle-crdt-sync",
            DeepTopic::SkillCapsule => "nxskill-packager",
            DeepTopic::Diloco => "opendiloco-ternary",
            DeepTopic::NxBundle => "nxbundle-tombstone",
        }
    }
}

/// Engine state (everything `run` reads or changes).
#[derive(Debug, Clone, PartialEq)]
struct State {
    /// Session key (topic 0) or identity seed (topics 2, 3).
    key: [u8; 32],
    /// Hash chain over every output (lineage).
    chain: [u8; 32],
    /// Frames sent (topic 0), capsules built (2), outer rounds (3), runs (1, 4).
    count: u64,
    /// Accepted lines: (contributing peer index, text). Topics 1, 2 (last capsule), 4.
    items: Vec<(u8, String)>,
    /// Revoked peer indexes (topic 4).
    revoked: Vec<u8>,
    /// Worker weights (topic 3).
    w: Vec<f32>,
    /// Recurrent accumulator: D local-update floats + 1 step counter (topic 3).
    h: Vec<f32>,
    /// Outer momentum (topic 3).
    m: Vec<f32>,
    /// Error-feedback residual (topic 3).
    resid: Vec<f32>,
}

#[derive(Serialize, Deserialize)]
struct Wire {
    topic: u8,
    copy: u8,
    key: String,
    chain: String,
    count: u64,
    items: Vec<(u8, String)>,
    revoked: Vec<u8>,
    // SECURITY/correctness: floats travel as IEEE bit patterns so a state round-trips exactly
    // (JSON float parsing is not exact).
    w: Vec<u32>,
    h: Vec<u32>,
    m: Vec<u32>,
    resid: Vec<u32>,
}

/// One deep engine copy.
#[derive(Debug, Clone)]
pub struct DeepMesh {
    topic: DeepTopic,
    copy: u8,
    seed: u64,
    params: BTreeMap<String, f64>,
    st: State,
    teacher: Vec<f32>,
}

fn bits(v: &[f32]) -> Vec<u32> {
    v.iter().map(|x| x.to_bits()).collect()
}

fn unbits(v: &[u32]) -> Vec<f32> {
    v.iter().map(|x| f32::from_bits(*x)).collect()
}

fn xs(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}

/// Lines of an input: lossy UTF-8, trimmed, empty lines skipped, each cut to MAX_LINE chars.
fn lines(input: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(input)
        .split('\n')
        .map(|l| l.trim().chars().take(MAX_LINE).collect::<String>())
        .filter(|l| !l.is_empty())
        .collect()
}

fn claim(text: &str, copy: u8) -> Claim {
    Claim { subject: text.to_string(), predicate: "relates_to".into(), object: format!("deep copy {copy}"), valid_from_ms: 0, tags: vec![] }
}

impl DeepMesh {
    /// Creates copy `copy` (1..=8) of engine `topic`. Copies differ in seed and parameters.
    ///
    /// Errors: `deep_copy` for a copy outside 1..=8.
    pub fn new(topic: DeepTopic, copy: u8) -> Result<Self> {
        if !(1..=8).contains(&copy) {
            return Err(MeshError("deep_copy"));
        }
        let seed = 0x6d65_7368_0000_0000u64 ^ ((topic.index() as u64) << 16) ^ copy as u64;
        let c = copy as f64;
        let mut params = BTreeMap::new();
        match topic {
            DeepTopic::NoiseTransport => {
                params.insert("frame_bytes".into(), 32.0 + 16.0 * c);
            }
            DeepTopic::MerkleSync => {
                params.insert("peers".into(), 2.0);
                params.insert("namespace_members".into(), 2.0);
            }
            DeepTopic::SkillCapsule => {
                params.insert("built_ms".into(), 1_765_000_000_000.0 + c);
            }
            DeepTopic::Diloco => {
                params.insert("dim".into(), 12.0 + 2.0 * c);
                params.insert("inner_steps".into(), 3.0 + c);
                params.insert("inner_lr".into(), 0.02 + 0.005 * c);
                params.insert("outer_lr".into(), 0.7);
                params.insert("outer_mu".into(), 0.5 + 0.05 * c);
            }
            DeepTopic::NxBundle => {
                params.insert("peers".into(), 3.0);
                params.insert("issued_ms".into(), 1_765_000_000_000.0 + c);
            }
        }
        let mut e = Self {
            topic,
            copy,
            seed,
            params,
            st: State { key: [0; 32], chain: [0; 32], count: 0, items: vec![], revoked: vec![], w: vec![], h: vec![], m: vec![], resid: vec![] },
            teacher: vec![],
        };
        e.st.key = e.pinned_key();
        if topic == DeepTopic::Diloco {
            let d = e.dim();
            let mut r = seed | 1;
            e.teacher = (0..d).map(|_| ((xs(&mut r) % 2001) as f32 - 1000.0) / 1000.0).collect();
            // The worker starts near the teacher (a partly trained replica), not at it.
            e.st.w = e.teacher.iter().map(|t| t * 0.8 + ((xs(&mut r) % 201) as f32 - 100.0) / 2000.0).collect();
            e.st.h = vec![0.0; d + 1];
            e.st.m = vec![0.0; d];
            e.st.resid = vec![0.0; d];
        }
        Ok(e)
    }

    /// Engine topic.
    pub fn topic(&self) -> DeepTopic {
        self.topic
    }
    /// Copy number (1..=8).
    pub fn copy(&self) -> u8 {
        self.copy
    }
    /// Config seed.
    pub fn seed(&self) -> u64 {
        self.seed
    }
    /// Named parameters (part of the config digest).
    pub fn params(&self) -> &BTreeMap<String, f64> {
        &self.params
    }
    /// Engine name, e.g. `noise-transport #3`.
    pub fn name(&self) -> String {
        format!("{} #{}", self.topic.label(), self.copy)
    }

    fn p(&self, k: &str) -> f64 {
        self.params.get(k).copied().unwrap_or(0.0)
    }
    fn dim(&self) -> usize {
        self.p("dim") as usize
    }

    /// The key a peer pins for this node (derived from the public config, never from state).
    fn pinned_key(&self) -> [u8; 32] {
        sub_seed(self.seed, &format!("deep-key-{}", self.topic.label()))
    }

    // ------------------------------------------------------------------ state

    /// Serialised state: magic, length, JSON body, SHA-256 trailer.
    pub fn save_state(&self) -> Vec<u8> {
        let w = Wire {
            topic: self.topic.index(),
            copy: self.copy,
            key: hex::encode(self.st.key),
            chain: hex::encode(self.st.chain),
            count: self.st.count,
            items: self.st.items.clone(),
            revoked: self.st.revoked.clone(),
            w: bits(&self.st.w),
            h: bits(&self.st.h),
            m: bits(&self.st.m),
            resid: bits(&self.st.resid),
        };
        let body = serde_json::to_vec(&w).unwrap_or_default();
        let mut out = Vec::with_capacity(body.len() + 41);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out.extend_from_slice(&crate::sha256(&[&body]));
        out
    }

    /// Restores a state produced by [`save_state`] for this same engine copy.
    ///
    /// # Security
    /// Fails closed (CWE-345, CWE-20): bad magic, a length over MAX_STATE_BYTES, a wrong SHA-256
    /// trailer, another topic or copy, item / vector bounds and non-finite floats are refused,
    /// and nothing is changed on refusal.
    pub fn load_state(&mut self, s: &[u8]) -> Result<()> {
        if s.len() < 41 || s.len() > MAX_STATE_BYTES || &s[..5] != MAGIC {
            return Err(MeshError("deep_state"));
        }
        let n = u32::from_le_bytes([s[5], s[6], s[7], s[8]]) as usize;
        if 9 + n + 32 != s.len() {
            return Err(MeshError("deep_state"));
        }
        let body = &s[9..9 + n];
        if crate::sha256(&[body]) != s[9 + n..] {
            return Err(MeshError("deep_state_integrity"));
        }
        let w: Wire = serde_json::from_slice(body).map_err(|_| MeshError("deep_state"))?;
        let key: [u8; 32] = hex::decode(&w.key).ok().and_then(|v| v.try_into().ok()).ok_or(MeshError("deep_state"))?;
        let chain: [u8; 32] = hex::decode(&w.chain).ok().and_then(|v| v.try_into().ok()).ok_or(MeshError("deep_state"))?;
        if w.topic != self.topic.index() || w.copy != self.copy || w.items.len() > MAX_ITEMS || w.revoked.len() > 8 {
            return Err(MeshError("deep_state"));
        }
        if w.items.iter().any(|(_, t)| t.is_empty() || t.chars().count() > MAX_LINE) {
            return Err(MeshError("deep_state"));
        }
        let (fw, fh, fm, fr) = (unbits(&w.w), unbits(&w.h), unbits(&w.m), unbits(&w.resid));
        let d = self.dim();
        let lens_ok = if self.topic == DeepTopic::Diloco {
            fw.len() == d && fh.len() == d + 1 && fm.len() == d && fr.len() == d
        } else {
            fw.is_empty() && fh.is_empty() && fm.is_empty() && fr.is_empty()
        };
        if !lens_ok || fw.iter().chain(&fh).chain(&fm).chain(&fr).any(|x| !x.is_finite()) {
            return Err(MeshError("deep_state"));
        }
        self.st = State { key, chain, count: w.count, items: w.items, revoked: w.revoked, w: fw, h: fh, m: fm, resid: fr };
        Ok(())
    }

    /// Worker weights (OpenDiLoCo engine only).
    pub fn weights_mut(&mut self) -> Option<&mut Vec<f32>> {
        (self.topic == DeepTopic::Diloco).then_some(&mut self.st.w)
    }

    /// Fixed-size recurrent accumulator (OpenDiLoCo engine only): D floats + step counter.
    pub fn recurrent_state_mut(&mut self) -> Option<&mut Vec<f32>> {
        (self.topic == DeepTopic::Diloco).then_some(&mut self.st.h)
    }

    fn extend_chain(&mut self, out: &[u8]) {
        self.st.chain = crate::sha256(&[&self.st.chain, &crate::sha256(&[out])]);
    }

    // ------------------------------------------------------------------ run

    /// Runs the engine's mesh operation on `input` and updates the state.
    ///
    /// Errors: `deep_input` (over MAX_INPUT), `deep_state_full` (over MAX_ITEMS), and the mesh
    /// modules' own errors. On error the state is left unchanged.
    pub fn run(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        if input.len() > MAX_INPUT {
            return Err(MeshError("deep_input"));
        }
        let keep = self.st.clone();
        let r = match self.topic {
            DeepTopic::NoiseTransport => self.run_noise(input),
            DeepTopic::MerkleSync => self.run_sync(input),
            DeepTopic::SkillCapsule => self.run_skill(input),
            DeepTopic::Diloco => self.run_diloco(input),
            DeepTopic::NxBundle => self.run_bundle(input),
        };
        match r {
            Ok(out) => {
                self.extend_chain(&out);
                Ok(out)
            }
            Err(e) => {
                // SECURITY: a failed run leaves no partial state behind (fail closed).
                self.st = keep;
                Err(e)
            }
        }
    }

    /// Seals one Noise transport message (ChaCha20-Poly1305, empty AD, Noise nonce format).
    fn noise_seal(key: &[u8; 32], counter: u64, pt: &[u8]) -> Result<Vec<u8>> {
        let k = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).map_err(|_| MeshError("deep_key"))?);
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        let mut buf = pt.to_vec();
        k.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut buf).map_err(|_| MeshError("deep_seal"))?;
        Ok(buf)
    }

    /// Opens one Noise transport message.
    fn noise_open(key: &[u8; 32], counter: u64, ct: &[u8]) -> Result<Vec<u8>> {
        let k = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).map_err(|_| MeshError("deep_key"))?);
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        let mut buf = ct.to_vec();
        let pt = k.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut buf).map_err(|_| MeshError("deep_open"))?;
        Ok(pt.to_vec())
    }

    fn run_noise(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        let fb = (self.p("frame_bytes") as usize).clamp(16, 65_519);
        let mut out = Vec::with_capacity(input.len() + 32);
        for chunk in input.chunks(fb) {
            // SECURITY: strict counter; the nonce space is never wrapped (CWE-323).
            if self.st.count == u64::MAX {
                return Err(MeshError("deep_nonce_exhausted"));
            }
            let ct = Self::noise_seal(&self.st.key, self.st.count, chunk)?;
            self.st.count += 1;
            out.extend_from_slice(&(ct.len() as u16).to_be_bytes());
            out.extend_from_slice(&ct);
        }
        Ok(out)
    }

    /// A node store holding the given items (as this node's own claims).
    fn node_store(&self, me: &str, items: &[(u8, String)]) -> Result<Store> {
        let ns: serde_json::Map<String, serde_json::Value> = serde_json::from_value(json!({ NS: [0, 1] })).map_err(|_| MeshError("deep"))?;
        let mut st = store_for(self.seed, me, &config_text(self.seed, 2, &ns, "noise_ik", None)?)?;
        for (_, t) in items {
            st.add_claim(NS, &claim(t, self.copy), None)?;
        }
        Ok(st)
    }

    fn add_items(&mut self, new: Vec<(u8, String)>) -> Result<usize> {
        let mut added = 0;
        for it in new {
            if !self.st.items.iter().any(|x| x.1 == it.1) {
                // SECURITY: bounded state (CWE-400).
                if self.st.items.len() >= MAX_ITEMS {
                    return Err(MeshError("deep_state_full"));
                }
                self.st.items.push(it);
                added += 1;
            }
        }
        Ok(added)
    }

    fn run_sync(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        let before = self.node_store("peer0", &self.st.items)?.bucket_hashes(NS)?;
        let added = self.add_items(lines(input).into_iter().map(|l| (0u8, l)).collect())?;
        let st = self.node_store("peer0", &self.st.items)?;
        let after = st.bucket_hashes(NS)?;
        let changed: Vec<serde_json::Value> = before.iter().zip(&after).enumerate().filter(|(_, (a, b))| a != b).map(|(i, (_, b))| json!([i, b])).collect();
        self.st.count += 1;
        serde_json::to_vec(&json!({"root": st.root(NS)?, "added": added, "changed": changed})).map_err(|_| MeshError("encode"))
    }

    fn capsule(&self, key: &[u8; 32], text: &[String], version: u64) -> Result<Vec<u8>> {
        let ns: serde_json::Map<String, serde_json::Value> = serde_json::from_value(json!({ NS: [0] })).map_err(|_| MeshError("deep"))?;
        let cfg = crate::config::MeshConfig::parse(&config_text(self.seed, 1, &ns, "noise_ik", None)?)?;
        let mut b = skill::Builder::new(&format!("deep-skill-{}", self.copy), &format!("1.{version}"), NS, &["mesh"]);
        if text.is_empty() {
            b = b.claim(claim("empty capsule", self.copy));
        }
        for t in text {
            b = b.claim(claim(t, self.copy));
        }
        Ok(b.build(&seeded_identity(*key)?, &cfg, self.p("built_ms") as u64)?.0)
    }

    fn run_skill(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        let ls = lines(input);
        if ls.len() > MAX_ITEMS {
            return Err(MeshError("deep_state_full"));
        }
        let bytes = self.capsule(&self.st.key, &ls, self.st.count)?;
        // Mount: parse + verify the publisher signature before the capsule counts as mounted.
        let cap = skill::Capsule::parse(&bytes)?;
        if cap.publisher() != seeded_identity(self.st.key)?.public_key() || cap.claims.len() != ls.len().max(1) {
            return Err(MeshError("deep_capsule"));
        }
        self.st.items = ls.into_iter().map(|l| (0u8, l)).collect();
        self.st.count += 1;
        Ok(bytes)
    }

    fn phi(&self, b: u8) -> Vec<f32> {
        let d = self.dim();
        (0..d).map(|j| (((b as u32 + 1) * (j as u32 + 1)) as f32 * 0.37 + (self.seed % 7) as f32).cos()).collect()
    }

    fn predict(&self, w: &[f32], phi: &[f32]) -> f32 {
        w.iter().zip(phi).map(|(a, b)| a * b).sum::<f32>() / phi.len() as f32
    }

    fn run_diloco(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        let d = self.dim();
        let hsteps = self.p("inner_steps") as u32;
        let lr_in = self.p("inner_lr") as f32;
        let mut out = Vec::with_capacity(input.len());
        for &b in input {
            let phi = self.phi(b);
            let y = self.predict(&self.st.w, &phi);
            let err = self.predict(&self.teacher, &phi) - y;
            out.push(((y.clamp(-1.0, 1.0) + 1.0) * 127.5) as u8);
            // Inner step of the local worker: accumulate its update (local - global).
            for (hj, pj) in self.st.h[..d].iter_mut().zip(&phi) {
                *hj += lr_in * err * pj;
            }
            self.st.h[d] += 1.0;
            if self.st.h[d] as u32 >= hsteps {
                // Outer sync: pseudo-gradient = global - local = -accumulated update.
                let g: Vec<f32> = self.st.h[..d].iter().map(|x| -x).collect();
                let delta = diloco::ternarize(&g, &mut self.st.resid);
                let decoded = delta.decode()?;
                let mut opt = diloco::OuterOptimizer::with_momentum(std::mem::take(&mut self.st.w), std::mem::take(&mut self.st.m), self.p("outer_lr") as f32, self.p("outer_mu") as f32, true)?;
                opt.apply(&[decoded])?;
                self.st.m = opt.momentum().to_vec();
                self.st.w = opt.theta;
                let sealed = diloco::seal(&seeded_identity(self.st.key)?, &format!("deep-cell-{}", self.copy), self.st.count, &delta, None)?;
                out.extend_from_slice(&sealed);
                self.st.count += 1;
                self.st.h.iter_mut().for_each(|x| *x = 0.0);
            }
        }
        Ok(out)
    }

    /// Peer index that contributes a line (peers 1 and 2; peer 0 is this node).
    fn contributor(line: &str) -> u8 {
        1 + crate::sha256(&[line.as_bytes()])[0] % 2
    }

    /// Rebuilds this node's store: imports each peer's signed bundle, then applies the CA's
    /// tombstones. Returns (store, items removed by tombstones).
    fn bundle_node(&self, items: &[(u8, String)], revoked: &[u8]) -> Result<(Store, u64)> {
        let ns: serde_json::Map<String, serde_json::Value> = serde_json::from_value(json!({ NS: [0, 1, 2] })).map_err(|_| MeshError("deep"))?;
        let text = config_text(self.seed, 3, &ns, "noise_ik", None)?;
        let mut me = store_for(self.seed, "peer0", &text)?;
        for p in 1..=2u8 {
            let mine: Vec<&String> = items.iter().filter(|(q, _)| *q == p).map(|(_, t)| t).collect();
            if mine.is_empty() {
                continue;
            }
            let mut origin = store_for(self.seed, &format!("peer{p}"), &text)?;
            for t in mine {
                origin.add_claim(NS, &claim(t, self.copy), None)?;
            }
            let b = bundle::export(&mut origin, NS, None, None)?;
            bundle::import(&mut me, &b, &|_| true)?;
        }
        let ca = ident(self.seed, "ca")?;
        let mut removed = 0;
        for &p in revoked {
            let victim = ident(self.seed, &format!("peer{p}"))?.public_key();
            let t = Tombstone::issue(&ca, &victim, "revoked", self.p("issued_ms") as u64 + p as u64);
            removed += me.apply_tombstone(&t)?;
        }
        Ok((me, removed))
    }

    fn run_bundle(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        let mut new = Vec::new();
        let mut revoke = Vec::new();
        for l in lines(input) {
            match l.strip_prefix("revoke ").and_then(|n| n.trim().parse::<u8>().ok()).filter(|n| (1..=2).contains(n)) {
                Some(p) => revoke.push(p),
                None => new.push((Self::contributor(&l), l)),
            }
        }
        let (_, removed_before) = self.bundle_node(&self.st.items, &self.st.revoked)?;
        // The content ids of the lines that are new to this node (SHA-256 of the line, first 16
        // hex chars), so a caller can see exactly what an import added. Bounded by MAX_ITEMS.
        let mut added_ids: Vec<String> = Vec::new();
        for it in &new {
            let id = hex::encode(&<sha2::Sha256 as sha2::Digest>::digest(it.1.as_bytes())[..8]);
            if !self.st.items.iter().any(|x| x.1 == it.1) && !added_ids.contains(&id) {
                added_ids.push(id);
            }
        }
        let added = self.add_items(new)?;
        for p in revoke {
            if !self.st.revoked.contains(&p) {
                self.st.revoked.push(p);
            }
        }
        let (st, removed_after) = self.bundle_node(&self.st.items, &self.st.revoked)?;
        self.st.count += 1;
        serde_json::to_vec(&json!({"root": st.root(NS)?, "added": added, "added_ids": added_ids, "removed": removed_after - removed_before.min(removed_after), "revoked": self.st.revoked})).map_err(|_| MeshError("encode"))
    }

    // ------------------------------------------------------------------ quality

    /// Quality in [0, 1] on `probe`, judged the way a peer judges this node (state unchanged).
    ///
    /// - Noise: a peer holding the pinned session key opens this node's next frame of `probe`.
    /// - Sync / bundle: a fresh replica importing this node's signed `.nxbundle` (with `probe`
    ///   lines added) reaches the same Merkle root, and no revoked peer's item survives.
    /// - Skill: a capsule of `probe` parses, verifies and names the pinned publisher key.
    /// - DiLoCo: exp(-50 * mean squared error) of the worker against the teacher on `probe`.
    pub fn quality(&mut self, probe: &[u8]) -> Result<f64> {
        Ok(match self.topic {
            DeepTopic::NoiseTransport => {
                let pt: Vec<u8> = probe.iter().copied().take(self.p("frame_bytes") as usize).collect();
                let ct = Self::noise_seal(&self.st.key, self.st.count, &pt)?;
                match Self::noise_open(&self.pinned_key(), self.st.count, &ct) {
                    Ok(back) if back == pt => 1.0,
                    _ => 0.0,
                }
            }
            DeepTopic::MerkleSync | DeepTopic::NxBundle => {
                let mut items = self.st.items.clone();
                for l in lines(probe).into_iter().take(16) {
                    if !items.iter().any(|x| x.1 == l) {
                        items.push((Self::contributor(&l), l));
                    }
                }
                let (mut a, revoked) = if self.topic == DeepTopic::MerkleSync {
                    (self.node_store("peer0", &items.iter().map(|(_, t)| (0u8, t.clone())).collect::<Vec<_>>())?, vec![])
                } else {
                    (self.bundle_node(&items, &self.st.revoked)?.0, self.st.revoked.clone())
                };
                let b = bundle::export(&mut a, NS, None, None)?;
                // A fresh replica node (same mesh config, its own identity) imports the bundle.
                let members = if self.topic == DeepTopic::MerkleSync { json!({ NS: [0, 1] }) } else { json!({ NS: [0, 1, 2] }) };
                let ns: serde_json::Map<String, serde_json::Value> = serde_json::from_value(members).map_err(|_| MeshError("deep"))?;
                let peers = if self.topic == DeepTopic::MerkleSync { 2 } else { 3 };
                let mut replica = store_for(self.seed, "replica", &config_text(self.seed, peers, &ns, "noise_ik", None)?)?;
                let ok_import = bundle::import(&mut replica, &b, &|_| true).is_ok();
                let survivors = if revoked.is_empty() {
                    0
                } else {
                    let ids: Vec<String> = a.claims(NS)?.into_iter().map(|(_, c)| c.subject).collect();
                    items.iter().filter(|(p, t)| revoked.contains(p) && ids.contains(t)).count()
                };
                if ok_import && replica.root(NS)? == a.root(NS)? && survivors == 0 {
                    1.0
                } else {
                    0.0
                }
            }
            DeepTopic::SkillCapsule => {
                let ls: Vec<String> = lines(probe).into_iter().take(16).collect();
                let ok = self
                    .capsule(&self.st.key, &ls, self.st.count)
                    .and_then(|b| skill::Capsule::parse(&b))
                    .map(|c| seeded_identity(self.pinned_key()).map(|id| id.public_key() == c.publisher()).unwrap_or(false))
                    .unwrap_or(false);
                if ok {
                    1.0
                } else {
                    0.0
                }
            }
            DeepTopic::Diloco => {
                if probe.is_empty() {
                    return Ok(1.0);
                }
                let mut se = 0f64;
                for &b in probe {
                    let phi = self.phi(b);
                    se += ((self.predict(&self.st.w, &phi) - self.predict(&self.teacher, &phi)) as f64).powi(2);
                }
                (-50.0 * se / probe.len() as f64).exp()
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_engine_runs_deterministically_and_round_trips_state() {
        for t in DeepTopic::ALL {
            let mut a = DeepMesh::new(t, 2).unwrap();
            let s0 = a.save_state();
            let x = b"alpha peer claim\nbeta peer claim\nrevoke 1";
            let o1 = a.run(x).unwrap();
            let s1 = a.save_state();
            a.load_state(&s0).unwrap();
            assert_eq!(a.run(x).unwrap(), o1, "{t:?}");
            assert_eq!(a.save_state(), s1, "{t:?}");
            assert!(a.quality(b"probe line").unwrap() > 0.5, "{t:?}");
            let mut bad = s1.clone();
            bad[20] ^= 0x5a;
            assert!(a.load_state(&bad).is_err());
            assert_eq!(a.save_state(), s1);
        }
    }

    #[test]
    fn noise_frames_open_with_the_pinned_session_key() {
        let mut e = DeepMesh::new(DeepTopic::NoiseTransport, 1).unwrap();
        let out = e.run(&[7u8; 100]).unwrap();
        let fb = e.p("frame_bytes") as usize;
        let (mut i, mut ctr, mut pt) = (0usize, 0u64, Vec::new());
        while i < out.len() {
            let n = u16::from_be_bytes([out[i], out[i + 1]]) as usize;
            pt.extend(DeepMesh::noise_open(&e.pinned_key(), ctr, &out[i + 2..i + 2 + n]).unwrap());
            i += 2 + n;
            ctr += 1;
        }
        assert_eq!(pt, vec![7u8; 100]);
        assert_eq!(ctr as usize, 100usize.div_ceil(fb));
    }

    #[test]
    fn tombstone_engine_removes_the_revoked_peers_items() {
        let mut e = DeepMesh::new(DeepTopic::NxBundle, 1).unwrap();
        let lines: Vec<String> = (0..8).map(|i| format!("claim number {i}")).collect();
        let v: serde_json::Value = serde_json::from_slice(&e.run(lines.join("\n").as_bytes()).unwrap()).unwrap();
        assert_eq!(v["added"], 8);
        let from1 = lines.iter().filter(|l| DeepMesh::contributor(l) == 1).count();
        let v: serde_json::Value = serde_json::from_slice(&e.run(b"revoke 1").unwrap()).unwrap();
        assert_eq!(v["removed"].as_u64().unwrap() as usize, from1);
        assert_eq!(e.quality(b"").unwrap(), 1.0);
    }

    #[test]
    fn diloco_outer_steps_reduce_error_and_seal_deltas() {
        let mut e = DeepMesh::new(DeepTopic::Diloco, 3).unwrap();
        let probe: Vec<u8> = (0..=255u8).collect();
        let q0 = e.quality(&probe).unwrap();
        let data: Vec<u8> = (0..4000u32).map(|i| (i * 37 % 256) as u8).collect();
        let out = e.run(&data).unwrap();
        assert!(out.len() > data.len(), "sealed outer deltas appended");
        assert!(e.st.count > 0);
        assert!(e.quality(&probe).unwrap() > q0, "training must improve the worker");
    }
}
