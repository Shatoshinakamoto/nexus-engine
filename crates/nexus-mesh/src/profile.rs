// =============================================================================
// File: crates/nexus-mesh/src/profile.rs
// Purpose: deterministic "topic records" for the fourth mode Domain VI profile rows
//          (encyclopedia CAP-1169..1245 = 8 mesh topics x 10 qualities; row = 1169 + 8*q + t).
//          Each topic runs the REAL mesh primitive on a seeded fixture and returns a JSON record
//          (input, output). The shared quality modules (binary frames, pre-execution gate,
//          provenance, SLA, savepoints, tenancy, canary, power budget, divergence, telemetry)
//          are applied to these records by crates/nexus-runtime/tests/fourth_mode_mesh_profiles.rs.
//
//          Topics (t):
//            0 Noise_IK mesh config      4 pre-egress scrubber
//            1 namespace ACL + keys      5 quarantine benchmark gate
//            2 Merkle-CRDT bundle sync   6 ternary DiLoCo outer delta
//            3 .nxskill capsule          7 tombstone + .nxbundle
//
// Inputs:  fixtures built here (deterministic from a u64 seed) or a caller's JSON input, which
//          is untrusted: [`invariant`] bounds every field before [`run`] touches it.
// Outputs: JSON values only (no floats: f32 data is carried as hashes or fixed-point strings so
//          records round-trip exactly through serde and savepoints).
// Security: CWE-20 / CWE-400 input bounds in [`invariant`]; keys derived here are TEST FIXTURE
//          keys from a public seed and must never be used for a real node (they are only reachable
//          through `fixture` / `run`, which never touch the node's key files).
// Dependencies: the mesh modules themselves; ring (Ed25519 seed keys).
// =============================================================================

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::config::MeshConfig;
use crate::identity::MeshIdentity;
use crate::namespace::Keyring;
use crate::scrubber::{self, ItemKind, Policy};
use crate::store::{Bench, Claim, Store, Tombstone};
use crate::{bundle, diloco, frame, skill, MeshError, Result};

/// The eight Domain VI profile topics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Topic {
    /// Declarative `nexus-mesh.toml` Noise_IK mesh.
    NoiseMesh,
    /// Multi-namespace tenant / team ACL isolation.
    NamespaceAcl,
    /// Merkle-CRDT delta synchroniser.
    MerkleSync,
    /// Signed `.nxskill` capsule exporter / importer.
    SkillCapsule,
    /// Mandatory pre-egress scrubber.
    Scrubber,
    /// Post-ingress quarantine benchmark gate.
    QuarantineGate,
    /// OpenDiLoCo ternary outer-momentum sync.
    Diloco,
    /// Tombstone + air-gapped `.nxbundle`.
    TombstoneBundle,
}

/// All topics in row order.
pub const ALL: [Topic; 8] = [
    Topic::NoiseMesh,
    Topic::NamespaceAcl,
    Topic::MerkleSync,
    Topic::SkillCapsule,
    Topic::Scrubber,
    Topic::QuarantineGate,
    Topic::Diloco,
    Topic::TombstoneBundle,
];

/// First encyclopedia row of the Domain VI profile block.
pub const FIRST_ROW: u32 = 1169;

impl Topic {
    /// Topic index 0..8.
    pub fn index(self) -> u32 {
        ALL.iter().position(|t| *t == self).unwrap_or(0) as u32
    }
    /// Encyclopedia row for quality `q` (0..10): `1169 + 8*q + t`.
    pub fn row(self, q: u32) -> u32 {
        FIRST_ROW + 8 * q + self.index()
    }
}

/// A topic run: what went in and what the real mesh primitive produced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    /// Topic.
    pub topic: Topic,
    /// Input (fixture or caller-provided, validated by [`invariant`]).
    pub input: Value,
    /// Output (deterministic for a given input).
    pub output: Value,
}

// ----------------------------------------------------------------------------- fixture keys

/// Deterministic Ed25519 identity from a 32-byte seed (PKCS#8 v2 built by hand).
///
/// # Security
/// Fixture keys only: the seed is public. Never used for a node's own identity.
pub fn seeded_identity(seed: [u8; 32]) -> Result<MeshIdentity> {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| MeshError("bad_key"))?;
    // RFC 8410 OneAsymmetricKey v2: version 1, Ed25519 OID, private key, [1] public key.
    let mut der = vec![
        0x30, 0x53, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&seed);
    der.extend_from_slice(&[0xa1, 0x23, 0x03, 0x21, 0x00]);
    der.extend_from_slice(kp.public_key().as_ref());
    MeshIdentity::from_pkcs8(&der)
}

pub(crate) fn sub_seed(seed: u64, label: &str) -> [u8; 32] {
    crate::sha256(&[
        b"nexus-mesh-profile-fixture",
        &seed.to_le_bytes(),
        label.as_bytes(),
    ])
}

pub(crate) fn ident(seed: u64, label: &str) -> Result<MeshIdentity> {
    seeded_identity(sub_seed(seed, label))
}

/// Deterministic xorshift stream (fixtures only, not security).
fn xs(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn s(v: &Value, k: &str) -> Result<String> {
    v.get(k)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or(MeshError("profile_input"))
}

fn u(v: &Value, k: &str) -> Result<u64> {
    v.get(k)
        .and_then(Value::as_u64)
        .ok_or(MeshError("profile_input"))
}

fn f(v: &Value, k: &str) -> Result<f64> {
    v.get(k)
        .and_then(Value::as_f64)
        .filter(|x| x.is_finite())
        .ok_or(MeshError("profile_input"))
}

/// Base config: CA + `peers` peers, namespaces from `ns` (name -> peer indices).
pub(crate) fn config_text(
    seed: u64,
    peers: u64,
    ns: &serde_json::Map<String, Value>,
    transport: &str,
    quarantine: Option<(f64, f64)>,
) -> Result<String> {
    let ca = ident(seed, "ca")?;
    let mut t = format!("enabled = true\n[node]\nlabel = \"profile\"\ntrusted_cluster_ca_pubkey = \"{}\"\n[transport]\nkind = \"{transport}\"\n", ca.public_hex());
    let mut hexes = Vec::new();
    for i in 0..peers {
        let p = ident(seed, &format!("peer{i}"))?;
        let nk = crate::transport::NoiseKey::from_private(sub_seed(seed, &format!("noise{i}")))?;
        t += &format!(
            "[[peers]]\nnode_pubkey = \"{}\"\nnoise_pubkey = \"{}\"\n",
            p.public_hex(),
            nk.public_hex()
        );
        hexes.push(p.public_hex());
    }
    for (name, members) in ns {
        let list: Vec<String> = members
            .as_array()
            .ok_or(MeshError("profile_input"))?
            .iter()
            .map(|m| {
                m.as_u64()
                    .and_then(|i| hexes.get(i as usize))
                    .map(|h| format!("\"{h}\""))
                    .ok_or(MeshError("profile_input"))
            })
            .collect::<Result<_>>()?;
        t += &format!(
            "[namespaces.{name}]\npeers = [{}]\nallow_export = true\n",
            list.join(", ")
        );
    }
    if let Some((min_delta, max_ppl)) = quarantine {
        t += &format!("[quarantine]\nmin_heldout_benchmark_delta = {min_delta:?}\nmax_perplexity_regression = {max_ppl:?}\n");
    }
    Ok(t)
}

pub(crate) fn store_for(seed: u64, me: &str, text: &str) -> Result<Store> {
    let cfg = MeshConfig::parse(text)?;
    Store::open(
        std::path::Path::new(":memory:"),
        Keyring::new(sub_seed(seed, "master")),
        cfg,
        ident(seed, me)?,
    )
}

fn claims_of(v: &Value) -> Result<Vec<Claim>> {
    v.as_array()
        .ok_or(MeshError("profile_input"))?
        .iter()
        .map(|c| {
            let a = c
                .as_array()
                .filter(|a| a.len() == 3)
                .ok_or(MeshError("profile_input"))?;
            let g = |i: usize| {
                a[i].as_str()
                    .map(str::to_string)
                    .ok_or(MeshError("profile_input"))
            };
            Ok(Claim {
                subject: g(0)?,
                predicate: g(1)?,
                object: g(2)?,
                valid_from_ms: 0,
                tags: vec![],
            })
        })
        .collect()
}

// ----------------------------------------------------------------------------- fixtures

/// A deterministic fixture input for `topic`. `params` is the topic's versioned setting (the
/// thing a canary rollout changes).
pub fn fixture(topic: Topic, seed: u64) -> Value {
    let mut r = seed | 1;
    let claims = |r: &mut u64, n: usize, tag: &str| -> Vec<Value> {
        (0..n)
            .map(|i| {
                json!([
                    format!("{tag}-subject-{}", xs(r) % 1000),
                    "relates_to",
                    format!("object {i} {}", xs(r) % 97)
                ])
            })
            .collect()
    };
    match topic {
        Topic::NoiseMesh => {
            json!({"seed": seed, "peers": 2 + seed % 3, "params": {"transport": "noise_ik"}})
        }
        Topic::NamespaceAcl => json!({
            "seed": seed, "peers": 3,
            "params": {"namespaces": {"team": [0, 1], "personal": [], "ops": [2]}},
            "queries": [[0, "team"], [1, "team"], [2, "team"], [0, "personal"], [2, "ops"], [1, "ops"]]
        }),
        Topic::MerkleSync => {
            json!({"seed": seed, "a": claims(&mut r, 6, "a"), "b": claims(&mut r, 5, "b"), "params": {"namespace": "team"}})
        }
        Topic::SkillCapsule => {
            json!({"seed": seed, "name": "rust-safety", "version": format!("1.{}", seed % 10), "claims": claims(&mut r, 4, "k"), "params": {"built_ms": 1_765_000_000_000u64}})
        }
        Topic::Scrubber => {
            // A synthetic high-entropy token (not shaped like any real provider's key).
            let alphabet: Vec<char> = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789+/"
                .chars()
                .collect();
            let token: String = (0..40)
                .map(|_| alphabet[(xs(&mut r) % alphabet.len() as u64) as usize])
                .collect();
            json!({
                "text": format!("deploy note: token={token} contact dev{}@example.com path /srv/projects/app/src/main.rs", seed % 100),
                "kind": "text",
                "params": {"entropy_threshold_bits": 4.0, "workspace_roots": ["/srv/projects"]}
            })
        }
        Topic::QuarantineGate => json!({
            "seed": seed,
            "benches": [[0.04, 0.0005], [-0.02, 0.0], [0.03, 0.01], [0.0, 0.001]],
            "params": {"min_heldout_benchmark_delta": 0.0, "max_perplexity_regression": 0.002}
        }),
        Topic::Diloco => {
            json!({"seed": seed, "n": 2048 + 128 * (seed % 4), "rounds": 3, "params": {"error_feedback": true}})
        }
        Topic::TombstoneBundle => {
            json!({"seed": seed, "claims": claims(&mut r, 5, "t"), "reason": "compromised", "issued_ms": 1_765_000_000_000u64 + seed, "params": {"issuer": "ca"}})
        }
    }
}

/// A behaviour-changing ("regressed") version of a topic's params, used by canary tests: the
/// candidate a bad rollout would ship.
pub fn regressed_params(topic: Topic) -> Value {
    match topic {
        Topic::NoiseMesh => json!({"transport": "tcp_plain"}),
        Topic::NamespaceAcl => {
            json!({"namespaces": {"team": [0, 1, 2], "personal": [], "ops": [2]}})
        }
        Topic::MerkleSync => json!({"namespace": "other"}),
        Topic::SkillCapsule => json!({"built_ms": 1u64}),
        Topic::Scrubber => json!({"entropy_threshold_bits": 9.0, "workspace_roots": []}),
        Topic::QuarantineGate => {
            json!({"min_heldout_benchmark_delta": -1.0, "max_perplexity_regression": 1.0})
        }
        Topic::Diloco => json!({"error_feedback": false}),
        Topic::TombstoneBundle => json!({"issuer": "stranger"}),
    }
}

// ----------------------------------------------------------------------------- gate

/// Pre-execution invariant for a topic input: types, bounds and allow-lists. Fails closed.
///
/// # Security
/// CWE-20 / CWE-400: every size is capped before [`run`] allocates anything.
pub fn invariant(topic: Topic, input: &Value) -> Result<()> {
    let o = input.as_object().ok_or(MeshError("profile_input"))?;
    if serde_json::to_vec(input)
        .map_err(|_| MeshError("profile_input"))?
        .len()
        > 64 * 1024
    {
        return Err(MeshError("profile_input_too_large"));
    }
    let p = o
        .get("params")
        .and_then(Value::as_object)
        .ok_or(MeshError("profile_params"))?;
    let cap_claims = |k: &str| -> Result<()> {
        let n = claims_of(o.get(k).ok_or(MeshError("profile_input"))?)?.len();
        if n == 0 || n > 64 {
            return Err(MeshError("profile_claims"));
        }
        Ok(())
    };
    match topic {
        Topic::NoiseMesh => {
            let n = u(input, "peers")?;
            if !(1..=16).contains(&n) {
                return Err(MeshError("profile_peers"));
            }
            p.get("transport")
                .and_then(Value::as_str)
                .ok_or(MeshError("profile_params"))?;
        }
        Topic::NamespaceAcl => {
            let n = u(input, "peers")?;
            if !(1..=16).contains(&n) {
                return Err(MeshError("profile_peers"));
            }
            let ns = p
                .get("namespaces")
                .and_then(Value::as_object)
                .ok_or(MeshError("profile_params"))?;
            if ns.is_empty() || ns.len() > 16 {
                return Err(MeshError("profile_params"));
            }
            for (name, m) in ns {
                crate::config::validate_namespace_name(name)?;
                if m.as_array()
                    .ok_or(MeshError("profile_params"))?
                    .iter()
                    .any(|i| i.as_u64().is_none_or(|i| i >= n))
                {
                    return Err(MeshError("profile_peer_index"));
                }
            }
            let q = o
                .get("queries")
                .and_then(Value::as_array)
                .ok_or(MeshError("profile_input"))?;
            if q.is_empty() || q.len() > 64 {
                return Err(MeshError("profile_input"));
            }
        }
        Topic::MerkleSync => {
            cap_claims("a")?;
            cap_claims("b")?;
            crate::config::validate_namespace_name(&s(&Value::Object(p.clone()), "namespace")?)?;
        }
        Topic::SkillCapsule => {
            cap_claims("claims")?;
            u(&Value::Object(p.clone()), "built_ms")?;
        }
        Topic::Scrubber => {
            let t = s(input, "text")?;
            if t.is_empty() || t.len() > 16 * 1024 {
                return Err(MeshError("profile_text"));
            }
            let th = f(&Value::Object(p.clone()), "entropy_threshold_bits")?;
            if !(1.0..=16.0).contains(&th) {
                return Err(MeshError("profile_params"));
            }
            if !matches!(s(input, "kind")?.as_str(), "text" | "code") {
                return Err(MeshError("profile_kind"));
            }
        }
        Topic::QuarantineGate => {
            let b = o
                .get("benches")
                .and_then(Value::as_array)
                .ok_or(MeshError("profile_input"))?;
            if b.is_empty()
                || b.len() > 32
                || b.iter().any(|x| {
                    x.as_array().is_none_or(|a| {
                        a.len() != 2 || a.iter().any(|v| v.as_f64().is_none_or(|v| !v.is_finite()))
                    })
                })
            {
                return Err(MeshError("profile_benches"));
            }
            f(&Value::Object(p.clone()), "min_heldout_benchmark_delta")?;
            f(&Value::Object(p.clone()), "max_perplexity_regression")?;
        }
        Topic::Diloco => {
            let n = u(input, "n")?;
            let r = u(input, "rounds")?;
            if !(128..=diloco::CELL_PARAMS as u64).contains(&n) || !(1..=16).contains(&r) {
                return Err(MeshError("profile_diloco"));
            }
            p.get("error_feedback")
                .and_then(Value::as_bool)
                .ok_or(MeshError("profile_params"))?;
        }
        Topic::TombstoneBundle => {
            cap_claims("claims")?;
            u(input, "issued_ms")?;
            s(input, "reason")?;
            if !matches!(
                s(&Value::Object(p.clone()), "issuer")?.as_str(),
                "ca" | "self" | "stranger"
            ) {
                return Err(MeshError("profile_params"));
            }
        }
    }
    u(input, "seed").or_else(|_| {
        if topic == Topic::Scrubber {
            Ok(0)
        } else {
            Err(MeshError("profile_input"))
        }
    })?;
    Ok(())
}

// ----------------------------------------------------------------------------- run

/// Runs the topic's real mesh primitive. Errors from the primitive are part of the output
/// (`{"error": code}`), so a refused regressed version is a recorded, comparable result.
pub fn run(topic: Topic, input: &Value) -> Result<Value> {
    invariant(topic, input)?;
    Ok(match run_inner(topic, input) {
        Ok(v) => v,
        Err(MeshError(code)) => json!({ "error": code }),
    })
}

/// [`run`] wrapped in a [`Record`].
pub fn record(topic: Topic, input: Value) -> Result<Record> {
    let output = run(topic, &input)?;
    Ok(Record {
        topic,
        input,
        output,
    })
}

/// Re-runs a record and checks the output is what the topic really produces (forged or edited
/// outputs are refused).
pub fn verify(r: &Record) -> Result<()> {
    if run(r.topic, &r.input)? != r.output {
        return Err(MeshError("profile_output_mismatch"));
    }
    Ok(())
}

/// The topic's native binary artefact for a record (what goes on the wire): config digest +
/// keys, sealed namespace item, 256 x 32-byte bucket table, `.nxskill` bytes, scrubbed bytes,
/// verdict bytes, packed ternary delta, `.nxbundle` bytes.
pub fn artifact(topic: Topic, input: &Value) -> Result<Vec<u8>> {
    invariant(topic, input)?;
    let seed = u(input, "seed").unwrap_or(0);
    let p = input.get("params").cloned().unwrap_or(Value::Null);
    Ok(match topic {
        Topic::NoiseMesh => {
            // config digest (32) + per peer: Ed25519 key (32) + Noise key (32), raw bytes.
            let out = run(topic, input)?;
            let mut b = hex::decode(out["config_digest"].as_str().unwrap_or(""))
                .map_err(|_| MeshError("hex"))?;
            for pe in out["peers"].as_array().cloned().unwrap_or_default() {
                for k in pe.as_array().cloned().unwrap_or_default() {
                    b.extend_from_slice(
                        &hex::decode(k.as_str().unwrap_or("")).map_err(|_| MeshError("hex"))?,
                    );
                }
            }
            b
        }
        Topic::QuarantineGate => {
            // Per verdict: u8 mounted, u8 reason length, reason bytes.
            let out = run(topic, input)?;
            let mut b = Vec::new();
            for v in out["verdicts"].as_array().cloned().unwrap_or_default() {
                b.push(u8::from(v[0].as_bool().unwrap_or(false)));
                let r = v[1].as_str().unwrap_or("");
                b.push(r.len().min(255) as u8);
                b.extend_from_slice(&r.as_bytes()[..r.len().min(255)]);
            }
            b
        }
        Topic::NamespaceAcl => {
            let ns = p
                .get("namespaces")
                .and_then(Value::as_object)
                .ok_or(MeshError("profile_params"))?;
            let name = ns.keys().next().ok_or(MeshError("profile_params"))?;
            Keyring::new(sub_seed(seed, "master")).seal(
                name,
                "profile-item",
                b"namespace-sealed fixture item",
            )?
        }
        Topic::MerkleSync => {
            let (sa, _) = merkle_pair(seed, input)?;
            let ns = s(&p, "namespace")?;
            let mut out = Vec::with_capacity(256 * 32);
            for h in sa.bucket_hashes(&ns)? {
                out.extend_from_slice(&hex::decode(h).map_err(|_| MeshError("hex"))?);
            }
            out
        }
        Topic::SkillCapsule => capsule_bytes(seed, input)?,
        Topic::Scrubber => {
            let (clean, rep) = scrub_of(input)?;
            let mut out = clean.into_bytes();
            out.extend_from_slice(&rep.total().to_le_bytes());
            out
        }
        Topic::Diloco => {
            let (d, _) = diloco_rounds(seed, input)?;
            diloco::seal(
                &ident(seed, "trainer")?,
                "cell-0",
                u(input, "rounds")?,
                &d,
                None,
            )?
        }
        Topic::TombstoneBundle => {
            let (mut st, _, _) = tomb_store(seed, input)?;
            bundle::export(&mut st, "team", None, None)?
        }
    })
}

/// Frames a topic artefact as an `NXMF` frame of the topic's natural kind.
pub fn frame_kind(topic: Topic) -> frame::FrameKind {
    match topic {
        Topic::SkillCapsule => frame::FrameKind::Skill,
        Topic::TombstoneBundle => frame::FrameKind::Bundle,
        Topic::Diloco => frame::FrameKind::OuterDelta,
        _ => frame::FrameKind::Rpc,
    }
}

fn scrub_of(input: &Value) -> Result<(String, scrubber::Report)> {
    let p = input.get("params").cloned().unwrap_or(Value::Null);
    let policy = Policy {
        entropy_threshold_bits: f(&p, "entropy_threshold_bits")?,
        strip_code_literals: true,
        workspace_roots: p
            .get("workspace_roots")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
    };
    let kind = if s(input, "kind")? == "code" {
        ItemKind::Code
    } else {
        ItemKind::Text
    };
    scrubber::scrub(&s(input, "text")?, kind, &policy)
}

fn merkle_pair(seed: u64, input: &Value) -> Result<(Store, Store)> {
    let ns_json: serde_json::Map<String, Value> =
        serde_json::from_value(json!({"team": [0, 1], "other": [0, 1]}))
            .map_err(|_| MeshError("profile_input"))?;
    let text = config_text(seed, 2, &ns_json, "noise_ik", None)?;
    let mut a = store_for(seed, "peer0", &text)?;
    let mut b = store_for(seed, "peer1", &text)?;
    for c in claims_of(input.get("a").ok_or(MeshError("profile_input"))?)? {
        a.add_claim("team", &c, None)?;
    }
    for c in claims_of(input.get("b").ok_or(MeshError("profile_input"))?)? {
        b.add_claim("team", &c, None)?;
    }
    let ns = s(
        input.get("params").ok_or(MeshError("profile_params"))?,
        "namespace",
    )?;
    // Two-way anti-entropy by signed bundle: a -> b, then b -> a.
    let ab = bundle::export(&mut a, &ns, None, None)?;
    bundle::import(&mut b, &ab, &|_| true)?;
    let ba = bundle::export(&mut b, &ns, None, None)?;
    bundle::import(&mut a, &ba, &|_| true)?;
    Ok((a, b))
}

fn capsule_bytes(seed: u64, input: &Value) -> Result<Vec<u8>> {
    let ns_json: serde_json::Map<String, Value> =
        serde_json::from_value(json!({"team": [0]})).map_err(|_| MeshError("profile_input"))?;
    let cfg = MeshConfig::parse(&config_text(seed, 1, &ns_json, "noise_ik", None)?)?;
    let mut b = skill::Builder::new(&s(input, "name")?, &s(input, "version")?, "team", &["rust"]);
    for c in claims_of(input.get("claims").ok_or(MeshError("profile_input"))?)? {
        b = b.claim(c);
    }
    let built = u(
        input.get("params").ok_or(MeshError("profile_params"))?,
        "built_ms",
    )?;
    Ok(b.build(&ident(seed, "peer0")?, &cfg, built)?.0)
}

fn diloco_rounds(seed: u64, input: &Value) -> Result<(diloco::TernaryDelta, f64)> {
    let n = u(input, "n")? as usize;
    let rounds = u(input, "rounds")?;
    let feedback = input
        .get("params")
        .and_then(|p| p.get("error_feedback"))
        .and_then(Value::as_bool)
        .ok_or(MeshError("profile_params"))?;
    let mut r = seed | 1;
    let target: Vec<f32> = (0..n)
        .map(|_| ((xs(&mut r) % 2001) as f32 - 1000.0) / 1000.0 * 0.01)
        .collect();
    let mut residual = vec![0f32; n];
    let mut sent = vec![0f32; n];
    let mut last = None;
    for _ in 0..rounds {
        if !feedback {
            residual.iter_mut().for_each(|x| *x = 0.0);
        }
        let d = diloco::ternarize(&target, &mut residual);
        for (s, v) in sent.iter_mut().zip(d.decode()?) {
            *s += v;
        }
        last = Some(d);
    }
    // Relative error of the accumulated transmitted delta vs rounds * target.
    let k = rounds as f64;
    let (mut num, mut den) = (0f64, 0f64);
    for (s, t) in sent.iter().zip(&target) {
        num += (*s as f64 - k * *t as f64).powi(2);
        den += (k * *t as f64).powi(2);
    }
    Ok((
        last.ok_or(MeshError("profile_diloco"))?,
        (num / den.max(1e-30)).sqrt(),
    ))
}

fn tomb_store(seed: u64, input: &Value) -> Result<(Store, Tombstone, u64)> {
    let ns_json: serde_json::Map<String, Value> =
        serde_json::from_value(json!({"team": [0, 1]})).map_err(|_| MeshError("profile_input"))?;
    let text = config_text(seed, 2, &ns_json, "noise_ik", None)?;
    let mut origin = store_for(seed, "peer1", &text)?;
    for c in claims_of(input.get("claims").ok_or(MeshError("profile_input"))?)? {
        origin.add_claim("team", &c, None)?;
    }
    let mut me = store_for(seed, "peer0", &text)?;
    let b = bundle::export(&mut origin, "team", None, None)?;
    bundle::import(&mut me, &b, &|_| true)?;
    let issuer = match s(
        input.get("params").ok_or(MeshError("profile_params"))?,
        "issuer",
    )?
    .as_str()
    {
        "ca" => ident(seed, "ca")?,
        "self" => ident(seed, "peer0")?,
        _ => ident(seed, "stranger")?,
    };
    let victim = ident(seed, "peer1")?.public_key();
    let t = Tombstone::issue(
        &issuer,
        &victim,
        &s(input, "reason")?,
        u(input, "issued_ms")?,
    );
    let removed = me.apply_tombstone(&t)?;
    Ok((me, t, removed))
}

fn run_inner(topic: Topic, input: &Value) -> Result<Value> {
    let seed = u(input, "seed").unwrap_or(0);
    let p = input.get("params").cloned().unwrap_or(Value::Null);
    Ok(match topic {
        Topic::NoiseMesh => {
            let ns_json: serde_json::Map<String, Value> =
                serde_json::from_value(json!({"team": [0]}))
                    .map_err(|_| MeshError("profile_input"))?;
            let cfg = MeshConfig::parse(&config_text(
                seed,
                u(input, "peers")?,
                &ns_json,
                &s(&p, "transport")?,
                None,
            )?)?;
            json!({
                "config_digest": cfg.digest_hex(),
                "transport": cfg.transport.kind,
                "peers": cfg.peers.iter().map(|e| json!([e.node_pubkey, e.noise_pubkey])).collect::<Vec<_>>(),
            })
        }
        Topic::NamespaceAcl => {
            let peers = u(input, "peers")?;
            let ns = p
                .get("namespaces")
                .and_then(Value::as_object)
                .ok_or(MeshError("profile_params"))?;
            let cfg = MeshConfig::parse(&config_text(seed, peers, ns, "noise_ik", None)?)?;
            let keys = Keyring::new(sub_seed(seed, "master"));
            let mut decisions = Vec::new();
            for q in input
                .get("queries")
                .and_then(Value::as_array)
                .ok_or(MeshError("profile_input"))?
            {
                let a = q
                    .as_array()
                    .filter(|a| a.len() == 2)
                    .ok_or(MeshError("profile_input"))?;
                let idx = a[0]
                    .as_u64()
                    .filter(|i| *i < peers)
                    .ok_or(MeshError("profile_peer_index"))?;
                let name = a[1].as_str().ok_or(MeshError("profile_input"))?;
                let peer = ident(seed, &format!("peer{idx}"))?.public_hex();
                // SECURITY: deny by default: unknown namespace or unlisted peer = refused (AC-3).
                let allowed = cfg.peer_allowed(name, &peer);
                decisions.push(json!([idx, name, allowed]));
            }
            let fps: Vec<Value> = cfg
                .namespaces
                .keys()
                .map(|n| keys.fingerprint(n).map(|f| json!([n, f])))
                .collect::<Result<_>>()?;
            json!({"decisions": decisions, "key_fingerprints": fps})
        }
        Topic::MerkleSync => {
            let (a, b) = merkle_pair(seed, input)?;
            let ns = "team";
            let ids = |st: &Store| -> Result<Vec<String>> {
                let mut v: Vec<String> = st.claims(ns)?.into_iter().map(|(id, _)| id).collect();
                v.sort();
                Ok(v)
            };
            json!({"root_a": a.root(ns)?, "root_b": b.root(ns)?, "items_a": ids(&a)?, "items_b": ids(&b)?})
        }
        Topic::SkillCapsule => {
            let bytes = capsule_bytes(seed, input)?;
            let c = skill::Capsule::parse(&bytes)?;
            json!({
                "capsule_sha256": hex::encode(crate::sha256(&[&bytes])),
                "bytes": bytes.len(),
                "publisher": hex::encode(c.publisher()),
                "name": c.manifest.name, "version": c.manifest.version,
                "claims": c.claims.len(),
            })
        }
        Topic::Scrubber => {
            let (clean, rep) = scrub_of(input)?;
            json!({"clean": clean, "removed": rep.total(), "report": serde_json::to_value(&rep).map_err(|_| MeshError("encode"))?})
        }
        Topic::QuarantineGate => {
            let ns_json: serde_json::Map<String, Value> =
                serde_json::from_value(json!({"team": [0, 1]}))
                    .map_err(|_| MeshError("profile_input"))?;
            let q = (
                f(&p, "min_heldout_benchmark_delta")?,
                f(&p, "max_perplexity_regression")?,
            );
            let text = config_text(seed, 2, &ns_json, "noise_ik", Some(q))?;
            let publisher_cfg = MeshConfig::parse(&text)?;
            let mut importer = store_for(seed, "peer0", &text)?;
            let mut verdicts = Vec::new();
            for (i, b) in input
                .get("benches")
                .and_then(Value::as_array)
                .ok_or(MeshError("profile_input"))?
                .iter()
                .enumerate()
            {
                let a = b.as_array().ok_or(MeshError("profile_input"))?;
                let bench = Bench {
                    heldout_delta: a[0].as_f64().unwrap_or(0.0),
                    perplexity_regression: a[1].as_f64().unwrap_or(0.0),
                };
                let bytes = skill::Builder::new("gate-skill", &format!("0.{i}"), "team", &["rust"])
                    .claim(Claim {
                        subject: format!("gate {i}"),
                        predicate: "is".into(),
                        object: "checked".into(),
                        valid_from_ms: 0,
                        tags: vec![],
                    })
                    .build(&ident(seed, "peer1")?, &publisher_cfg, 1_765_000_000_000)?
                    .0;
                let v = importer.import_skill(&bytes, &|_| bench)?;
                verdicts.push(json!([v.mounted, v.reason]));
            }
            json!({"verdicts": verdicts})
        }
        Topic::Diloco => {
            let (d, rel_err) = diloco_rounds(seed, input)?;
            let scales: Vec<u8> = d.scales.iter().flat_map(|x| x.to_le_bytes()).collect();
            json!({
                "n": d.n,
                "packed_bytes": d.packed.len(),
                "packed_sha256": hex::encode(crate::sha256(&[&d.packed])),
                "scales_sha256": hex::encode(crate::sha256(&[&scales])),
                // Fixed-point string so the record round-trips exactly.
                "rel_err": format!("{rel_err:.4}"),
            })
        }
        Topic::TombstoneBundle => {
            let (me, t, removed) = tomb_store(seed, input)?;
            let peer = ident(seed, "peer1")?.public_hex();
            json!({"tombstone_sig": t.sig, "revoked": me.revoked(&peer)?, "removed": removed, "remaining": me.claims("team")?.len()})
        }
    })
}

/// Per-node feature views of a topic (for cross-slice divergence): `nodes` replicas each run the
/// topic on a slightly different version of the input (node `i` sees the first `len - i`
/// claims / peers / tokens, i.e. a lagging replica); identical replicas give identical views.
pub fn node_views(topic: Topic, input: &Value, lag: &[usize]) -> Result<Vec<Vec<f32>>> {
    invariant(topic, input)?;
    let mut out = Vec::new();
    for &l in lag {
        let mut v = input.clone();
        match topic {
            Topic::NoiseMesh | Topic::NamespaceAcl => {
                let n = u(input, "peers")?;
                v["peers"] = json!(n.saturating_sub(l as u64).max(1));
                if topic == Topic::NamespaceAcl {
                    let keep = n.saturating_sub(l as u64).max(1);
                    // Drop members and queries that name peers this replica does not know yet.
                    if let Some(ns) = v["params"]["namespaces"].as_object_mut() {
                        for m in ns.values_mut() {
                            if let Some(a) = m.as_array_mut() {
                                a.retain(|i| i.as_u64().is_some_and(|i| i < keep));
                            }
                        }
                    }
                    if let Some(q) = v["queries"].as_array_mut() {
                        for e in q.iter_mut() {
                            if e[0].as_u64().is_some_and(|i| i >= keep) {
                                e[0] = json!(0);
                            }
                        }
                    }
                }
            }
            Topic::MerkleSync => {
                if let Some(a) = v["b"].as_array_mut() {
                    a.truncate(a.len().saturating_sub(l).max(1));
                }
            }
            Topic::SkillCapsule | Topic::TombstoneBundle => {
                if let Some(a) = v["claims"].as_array_mut() {
                    a.truncate(a.len().saturating_sub(l).max(1));
                }
            }
            Topic::Scrubber => {
                let t = s(input, "text")?;
                let words: Vec<&str> = t.split(' ').collect();
                v["text"] = json!(words[..words.len().saturating_sub(l).max(1)].join(" "));
            }
            Topic::QuarantineGate => {
                if let Some(a) = v["benches"].as_array_mut() {
                    a.truncate(a.len().saturating_sub(l).max(1));
                }
            }
            Topic::Diloco => {
                v["rounds"] = json!(u(input, "rounds")?.saturating_sub(l as u64).max(1));
            }
        }
        out.push(features(&run(topic, &v)?));
    }
    Ok(out)
}

/// A fixed-length (64) numeric feature vector of a topic output: byte histogram of its canonical
/// JSON folded into 64 bins, normalised by length. Identical outputs give identical vectors.
pub fn features(output: &Value) -> Vec<f32> {
    let bytes = serde_json::to_vec(output).unwrap_or_default();
    let mut h = vec![0f32; 64];
    for (i, b) in bytes.iter().enumerate() {
        h[(*b as usize + i) % 64] += 1.0;
    }
    let n = bytes.len().max(1) as f32;
    h.iter_mut().for_each(|x| *x /= n);
    h
}
