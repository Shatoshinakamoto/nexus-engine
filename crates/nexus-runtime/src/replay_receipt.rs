// =============================================================================
// replay_receipt.rs — signed replay receipts for `.nxu` updates (NT-17 d)
// =============================================================================
//
// Purpose: `train-lora --receipt FILE` writes a small signed JSON file next to
//   a `.nxu` update that records every setting needed to re-run the training
//   (learning rate, batch, seed, roles, steps, rank, alpha, export format) and
//   the SHA-256 of the training data. `update replay --receipt FILE` then reads
//   the settings from it, so a verifier who holds the data needs nothing else.
//   NT-12 measured native LoRA training as bit-reproducible, which is what makes
//   replay meaningful (docs/research/nt12-verifiable-training.md).
//
// Why a sidecar and not a manifest field: the `.nxu` manifest key set is exact
//   (`nxu::MANIFEST_KEYS`); adding a key would make every older runtime refuse
//   every new update. The receipt is a separate file, so the `.nxu` format is
//   unchanged and receipts are optional.
//
// Inputs (untrusted): the receipt text and the already-authenticated update
//   manifest it claims to describe.
// Outputs: validated replay settings, or a plain refusal message.
//
// Security controls:
//   - Ed25519 signature over a domain-separated canonical form
//     (`NEXUS-NXR-V1\n` + canonical JSON without `sig`), so a receipt cannot
//     be confused with an `.nxu` manifest signature (NIST SC-13, CWE-347).
//   - The receipt must be signed by the same key as the update and must name
//     the update's body hash, rank, alpha and steps (binding, CWE-345).
//   - Canonical form, exact key set and a 16 KiB size cap (CWE-20, CWE-400).
//   - Every setting is range-checked before any training starts (CWE-20).
//   - DP updates have no receipt: their noise cannot be replayed by design.
//   - A receipt is a claim, not proof: only a replay that gives the same bytes
//     proves anything, and it only proves "this data + these settings".
//
// Dependencies: `serde_json` (parse), `ring` (Ed25519 verify), `nxu` canonical
//   writer and `media_signing::SigningKey` (both already in this crate).
// =============================================================================

use crate::media_signing::SigningKey;
use crate::nxu::{self, Manifest};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde_json::Value;

/// Domain-separation prefix of the receipt signature.
pub const RECEIPT_PREFIX: &[u8] = b"NEXUS-NXR-V1\n";
/// Largest accepted receipt file.
pub const MAX_RECEIPT_BYTES: u64 = 16 * 1024;
/// Most roles a receipt may list (the trainer has 14 role names).
const MAX_ROLES: usize = 32;

const RECEIPT_KEYS: [&str; 16] = [
    "alpha_milli",
    "batch",
    "data_sha256",
    "export_dtype",
    "issued_at",
    "kind",
    "lr",
    "media_sha256",
    "peer",
    "rank",
    "roles",
    "runtime",
    "seed",
    "sig",
    "steps",
    "update_body_sha256",
];

/// Training settings a receipt carries (all already validated when returned
/// from [`parse_and_check`]).
#[derive(Debug, Clone, PartialEq)]
pub struct ReplaySettings {
    /// SHA-256 (64 lowercase hex) of the training data file.
    pub data_sha256: String,
    /// SHA-256 over the picture / audio files the data names (`lora_train::dataset_media_sha256`).
    pub media_sha256: String,
    /// AdamW learning rate, 0 < lr <= 1.
    pub lr: f64,
    /// Examples per step, 1..=64.
    pub batch: usize,
    /// Adapter initialisation seed.
    pub seed: u64,
    /// Roles passed to the trainer, in order.
    pub roles: Vec<String>,
    /// `bf16`, `f16` or `f32`.
    pub export_dtype: String,
    /// Runtime version that made the update (information only).
    pub runtime: String,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_role(s: &str) -> bool {
    // SECURITY: allow-list of characters; real role names are checked by the trainer (CWE-20).
    !s.is_empty()
        && s.len() <= 48
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

fn signed_bytes(v: &Value) -> Result<Vec<u8>, String> {
    let mut v = v.clone();
    v.as_object_mut()
        .ok_or("the receipt is not a JSON object")?
        .remove("sig");
    let mut out = RECEIPT_PREFIX.to_vec();
    out.extend_from_slice(nxu::canonical(&v).map_err(|e| e.to_string())?.as_bytes());
    Ok(out)
}

/// Builds and signs a receipt for an update just made by `train-lora`.
///
/// `manifest` is the update's signed manifest; `key` must be the key that
/// signed it. Returns the canonical receipt text (one line, no trailing
/// newline). Errors when a setting is out of range or the key differs.
///
/// Security: refuses DP updates (their noise cannot be re-created) and checks
/// every value with the same rules the reader uses, so a receipt this node
/// writes is one it would accept.
pub fn build(key: &SigningKey, manifest: &Manifest, s: &ReplaySettings) -> Result<String, String> {
    if manifest.stats.dp_epsilon_milli.is_some() {
        return Err(
            "a DP update cannot have a replay receipt: its noise cannot be replayed".into(),
        );
    }
    if key.public_key_hex() != manifest.peer {
        return Err("the receipt key is not the key that signed the update".into());
    }
    let mut v = serde_json::json!({
        "kind": "nexus_replay_receipt",
        "update_body_sha256": manifest.body_sha256,
        "peer": manifest.peer,
        "data_sha256": s.data_sha256,
        "media_sha256": s.media_sha256,
        // Canonical JSON allows integers only, so the rate is a shortest round-trip decimal string.
        "lr": format!("{}", s.lr),
        "batch": s.batch as u64,
        "seed": s.seed,
        "roles": s.roles,
        "steps": manifest.stats.steps,
        "rank": manifest.rank,
        "alpha_milli": manifest.alpha_milli,
        "export_dtype": s.export_dtype,
        "runtime": s.runtime,
        "issued_at": nxu::unix_now(),
        "sig": "0".repeat(128),
    });
    let msg = signed_bytes(&v)?;
    v["sig"] = Value::String(key.sign(&msg).sig);
    let text = nxu::canonical(&v).map_err(|e| e.to_string())?;
    // Fail closed: what we write must pass our own reader.
    parse_and_check(&text, manifest)?;
    Ok(text)
}

/// Parses an untrusted receipt and checks it against an authenticated update
/// manifest. Returns the replay settings on success.
///
/// Checks, in order: size, canonical form, exact key set, kind, signature by
/// the update's own key, binding to the update (body hash, steps, rank,
/// alpha), then every setting's range.
pub fn parse_and_check(text: &str, manifest: &Manifest) -> Result<ReplaySettings, String> {
    // SECURITY: size cap before parsing (CWE-400).
    if text.len() as u64 > MAX_RECEIPT_BYTES {
        return Err("the receipt is too large".into());
    }
    let v: Value = serde_json::from_str(text).map_err(|_| "the receipt is not valid JSON")?;
    // SECURITY: canonical form only, so the signed bytes are unambiguous (CWE-347).
    if nxu::canonical(&v).map_err(|e| e.to_string())? != text {
        return Err("the receipt is not in canonical form".into());
    }
    let m = v.as_object().ok_or("the receipt is not a JSON object")?;
    if m.len() != RECEIPT_KEYS.len() || !RECEIPT_KEYS.iter().all(|k| m.contains_key(*k)) {
        return Err("the receipt has missing or unknown fields".into());
    }
    let s = |k: &str| {
        m[k].as_str()
            .ok_or_else(|| format!("receipt field {k} must be a string"))
    };
    let u = |k: &str| {
        m[k].as_u64()
            .ok_or_else(|| format!("receipt field {k} must be a whole number"))
    };
    if s("kind")? != "nexus_replay_receipt" {
        return Err("not a replay receipt".into());
    }
    // SECURITY: the signature must come from the update's own key (binding, CWE-345).
    let peer = s("peer")?;
    if peer != manifest.peer {
        return Err("the receipt was signed by another key than the update".into());
    }
    let sig = hex::decode(s("sig")?).map_err(|_| "the receipt signature is not hex")?;
    let public = hex::decode(peer).map_err(|_| "the receipt key is not hex")?;
    UnparsedPublicKey::new(&ED25519, &public)
        .verify(&signed_bytes(&v)?, &sig)
        .map_err(|_| "the receipt signature is not valid")?;
    if s("update_body_sha256")? != manifest.body_sha256 {
        return Err("the receipt belongs to another update".into());
    }
    if u("steps")? != manifest.stats.steps
        || u("rank")? != manifest.rank
        || u("alpha_milli")? != manifest.alpha_milli
    {
        return Err("the receipt's steps, rank or alpha differ from the update".into());
    }
    if manifest.stats.dp_epsilon_milli.is_some() {
        return Err("a DP update cannot be replayed".into());
    }
    let data_sha256 = s("data_sha256")?.to_string();
    let media_sha256 = s("media_sha256")?.to_string();
    if !is_hex64(&data_sha256) || !is_hex64(&media_sha256) {
        return Err("the receipt data hashes must be 64 lowercase hex".into());
    }
    // SECURITY: ranges match train-lora's own checks (CWE-20).
    let lr: f64 = s("lr")?
        .parse()
        .map_err(|_| "the receipt learning rate is not a number")?;
    if !(lr.is_finite() && lr > 0.0 && lr <= 1.0) {
        return Err("the receipt learning rate is out of range".into());
    }
    let batch = usize::try_from(u("batch")?).map_err(|_| "batch out of range")?;
    if !(1..=64).contains(&batch) {
        return Err("the receipt batch must be 1..=64".into());
    }
    let roles: Vec<String> = m["roles"]
        .as_array()
        .ok_or("receipt roles must be a list")?
        .iter()
        .map(|r| {
            r.as_str()
                .filter(|r| is_role(r))
                .map(str::to_string)
                .ok_or("a receipt role is not a plain name")
        })
        .collect::<Result<_, _>>()?;
    if roles.is_empty() || roles.len() > MAX_ROLES {
        return Err("the receipt must list 1 to 32 roles".into());
    }
    let export_dtype = s("export_dtype")?.to_string();
    if !matches!(export_dtype.as_str(), "bf16" | "f16" | "f32") {
        return Err("the receipt export format must be bf16, f16 or f32".into());
    }
    let runtime = s("runtime")?.to_string();
    if runtime.is_empty() || runtime.len() > 64 || !runtime.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("the receipt runtime version is not plain text".into());
    }
    m["issued_at"]
        .as_i64()
        .ok_or("receipt issued_at must be a whole number")?;
    Ok(ReplaySettings {
        data_sha256,
        media_sha256,
        lr,
        batch,
        seed: u("seed")?,
        roles,
        export_dtype,
        runtime,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_key(tag: &str) -> SigningKey {
        let d = std::env::temp_dir().join(format!("nexus_nxr_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        SigningKey::load_or_create_at(&d.join("k.pk8")).unwrap()
    }

    fn manifest(key: &SigningKey) -> Manifest {
        Manifest {
            v: 1,
            kind: "lora_delta".into(),
            base: nxu::BaseRef {
                sha256: "a".repeat(64),
                arch: "llama".into(),
                params: 10,
            },
            targets: vec!["blk.0.attn_q".into()],
            rank: 4,
            alpha_milli: 8000,
            parent: None,
            body_sha256: "b".repeat(64),
            stats: nxu::Stats {
                rows: 6,
                steps: 3,
                dp_epsilon_milli: None,
                clip_norm_milli: 0,
            },
            peer: key.public_key_hex(),
            issued_at: 0,
            expires_at: 1,
            sig: "0".repeat(128),
            pq_alg: None,
            pq_peer: None,
            pq_sig: None,
        }
    }

    fn settings() -> ReplaySettings {
        ReplaySettings {
            data_sha256: "c".repeat(64),
            media_sha256: "e".repeat(64),
            lr: 5e-4,
            batch: 2,
            seed: 7,
            roles: vec!["q_proj".into(), "v_proj".into()],
            export_dtype: "f32".into(),
            runtime: "0.1.0".into(),
        }
    }

    #[test]
    fn a_receipt_round_trips_and_binds_to_its_update() {
        let key = mk_key("a");
        let m = manifest(&key);
        let text = build(&key, &m, &settings()).unwrap();
        assert_eq!(parse_and_check(&text, &m).unwrap(), settings());
        // Another update (body hash) is refused.
        let mut other = m.clone();
        other.body_sha256 = "d".repeat(64);
        assert!(parse_and_check(&text, &other).is_err());
        // Another signer is refused, even with the same content.
        let key2 = mk_key("b");
        assert!(build(&key2, &m, &settings()).is_err());
        let mut m2 = m.clone();
        m2.peer = key2.public_key_hex();
        assert!(parse_and_check(&text, &m2).is_err());
    }

    #[test]
    fn tampered_or_odd_receipts_are_refused() {
        let key = mk_key("c");
        let m = manifest(&key);
        let text = build(&key, &m, &settings()).unwrap();
        // SECURITY: changing any signed value breaks the signature.
        let tampered = text.replace("\"seed\":7", "\"seed\":8");
        assert_ne!(tampered, text);
        assert!(parse_and_check(&tampered, &m)
            .unwrap_err()
            .contains("signature"));
        // Non-canonical whitespace.
        assert!(parse_and_check(&format!(" {text}"), &m).is_err());
        // Unknown key.
        let mut v: Value = serde_json::from_str(&text).unwrap();
        v["extra"] = Value::from(1);
        assert!(parse_and_check(&nxu::canonical(&v).unwrap(), &m)
            .unwrap_err()
            .contains("fields"));
        // Oversize.
        assert!(parse_and_check(&"x".repeat(MAX_RECEIPT_BYTES as usize + 1), &m).is_err());
        // Out-of-range settings are refused even when signed.
        for bad in [
            ReplaySettings {
                lr: 2.0,
                ..settings()
            },
            ReplaySettings {
                batch: 0,
                ..settings()
            },
            ReplaySettings {
                roles: vec![],
                ..settings()
            },
            ReplaySettings {
                roles: vec!["../x".into()],
                ..settings()
            },
            ReplaySettings {
                export_dtype: "f64".into(),
                ..settings()
            },
            ReplaySettings {
                data_sha256: "Z".repeat(64),
                ..settings()
            },
        ] {
            assert!(build(&key, &m, &bad).is_err());
        }
        // DP updates never get a receipt.
        let mut dp = m.clone();
        dp.stats.dp_epsilon_milli = Some(8000);
        assert!(build(&key, &dp, &settings()).is_err());
        assert!(parse_and_check(&text, &dp).is_err());
    }
}
