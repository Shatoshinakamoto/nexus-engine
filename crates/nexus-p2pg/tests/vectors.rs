//! Shared protocol vectors from the P2P-AI repository (copied unchanged into tests/vectors/ with their headers):
//! `plan-v1.txt` (signed by the Go gateway's test, checked by the C++ runtime) and `frames.txt` (C++/Python
//! interop frames). Passing them proves byte compatibility of plans, signatures, plan hashes and frames.
//!
//! SECURITY-WARNING: the seed in plan-v1.txt is public and TEST ONLY.
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use std::collections::BTreeMap;

use nexus_p2pg::frame::{decode, encode, MsgType, DEFAULT_MAX_PAYLOAD};
use nexus_p2pg::keys::{Identity, Verifier};
use nexus_p2pg::plan::{
    authorize_plan, canonical_bytes, decode_plan, encode_plan, plan_hash, ReplayCache, WorkerPolicy,
};
use nexus_p2pg::ErrorCode;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn plan_vector() -> BTreeMap<String, String> {
    include_str!("vectors/plan-v1.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.starts_with("stage="))
        .filter_map(|l| l.split_once('=').map(|(k, v)| (k.to_owned(), v.to_owned())))
        .collect()
}

#[test]
fn plan_vector_decodes_verifies_and_hashes() {
    let v = plan_vector();
    let seed: [u8; 32] = hex(&v["seed_hex"]).try_into().unwrap();
    let id = Identity::from_seed(&seed).unwrap();
    assert_eq!(id.public_key().to_vec(), hex(&v["public_key_hex"]));
    let bytes = hex(&v["plan_hex"]);
    let p = decode_plan(&bytes).unwrap();
    assert_eq!(canonical_bytes(&p), hex(&v["canonical_hex"]));
    assert_eq!(encode_plan(&p), bytes);
    assert_eq!(p.signature, hex(&v["signature_hex"]));
    assert_eq!(plan_hash(&p).to_vec(), hex(&v["plan_sha256"]));
    assert_eq!(p.stages.len(), 2);
    assert_eq!(
        (
            p.stages[1].peer_id.as_str(),
            p.stages[1].layer_begin,
            p.stages[1].layer_end
        ),
        ("node-b", 8, 16)
    );
    // Ed25519 is deterministic: re-signing reproduces the gateway's signature.
    assert_eq!(id.sign(&canonical_bytes(&p)).to_vec(), p.signature);

    let mut ver = Verifier::new();
    ver.add("gw-1", id.public_key()).unwrap();
    let pol = WorkerPolicy {
        local_peer_id: "node-b".into(),
        local_device_count: 2,
        allowed_digests: [p.model_digest.clone()].into(),
        trusted_gateways: ["gw-1".to_owned()].into(),
        ..WorkerPolicy::default()
    };
    let now = p.issued_at_s + 10;
    let mut cache = ReplayCache::new(8);
    assert_eq!(
        authorize_plan(&p, &pol, &ver, &mut cache, now)
            .unwrap()
            .index,
        1
    );
    assert_eq!(
        authorize_plan(&p, &pol, &ver, &mut cache, now)
            .unwrap_err()
            .code,
        ErrorCode::PlanReplay
    );
    let fresh = || ReplayCache::new(8);
    assert_eq!(
        authorize_plan(&p, &pol, &ver, &mut fresh(), p.expires_at_s)
            .unwrap_err()
            .code,
        ErrorCode::PlanExpired
    );
    let mut tampered = p.clone();
    tampered.stages[1].layer_begin = 7;
    tampered.stages[0].layer_end = 7;
    assert_eq!(
        authorize_plan(&tampered, &pol, &ver, &mut fresh(), now)
            .unwrap_err()
            .code,
        ErrorCode::BadSignature
    );
    let other = WorkerPolicy {
        local_peer_id: "node-c".into(),
        ..pol.clone()
    };
    assert_eq!(
        authorize_plan(&p, &other, &ver, &mut fresh(), now)
            .unwrap_err()
            .code,
        ErrorCode::NotAssigned
    );
    let nodigest = WorkerPolicy {
        allowed_digests: Default::default(),
        ..pol.clone()
    };
    assert_eq!(
        authorize_plan(&p, &nodigest, &ver, &mut fresh(), now)
            .unwrap_err()
            .code,
        ErrorCode::ModelNotAllowed
    );
    let nogw = WorkerPolicy {
        trusted_gateways: Default::default(),
        ..pol
    };
    assert_eq!(
        authorize_plan(&p, &nogw, &ver, &mut fresh(), now)
            .unwrap_err()
            .code,
        ErrorCode::UntrustedSigner
    );

    // Non-canonical and trailing bytes are refused.
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        decode_plan(&trailing).unwrap_err().code,
        ErrorCode::InvalidPlan
    );
    assert!(decode_plan(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn frame_vectors_match_byte_for_byte() {
    let mut n = 0;
    for line in include_str!("vectors/frames.txt")
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
    {
        let f: Vec<&str> = line.split_whitespace().collect();
        let t = MsgType::from_u16(f[0].parse().unwrap()).unwrap();
        let (sid, seq) = (f[1].parse::<u64>().unwrap(), f[2].parse::<u64>().unwrap());
        let (payload, frame) = (hex(f[3]), hex(f[4]));
        assert_eq!(
            encode(t, sid, seq, &payload, DEFAULT_MAX_PAYLOAD).unwrap(),
            frame
        );
        let (d, used) = decode(&frame, DEFAULT_MAX_PAYLOAD).unwrap();
        assert_eq!(
            (
                d.header.msg_type,
                d.header.session_id,
                d.header.sequence,
                d.payload,
                used
            ),
            (t, sid, seq, payload, frame.len())
        );
        n += 1;
    }
    assert_eq!(n, 12);
}
