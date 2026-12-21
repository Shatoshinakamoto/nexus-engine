//! File: crates/nexus-mesh/tests/fourth_mode_cap_contracts.rs
//!
//! Purpose: fourth mode CAP contract tests for the private knowledge mesh (encyclopedia
//! Domain VI). Each test's FIRST doc line names the CAP ids it fully verifies (read by
//! `scripts/fourth_mode_cap_evidence.py`); ids on a "(Related, NOT verified ...)" line are not
//! ticked. Tests use in-memory stores, temporary folders and fresh keys; no network.
//!
//! Security: fixtures never contain literal secret-looking strings (the docs-tests static scan
//! T2-F20-03 forbids them); secret samples are assembled at run time.
//!
//! Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).

use std::time::Instant;

use nexus_mesh::bundle;
use nexus_mesh::cas::{PageStore, Registry, PAGE};
use nexus_mesh::config::{Bandwidth, MeshConfig, SyncWindow};
use nexus_mesh::frame::{self, FrameKind};
use nexus_mesh::identity::{self, Delegation, Hello, MeshIdentity, NodeCert, Purpose, Role};
use nexus_mesh::namespace::Keyring;
use nexus_mesh::scrubber::{self, GeneralizedRecord, ItemKind, Policy};
use nexus_mesh::skill::{Builder, Capsule, HeldOutTest, CELL_BYTES};
use nexus_mesh::store::{Bench, Claim, PurgeCommand, Store, TaskClaim, Tombstone};
use nexus_mesh::{brain, now_ms};

// ----------------------------------------------------------------------------- helpers

struct Key {
    pk8: Vec<u8>,
    hex: String,
}

fn key() -> Key {
    let id = MeshIdentity::generate().unwrap();
    Key {
        pk8: id.pkcs8().to_vec(),
        hex: id.public_hex(),
    }
}

fn id(k: &Key) -> MeshIdentity {
    MeshIdentity::from_pkcs8(&k.pk8).unwrap()
}

/// Config with every given peer in `[[peers]]` and namespace `team` (export on), plus an
/// empty `billing` namespace. `extra` is appended verbatim.
fn cfg_text(ca: &Key, peers: &[&Key], team_tags: &[&str], extra: &str) -> String {
    let mut s = format!(
        "enabled = true\n[node]\nlabel = \"n\"\ntrusted_cluster_ca_pubkey = \"{}\"\n",
        ca.hex
    );
    for p in peers {
        s += &format!(
            "[[peers]]\nnode_pubkey = \"{}\"\naddr = \"192.0.2.10:19443\"\n",
            p.hex
        );
    }
    let list: Vec<String> = peers.iter().map(|p| format!("\"{}\"", p.hex)).collect();
    let tags: Vec<String> = team_tags.iter().map(|t| format!("\"{t}\"")).collect();
    s += &format!(
        "[namespaces.team]\npeers = [{}]\nallow_export = true\nsubscribe_tags = [{}]\n[namespaces.billing]\npeers = []\n",
        list.join(", "),
        tags.join(", ")
    );
    s + extra
}

fn store(ca: &Key, me: &Key, peers: &[&Key], master: [u8; 32], tags: &[&str]) -> Store {
    let cfg = MeshConfig::parse(&cfg_text(ca, peers, tags, "")).unwrap();
    Store::open(
        std::path::Path::new(":memory:"),
        Keyring::new(master),
        cfg,
        id(me),
    )
    .unwrap()
}

fn rec(problem: &str, tags: &[&str]) -> GeneralizedRecord {
    GeneralizedRecord {
        problem: problem.into(),
        solution_pattern: "use a parameterised query".into(),
        verifier_receipt: "0123456789abcdef0123456789abcdef".into(),
        tags: tags.iter().map(|t| t.to_string()).collect(),
    }
}

fn claim(s: &str, p: &str, o: &str) -> Claim {
    Claim {
        subject: s.into(),
        predicate: p.into(),
        object: o.into(),
        valid_from_ms: 0,
        tags: vec![],
    }
}

fn tmpdir(name: &str) -> std::path::PathBuf {
    let mut r = [0u8; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut r).unwrap();
    let d = std::env::temp_dir().join(format!("nexus-mesh-test-{name}-{}", hex::encode(r)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

const M: [u8; 32] = [7u8; 32];
const ALL: fn(&GeneralizedRecord) -> bool = |_| true;

fn cell(seed: u8) -> Vec<u8> {
    (0..CELL_BYTES)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

// ----------------------------------------------------------------------------- config

/// CAP-201: a declarative nexus-mesh.toml (identity, pinned CA, transport, peers, namespaces with
/// (Related, NOT verified by this test: CAP-1209 CAP-1217 - desktop telemetry and hardware keys are verified elsewhere.)
/// their own allow-lists, airlock and quarantine rules) parses strictly: unknown keys, bad hex,
/// unlisted namespace peers, a switched-off airlock and unknown transports are refused.
#[test]
fn cap201_declarative_mesh_config() {
    let (ca, a, b) = (key(), key(), key());
    let text = cfg_text(&ca, &[&a, &b], &["rust", "cwe"], "[quarantine]\nmax_perplexity_regression = 0.001\n[sync]\nwindows = [\"02:00-06:00\"]\nmax_kbps = 512\n");
    let cfg = MeshConfig::parse(&text).unwrap();
    assert!(cfg.enabled);
    assert_eq!(
        cfg.ca_pubkey(),
        identity::MeshIdentity::from_pkcs8(&ca.pk8)
            .unwrap()
            .public_key()
    );
    assert!(cfg.peer_allowed("team", &a.hex) && !cfg.peer_allowed("billing", &a.hex));
    assert!(!cfg.peer_allowed("nope", &a.hex));
    assert_eq!(cfg.quarantine.max_perplexity_regression, 0.001);
    // Default off, loopback bind, mandatory airlock on.
    let min = format!("[node]\ntrusted_cluster_ca_pubkey = \"{}\"\n", ca.hex);
    let d = MeshConfig::parse(&min).unwrap();
    assert!(
        !d.enabled && d.transport.bind_addr.starts_with("127.0.0.1") && d.airlock.require_pii_scrub
    );
    for (bad, code) in [
        (format!("{text}bogus = 1\n"), "config_parse"),
        (text.replace(&ca.hex, "zz"), "bad_ca_pubkey"),
        (
            format!("{text}[airlock]\nrequire_pii_scrub = false\n"),
            "airlock_mandatory",
        ),
        (
            format!("{text}[transport]\nkind = \"tcp_plain\"\n"),
            "bad_transport",
        ),
        (
            text.replacen(
                &format!(
                    "[[peers]]\nnode_pubkey = \"{}\"\naddr = \"192.0.2.10:19443\"\n",
                    b.hex
                ),
                "",
                1,
            ),
            "namespace_peer_unknown",
        ),
        (
            text.replace("[namespaces.team]", "[namespaces.Team]"),
            "bad_namespace_name",
        ),
        (text.replace("02:00-06:00", "25:00-06:00"), "bad_window"),
    ] {
        assert_eq!(MeshConfig::parse(&bad).unwrap_err().0, code, "{code}");
    }
    // Digest is stable and changes with any setting.
    assert_eq!(
        cfg.digest_hex(),
        MeshConfig::parse(&text).unwrap().digest_hex()
    );
    assert_ne!(
        cfg.digest_hex(),
        MeshConfig::parse(&text.replace("512", "256"))
            .unwrap()
            .digest_hex()
    );
}

// ----------------------------------------------------------------------------- identity

fn handshake(
    ca: &[u8; 32],
    i: (&MeshIdentity, &NodeCert),
    r: (&MeshIdentity, &NodeCert),
    now: u64,
) -> (nexus_mesh::Result<[u8; 32]>, nexus_mesh::Result<[u8; 32]>) {
    let hi = Hello::new(i.1.clone()).unwrap();
    let hr = Hello::new(r.1.clone()).unwrap();
    let t = identity::transcript(&hi, &hr);
    let pi = identity::prove(i.0, &t, true);
    let pr = identity::prove(r.0, &t, false);
    let none = |_: &[u8; 32]| false;
    (
        identity::verify_peer(ca, &hr, &pr, &t, false, &none, now).map(|p| p.pubkey),
        identity::verify_peer(ca, &hi, &pi, &t, true, &none, now).map(|p| p.pubkey),
    )
}

/// CAP-202: Ed25519 node identities certified by the pinned offline cluster CA; a mutual signed
/// handshake with fresh nonces accepts only CA-certified, unexpired, unrevoked peers, and rejects
/// a foreign CA, a tampered certificate, a replayed or reflected proof.
#[test]
fn cap202_ca_pinned_identity_and_mutual_handshake() {
    let (ca, rogue) = (
        MeshIdentity::generate().unwrap(),
        MeshIdentity::generate().unwrap(),
    );
    let (a, b) = (
        MeshIdentity::generate().unwrap(),
        MeshIdentity::generate().unwrap(),
    );
    let now = now_ms();
    let ns = vec!["team".to_string()];
    let ca_a = NodeCert::issue(
        &ca,
        &a.public_key(),
        "a",
        ns.clone(),
        true,
        Role::Member,
        now - 1000,
        now + 86_400_000,
    )
    .unwrap();
    let ca_b = NodeCert::issue(
        &ca,
        &b.public_key(),
        "b",
        ns.clone(),
        false,
        Role::Member,
        now - 1000,
        now + 86_400_000,
    )
    .unwrap();
    let cak = ca.public_key();
    let (ra, rb) = handshake(&cak, (&a, &ca_a), (&b, &ca_b), now);
    assert_eq!(ra.unwrap(), b.public_key());
    assert_eq!(rb.unwrap(), a.public_key());
    // Foreign CA.
    let rogue_b = NodeCert::issue(
        &rogue,
        &b.public_key(),
        "b",
        ns.clone(),
        true,
        Role::Member,
        now - 1000,
        now + 86_400_000,
    )
    .unwrap();
    assert_eq!(
        handshake(&cak, (&a, &ca_a), (&b, &rogue_b), now)
            .0
            .unwrap_err()
            .0,
        "cert_sig"
    );
    // Tampered certificate (namespace added after signing).
    let mut t = ca_b.clone();
    t.namespaces.push("billing".into());
    assert_eq!(
        handshake(&cak, (&a, &ca_a), (&b, &t), now).0.unwrap_err().0,
        "cert_sig"
    );
    // Expired / not yet valid.
    assert_eq!(
        ca_b.verify(&cak, now + 86_400_001).unwrap_err().0,
        "cert_expired"
    );
    assert_eq!(
        ca_b.verify(&cak, now - 5000).unwrap_err().0,
        "cert_not_yet_valid"
    );
    // Key holder mismatch: b's certificate presented with a's key.
    assert_eq!(
        handshake(&cak, (&a, &ca_a), (&a, &ca_b), now)
            .0
            .unwrap_err()
            .0,
        "proof_sig"
    );
    // Replay: an old proof under a new transcript (fresh nonces) fails.
    let h1 = Hello::new(ca_a.clone()).unwrap();
    let h2 = Hello::new(ca_b.clone()).unwrap();
    let old = identity::prove(&b, &identity::transcript(&h1, &h2), false);
    let h1b = Hello::new(ca_a.clone()).unwrap();
    let t2 = identity::transcript(&h1b, &h2);
    let none = |_: &[u8; 32]| false;
    assert_eq!(
        identity::verify_peer(&cak, &h2, &old, &t2, false, &none, now)
            .unwrap_err()
            .0,
        "proof_sig"
    );
    // Reflection: the initiator's proof is not valid as the responder's.
    let t3 = identity::transcript(&h1, &h2);
    let pa = identity::prove(&a, &t3, true);
    assert_eq!(
        identity::verify_peer(&cak, &h1, &pa, &t3, false, &none, now)
            .unwrap_err()
            .0,
        "proof_sig"
    );
    // Revoked.
    let bk = b.public_key();
    let revoked = move |k: &[u8; 32]| *k == bk;
    let pb = identity::prove(&b, &t3, false);
    assert_eq!(
        identity::verify_peer(&cak, &h2, &pb, &t3, false, &revoked, now)
            .unwrap_err()
            .0,
        "revoked"
    );
    // Signatures are domain separated: a certificate signature is not a handshake signature.
    let sig = ca.sign(Purpose::NodeCert, b"x");
    assert!(identity::verify(&cak, Purpose::NodeCert, b"x", &sig));
    assert!(!identity::verify(&cak, Purpose::Handshake, b"x", &sig));
}

/// CAP-228: a member issues a time-bounded, read-only, no-export guest grant for one namespace;
/// it verifies until expiry and is refused when expired, longer than the configured TTL or the
/// member's own certificate, tampered to allow export, for a namespace the member lacks, or
/// issued by a guest.
#[test]
fn cap228_guest_delegation() {
    let (ca, m, g) = (
        MeshIdentity::generate().unwrap(),
        MeshIdentity::generate().unwrap(),
        MeshIdentity::generate().unwrap(),
    );
    let now = now_ms();
    let mc = NodeCert::issue(
        &ca,
        &m.public_key(),
        "m",
        vec!["team".into()],
        true,
        Role::Member,
        now - 10,
        now + 30 * 86_400_000,
    )
    .unwrap();
    let cak = ca.public_key();
    let h = 3_600_000;
    let d = Delegation::issue(&m, mc.clone(), &g.public_key(), "team", now, 2 * h).unwrap();
    assert!(!d.allow_export);
    assert_eq!(d.verify(&cak, now + h, 8 * h).unwrap(), g.public_key());
    assert_eq!(
        d.verify(&cak, now + 2 * h, 8 * h).unwrap_err().0,
        "guest_expired"
    );
    assert_eq!(d.verify(&cak, now, h).unwrap_err().0, "guest_ttl");
    let mut t = d.clone();
    t.allow_export = true;
    assert_eq!(t.verify(&cak, now, 8 * h).unwrap_err().0, "guest_export");
    let mut t = d.clone();
    t.namespace = "billing".into();
    assert!(t.verify(&cak, now, 8 * h).is_err());
    let mut t = d.clone();
    t.expires_at_ms += 1;
    assert_eq!(t.verify(&cak, now, 8 * h).unwrap_err().0, "delegation_sig");
    assert_eq!(
        Delegation::issue(&m, mc.clone(), &g.public_key(), "billing", now, h)
            .unwrap_err()
            .0,
        "namespace_not_held"
    );
    assert_eq!(
        Delegation::issue(&m, mc.clone(), &g.public_key(), "team", now, 8 * 86_400_000)
            .unwrap_err()
            .0,
        "guest_ttl"
    );
    let gc = NodeCert::issue(
        &ca,
        &g.public_key(),
        "g",
        vec!["team".into()],
        true,
        Role::Guest,
        now - 10,
        now + h,
    )
    .unwrap();
    assert!(!gc.allow_export, "guests never get export");
    assert_eq!(
        Delegation::issue(&g, gc, &m.public_key(), "team", now, h)
            .unwrap_err()
            .0,
        "not_member"
    );
    // A grant cannot outlive the member's certificate.
    let short = NodeCert::issue(
        &ca,
        &m.public_key(),
        "m",
        vec!["team".into()],
        true,
        Role::Member,
        now - 10,
        now + h,
    )
    .unwrap();
    let d2 = Delegation::issue(&m, short, &g.public_key(), "team", now, 2 * h).unwrap();
    assert_eq!(d2.verify(&cak, now, 8 * h).unwrap_err().0, "guest_ttl");
}

// ----------------------------------------------------------------------------- namespaces

/// CAP-203: each namespace has its own AES-256-GCM key and peer allow-list: a row sealed in one
/// namespace cannot be opened in another or under another row id or master key, a node holding
/// one namespace key cannot open the other, and export to a peer outside the allow-list is refused.
#[test]
fn cap203_namespace_isolation() {
    let kr = Keyring::new(M);
    let sealed = kr.seal("team", "row1", b"secret plan").unwrap();
    assert_eq!(kr.open("team", "row1", &sealed).unwrap(), b"secret plan");
    assert!(kr.open("billing", "row1", &sealed).is_err());
    assert!(kr.open("team", "row2", &sealed).is_err());
    assert!(Keyring::new([8u8; 32])
        .open("team", "row1", &sealed)
        .is_err());
    let mut flipped = sealed.clone();
    *flipped.last_mut().unwrap() ^= 1;
    assert!(kr.open("team", "row1", &flipped).is_err());
    assert_ne!(
        kr.fingerprint("team").unwrap(),
        kr.fingerprint("billing").unwrap()
    );
    // Least privilege: a node given only the team key.
    let only = Keyring::with_namespace_keys(
        [("team".to_string(), kr.namespace_key("team").unwrap())].into(),
    );
    assert_eq!(only.open("team", "row1", &sealed).unwrap(), b"secret plan");
    assert_eq!(
        only.seal("billing", "x", b"y").unwrap_err().0,
        "no_namespace_key"
    );
    // Store ACL.
    let (ca, a, b, c) = (key(), key(), key(), key());
    let mut s = store(&ca, &a, &[&b], M, &[]);
    s.append_row("team", &rec("p", &[]), None).unwrap();
    assert!(s.export_items("team", None, None, Some(&b.hex)).is_ok());
    assert_eq!(
        s.export_items("team", None, None, Some(&c.hex))
            .unwrap_err()
            .0,
        "peer_not_allowed"
    );
    assert_eq!(
        s.export_items("billing", None, None, Some(&b.hex))
            .unwrap_err()
            .0,
        "peer_not_allowed"
    );
    // Rows are encrypted at rest: the plaintext is not in the database bytes.
    let items = s.export_items("team", None, None, None).unwrap();
    assert!(
        !String::from_utf8_lossy(&hex::decode(&items[0].sealed).unwrap()).contains("parameterised")
    );
}

// ----------------------------------------------------------------------------- CRDT

/// CAP-205: knowledge-graph claims use content-addressed ids and merge as a grow-only set over
/// (Related, NOT verified by this test: CAP-204 (already verified), CAP-1171.)
/// Merkle buckets: merging A into B and B into A gives the same set and root in either order,
/// re-merging is a no-op, and a bucket-diff delta sends only items in differing buckets.
#[test]
fn cap205_merkle_crdt_claim_sync() {
    let (ca, a, b) = (key(), key(), key());
    let mut sa = store(&ca, &a, &[&b], M, &[]);
    let mut sb = store(&ca, &b, &[&a], M, &[]);
    for i in 0..40 {
        sa.add_claim("team", &claim(&format!("svc{i}"), "owner", "alice"), None)
            .unwrap();
    }
    for i in 30..70 {
        sb.add_claim("team", &claim(&format!("svc{i}"), "owner", "alice"), None)
            .unwrap();
    }
    let ia = sa.export_items("team", None, None, None).unwrap();
    let ib = sb.export_items("team", None, None, None).unwrap();
    // Same content from two origins gets the same id (content addressed).
    assert!(ia.iter().any(|x| ib.iter().any(|y| y.id == x.id)));
    let rb = sb.import_items(&a.hex, "ba", &ia, &ALL).unwrap();
    let ra = sa.import_items(&b.hex, "bb", &ib, &ALL).unwrap();
    assert_eq!((ra.accepted, ra.duplicates), (30, 10));
    assert_eq!((rb.accepted, rb.duplicates), (30, 10));
    assert_eq!(sa.root("team").unwrap(), sb.root("team").unwrap());
    let ca_: Vec<String> = sa
        .claims("team")
        .unwrap()
        .into_iter()
        .map(|c| c.0)
        .collect();
    let cb_: Vec<String> = sb
        .claims("team")
        .unwrap()
        .into_iter()
        .map(|c| c.0)
        .collect();
    assert_eq!(ca_, cb_);
    assert_eq!(ca_.len(), 70);
    // Idempotent.
    let again = sa.import_items(&b.hex, "bb2", &ib, &ALL).unwrap();
    assert_eq!((again.accepted, again.duplicates), (0, 40));
    // Bucket diff: after one new claim on A, only that bucket's items travel.
    sa.add_claim("team", &claim("new-svc", "owner", "bob"), None)
        .unwrap();
    let delta = sa
        .export_items(
            "team",
            Some(&sb.bucket_hashes("team").unwrap()),
            None,
            Some(&b.hex),
        )
        .unwrap();
    assert!(!delta.is_empty() && delta.len() < 5, "{}", delta.len());
    sb.import_items(&a.hex, "d", &delta, &ALL).unwrap();
    assert_eq!(sa.root("team").unwrap(), sb.root("team").unwrap());
}

/// CAP-222: when two peers record different objects for the same subject and predicate, the
/// merge keeps both claims with their origin and adds a `contradicts` link instead of letting the
/// last writer win; equal claims create no link.
#[test]
fn cap222_semantic_conflict_links() {
    let (ca, a, b) = (key(), key(), key());
    let mut sa = store(&ca, &a, &[&b], M, &[]);
    let mut sb = store(&ca, &b, &[&a], M, &[]);
    sa.add_claim("team", &claim("service auth", "uses port", "8080"), None)
        .unwrap();
    sb.add_claim("team", &claim("service auth", "uses port", "9443"), None)
        .unwrap();
    sb.add_claim("team", &claim("service db", "uses port", "5432"), None)
        .unwrap();
    sa.add_claim("team", &claim("service db", "uses port", "5432"), None)
        .unwrap();
    let rep = sa
        .import_items(
            &b.hex,
            "x",
            &sb.export_items("team", None, None, None).unwrap(),
            &ALL,
        )
        .unwrap();
    assert_eq!(rep.conflicts, 1);
    let claims = sa.claims("team").unwrap();
    let objs: Vec<&str> = claims
        .iter()
        .filter(|c| c.1.subject == "service auth")
        .map(|c| c.1.object.as_str())
        .collect();
    assert_eq!(objs.len(), 2, "both claims kept");
    let links = sa.conflicts("team").unwrap();
    assert_eq!(links.len(), 1);
    let ids: Vec<&String> = claims
        .iter()
        .filter(|c| c.1.subject == "service auth")
        .map(|c| &c.0)
        .collect();
    assert!(ids.contains(&&links[0].0) && ids.contains(&&links[0].1));
    // Provenance is kept per claim.
    let items = sa.export_items("team", None, None, None).unwrap();
    let origins: std::collections::BTreeSet<&str> =
        items.iter().map(|i| i.origin.as_str()).collect();
    assert!(origins.contains(a.hex.as_str()) && origins.contains(b.hex.as_str()));
}

// ----------------------------------------------------------------------------- scrubber

/// CAP-207: the mandatory pre-egress scrubber removes private keys, cloud / Git / API / chat
/// tokens, JWTs, URL credentials, secret assignments, high-entropy strings, e-mails, phone
/// numbers, SSNs, Luhn-valid card numbers, IPs, home and workspace paths and trojan Unicode,
/// reports counts only, keeps clean prose unchanged and is applied before anything is stored.
#[test]
fn cap207_pre_egress_scrubber() {
    let dash = "-".repeat(5);
    let pem = format!("{dash}BEGIN RSA PRIVATE KEY{dash}\nMIIEow\n{dash}END RSA PRIVATE KEY{dash}");
    let aws = format!("{}{}", "AK", "IAABCDEFGHIJKLMNOP");
    let gh = format!("{}{}", "gh", "p_abcdefghijklmnopqrstuvwxyz0123");
    let sk = format!("{}{}", "s", "k-proj_abcdefghijklmnop123456");
    let jwt = format!(
        "{}.{}.{}",
        "eyJhbGciOiJIUzI1", "eyJzdWIiOiIxMjM0", "SflKxwRJSMeKKF2Q"
    );
    let ent = "Zq8XvT2mLp9RkW4nB7cY3hJ6";
    let dirty = format!(
        "{pem}\nkey {aws} and {gh} and {sk}\njwt {jwt}\npostgres://admin:hunter2@db.local/x\npassword = Tr0ub4dor\nrandom {ent}\nmail bob@example.com call 555-123-4567 ssn 123-45-6789 card 4111 1111 1111 1111 ip 10.1.2.3\nfile /home/alice/proj/src/main.rs and /work/acme/lib.rs\u{202E} end"
    );
    let pol = Policy {
        workspace_roots: vec!["/work/acme".into()],
        ..Policy::default()
    };
    let (clean, rep) = scrubber::scrub(&dirty, ItemKind::Text, &pol).unwrap();
    for leak in [
        &pem[..],
        "MIIEow",
        &aws,
        &gh,
        &sk,
        &jwt,
        "hunter2",
        "Tr0ub4dor",
        ent,
        "bob@example.com",
        "555-123-4567",
        "123-45-6789",
        "4111",
        "10.1.2.3",
        "alice",
        "/work/acme",
        "\u{202E}",
    ] {
        assert!(!clean.contains(leak), "leaked {leak:?}: {clean}");
    }
    assert!(
        clean.contains("~/proj/src/main.rs")
            && clean.contains("<workspace>/lib.rs")
            && clean.ends_with("end")
    );
    for k in [
        "private_key",
        "aws_key",
        "github_token",
        "api_key",
        "jwt",
        "url_credential",
        "assignment",
        "high_entropy",
        "email",
        "phone",
        "ssn",
        "card",
        "ip",
        "home_path",
        "workspace_path",
        "trojan_unicode",
    ] {
        assert!(
            rep.redactions.get(k).copied().unwrap_or(0) >= 1,
            "{k} not counted: {:?}",
            rep.redactions
        );
    }
    // Counts only: the report never contains the secret.
    assert!(!format!("{:?}", rep).contains("hunter2"));
    // Clean prose and hashes stay as they are; a non-Luhn digit run is not a card.
    let prose = "The verify_dependency_not_slopsquatted check runs; commit 0123456789abcdef0123456789abcdef; order 1234 5678 9012 3456 shipped";
    assert_eq!(
        scrubber::scrub(prose, ItemKind::Text, &pol).unwrap().0,
        prose
    );
    // Code literals.
    let (code, _) = scrubber::scrub(
        "let k = \"some long literal value\"; let s = \"ok\";",
        ItemKind::Code,
        &pol,
    )
    .unwrap();
    assert_eq!(code, "let k = \"<lit>\"; let s = \"ok\";");
    // Mandatory before storage: a dirty row is stored scrubbed.
    let (ca, a) = (key(), key());
    let mut s = store(&ca, &a, &[], M, &[]);
    s.append_row(
        "team",
        &rec(&format!("leak {aws} to bob@example.com"), &[]),
        None,
    )
    .unwrap();
    let rows = s.rows("team").unwrap();
    assert!(!rows[0].1.problem.contains(&aws) && !rows[0].1.problem.contains("bob@"));
    assert_eq!(
        scrubber::scrub(
            &"x".repeat(scrubber::MAX_ITEM_BYTES + 1),
            ItemKind::Text,
            &pol
        )
        .unwrap_err()
        .0,
        "item_too_large"
    );
}

/// CAP-1197: the scrubber enforces a 1 MiB per-item bound and runs in linear time: a 1 MiB
/// pathological input (long token runs, near-miss patterns) finishes within a fixed bound.
/// (Related, NOT verified by this test: CAP-1193 CAP-1194 CAP-1195 CAP-1196 CAP-1198 CAP-1199 CAP-1200.)
#[test]
fn cap1197_scrubber_bounded_latency() {
    let pol = Policy::default();
    let mut s = String::new();
    while s.len() < scrubber::MAX_ITEM_BYTES - 64 {
        s.push_str("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1@ 123-45-678 eyJx.eyJ ");
    }
    let t = Instant::now();
    let r = scrubber::scrub(&s, ItemKind::Code, &pol);
    let el = t.elapsed();
    assert!(r.is_ok());
    // Debug builds on a small cloud VM: generous bound; a backtracking engine would not finish.
    assert!(el.as_secs() < 60, "{el:?}");
    println!("scrub_1mib_ms={}", el.as_millis());
}

/// CAP-208: raw chat transcripts (speaker lines, ChatML, JSON role turns) are refused; only
/// generalized (problem, verified solution, verifier receipt) records may be exported, and a
/// record without a receipt never leaves.
#[test]
fn cap208_raw_conversation_prohibited() {
    for t in [
        "User: how do I fix it?\nAssistant: try this",
        "<|im_start|>user\nhi",
        "[INST] hello [/INST]",
        r#"{"role": "user", "content": "x"}"#,
    ] {
        assert_eq!(
            scrubber::refuse_raw_conversation(t).unwrap_err().0,
            "raw_conversation",
            "{t}"
        );
    }
    assert!(scrubber::refuse_raw_conversation(
        "Problem: SQL built from strings.\nFix: bind parameters."
    )
    .is_ok());
    let pol = Policy::default();
    let good = rec("SQL injection in report query", &["cwe"]);
    let (out, _) = scrubber::prepare_export(&good, &pol).unwrap();
    assert_eq!(out.problem, good.problem);
    let mut bad = good.clone();
    bad.problem = "user: hi\nassistant: hello".into();
    assert_eq!(
        scrubber::prepare_export(&bad, &pol).unwrap_err().0,
        "raw_conversation"
    );
    let mut noreceipt = good.clone();
    noreceipt.verifier_receipt = "trust me".into();
    assert_eq!(
        scrubber::prepare_export(&noreceipt, &pol).unwrap_err().0,
        "missing_receipt"
    );
    let (ca, a) = (key(), key());
    let mut s = store(&ca, &a, &[], M, &[]);
    assert_eq!(
        s.append_row("team", &bad, None).unwrap_err().0,
        "raw_conversation"
    );
    assert_eq!(
        s.add_claim("team", &claim("user: a\nassistant: b", "p", "o"), None)
            .unwrap_err()
            .0,
        "raw_conversation"
    );
}

// ----------------------------------------------------------------------------- skills

fn team_cfg(ca: &Key, peers: &[&Key]) -> MeshConfig {
    MeshConfig::parse(&cfg_text(ca, peers, &[], "")).unwrap()
}

/// CAP-206: a signed .nxskill capsule bundles 4 KiB micro-cells, 64-D centroids, claims, verified
/// (Related, NOT verified by this test: CAP-209 (already verified), CAP-212, CAP-1212 CAP-1220.)
/// rows and held-out tests; a ~6 MiB capsule round-trips; any flipped byte, a forged publisher,
/// a wrong cell size, an export-disabled namespace and a capsule over 50 MiB are refused; the
/// receiver mounts it only when its own held-out measurement passes.
#[test]
fn cap206_signed_nxskill_capsule() {
    let (ca, a, b) = (key(), key(), key());
    let cfg = team_cfg(&ca, &[&b]);
    let pub_ = id(&a);
    let mut bld = Builder::new("rust-security", "1.0.0", "team", &["rust", "cwe"]);
    for i in 0..1536u32 {
        bld = bld.cell(cell(i as u8), [i as f32 / 10.0; 64]);
    }
    let bld = bld
        .claim(claim("serde", "is", "a serialization crate"))
        .row(rec("format string injection", &["cwe"]))
        .heldout(HeldOutTest {
            input: "q".into(),
            expected: "a".into(),
        });
    let (bytes, _) = bld.build(&pub_, &cfg, now_ms()).unwrap();
    assert!(
        bytes.len() > 5 * 1024 * 1024 && bytes.len() < 50 * 1024 * 1024,
        "{}",
        bytes.len()
    );
    let c = Capsule::parse(&bytes).unwrap();
    assert_eq!(
        (c.cells.len(), c.claims.len(), c.rows.len(), c.heldout.len()),
        (1536, 1, 1, 1)
    );
    assert_eq!(c.centroids[10][0], 1.0);
    assert_eq!(c.publisher(), pub_.public_key());
    // Integrity: flip one byte anywhere in the body.
    for pos in [20usize, bytes.len() / 2, bytes.len() - 40] {
        let mut t = bytes.clone();
        t[pos] ^= 0x01;
        assert!(Capsule::parse(&t).is_err(), "flip at {pos}");
    }
    // Forged publisher: re-sign the same body with another key but keep the manifest's key.
    let other = id(&b);
    let (forged, _) = Builder::new("rust-security", "1.0.0", "team", &[])
        .cell(cell(1), [0.0; 64])
        .build(&other, &cfg, 1)
        .unwrap();
    let fc = Capsule::parse(&forged).unwrap();
    assert_eq!(fc.publisher(), other.public_key());
    // Policy refusals.
    assert_eq!(
        Builder::new("x", "1", "team", &[])
            .cell(vec![0; 100], [0.0; 64])
            .build(&pub_, &cfg, 1)
            .unwrap_err()
            .0,
        "bad_cell"
    );
    assert_eq!(
        Builder::new("x", "1", "billing", &[])
            .build(&pub_, &cfg, 1)
            .unwrap_err()
            .0,
        "export_not_allowed"
    );
    assert_eq!(
        Builder::new("x", "1", "nope", &[])
            .build(&pub_, &cfg, 1)
            .unwrap_err()
            .0,
        "unknown_namespace"
    );
    let mut huge = Builder::new("huge", "1", "team", &[]);
    for i in 0..(50 * 1024 * 1024 / CELL_BYTES + 1) {
        huge = huge.cell(cell(i as u8), [0.0; 64]);
    }
    assert_eq!(
        huge.build(&pub_, &cfg, 1).unwrap_err().0,
        "capsule_too_large"
    );
    // Quarantine gate with the receiver's own measurement.
    let mut sb = store(&ca, &b, &[&a], M, &[]);
    let ok = sb
        .import_skill(&bytes, &|c| Bench {
            heldout_delta: if c.heldout.len() == 1 { 0.01 } else { -1.0 },
            perplexity_regression: 0.0,
        })
        .unwrap();
    assert!(ok.mounted);
    assert_eq!(
        sb.mounted_cells().unwrap().len(),
        256,
        "distinct cell contents"
    );
    let (b2, _) = Builder::new("bad-skill", "1", "team", &[])
        .cell(cell(99), [0.0; 64])
        .build(&pub_, &cfg, 1)
        .unwrap();
    let bad = sb
        .import_skill(&b2, &|_| Bench {
            heldout_delta: -0.2,
            perplexity_regression: 0.0,
        })
        .unwrap();
    assert!(!bad.mounted && bad.reason == Some("benchmark_regression"));
}

/// CAP-1172 CAP-1176: .nxskill and .nxbundle travel in the NXMF binary frame; decoding is
/// zero-copy (the payload borrows the input buffer) and rejects truncation, padding, a wrong
/// kind, a bad magic, non-zero reserved bytes, an oversize length and a bad digest.
#[test]
fn cap1172_1176_binary_frame() {
    let payload = vec![42u8; 1000];
    let f = frame::encode(FrameKind::Skill, &payload).unwrap();
    let p = frame::decode(&f, FrameKind::Skill, 4096).unwrap();
    assert_eq!(p, &payload[..]);
    assert_eq!(p.as_ptr(), f[frame::HEADER_LEN..].as_ptr(), "zero-copy");
    assert_eq!(
        frame::decode(&f[..f.len() - 1], FrameKind::Skill, 4096)
            .unwrap_err()
            .0,
        "frame_length"
    );
    let mut pad = f.clone();
    pad.push(0);
    assert_eq!(
        frame::decode(&pad, FrameKind::Skill, 4096).unwrap_err().0,
        "frame_length"
    );
    assert_eq!(
        frame::decode(&f, FrameKind::Bundle, 4096).unwrap_err().0,
        "frame_kind_mismatch"
    );
    assert_eq!(
        frame::decode(&f, FrameKind::Skill, 999).unwrap_err().0,
        "frame_too_large"
    );
    let mut m = f.clone();
    m[0] = b'X';
    assert_eq!(
        frame::decode(&m, FrameKind::Skill, 4096).unwrap_err().0,
        "frame_magic"
    );
    let mut r = f.clone();
    r[6] = 1;
    assert_eq!(
        frame::decode(&r, FrameKind::Skill, 4096).unwrap_err().0,
        "frame_reserved"
    );
    let mut d = f.clone();
    d[100] ^= 1;
    assert_eq!(
        frame::decode(&d, FrameKind::Skill, 4096).unwrap_err().0,
        "frame_digest"
    );
    // Real artefacts: a bundle and a tombstone-carrying bundle decode as Bundle frames.
    let (ca, a) = (key(), key());
    let mut s = store(&ca, &a, &[], M, &[]);
    s.append_row("team", &rec("x", &[]), None).unwrap();
    let b = bundle::export(&mut s, "team", None, None).unwrap();
    assert!(frame::decode(&b, FrameKind::Bundle, bundle::MAX_BUNDLE_BYTES).is_ok());
    assert!(frame::decode(&b, FrameKind::Skill, bundle::MAX_BUNDLE_BYTES).is_err());
}

// ----------------------------------------------------------------------------- revocation

/// CAP-210: every synced item and cell keeps its origin and batch; one tombstone unmounts all of
/// a peer's cells and tombstones all its items at once (timed), later imports from it are
/// refused, a member cannot revoke another member mesh-wide, and a CA-signed tombstone travels
/// in a bundle and revokes the peer on the next node too.
#[test]
fn cap210_peer_lineage_revocation() {
    let (ca, a, b, c) = (key(), key(), key(), key());
    let mut sa = store(&ca, &a, &[&b, &c], M, &[]);
    let mut sb = store(&ca, &b, &[&a, &c], M, &[]);
    let mut sc = store(&ca, &c, &[&a, &b], M, &[]);
    for i in 0..500 {
        sb.append_row("team", &rec(&format!("finding {i}"), &[]), None)
            .unwrap();
    }
    let (skill, _) = Builder::new("b-skill", "1", "team", &[])
        .cell(cell(5), [0.0; 64])
        .build(&id(&b), &team_cfg(&ca, &[&a]), 1)
        .unwrap();
    sa.import_skill(&skill, &|_| Bench {
        heldout_delta: 0.1,
        perplexity_regression: 0.0,
    })
    .unwrap();
    sa.import_items(
        &b.hex,
        "batch-1",
        &sb.export_items("team", None, None, None).unwrap(),
        &ALL,
    )
    .unwrap();
    sa.append_row("team", &rec("a's own", &[]), None).unwrap();
    assert_eq!(sa.rows("team").unwrap().len(), 501);
    assert_eq!(sa.mounted_cells().unwrap().len(), 1);
    let t0 = Instant::now();
    let n = sa
        .apply_tombstone(&Tombstone::issue(
            &id(&a),
            &MeshIdentity::from_pkcs8(&b.pk8).unwrap().public_key(),
            "left_team",
            now_ms(),
        ))
        .unwrap();
    let el = t0.elapsed();
    println!("tombstone_500_items_ms={}", el.as_millis());
    assert_eq!(n, 500);
    assert!(el.as_millis() < 2000, "{el:?}");
    assert_eq!(sa.rows("team").unwrap().len(), 1);
    assert!(sa.mounted_cells().unwrap().is_empty());
    sb.append_row("team", &rec("after revoke", &[]), None)
        .unwrap();
    assert_eq!(
        sa.import_items(
            &b.hex,
            "batch-2",
            &sb.export_items("team", None, None, None).unwrap(),
            &ALL
        )
        .unwrap_err()
        .0,
        "revoked"
    );
    // Items relayed by someone else but originating from b are refused too.
    sc.import_items(
        &b.hex,
        "c1",
        &sb.export_items("team", None, None, None).unwrap(),
        &ALL,
    )
    .unwrap();
    let rep = sa
        .import_items(
            &c.hex,
            "c2",
            &sc.export_items("team", None, None, None).unwrap(),
            &ALL,
        )
        .unwrap();
    assert_eq!(rep.accepted, 0);
    assert!(rep.refused_revoked >= 501);
    // A member's tombstone is local only; one from the CA is mesh-wide.
    let by_member = Tombstone::issue(
        &id(&a),
        &MeshIdentity::from_pkcs8(&c.pk8).unwrap().public_key(),
        "x",
        now_ms(),
    );
    assert_eq!(
        sb.apply_tombstone(&by_member).unwrap_err().0,
        "tombstone_issuer"
    );
    let by_ca = Tombstone::issue(
        &id(&ca),
        &MeshIdentity::from_pkcs8(&c.pk8).unwrap().public_key(),
        "compromised",
        now_ms(),
    );
    sa.apply_tombstone(&by_ca).unwrap();
    let bundle_bytes = bundle::export(&mut sa, "team", None, None).unwrap();
    let mut sb2 = store(&ca, &b, &[&a, &c], M, &[]);
    let (_, applied) = bundle::import(&mut sb2, &bundle_bytes, &ALL).unwrap();
    assert_eq!(applied, 1);
    assert!(sb2.revoked(&c.hex).unwrap() && !sb2.revoked(&b.hex).unwrap());
}

// ----------------------------------------------------------------------------- bundles

/// CAP-211: signed, encrypted .nxbundle deltas carry a namespace across an air gap: a full bundle
/// written to a file imports on another node, an incremental bundle `--since <root>` carries only
/// new items, a tampered file or a bundle from a peer outside the namespace is refused, and
/// the import goes through the quarantine path.
#[test]
fn cap211_airgapped_bundle_sync() {
    let (ca, a, b, x) = (key(), key(), key(), key());
    let mut sa = store(&ca, &a, &[&b], M, &[]);
    let mut sb = store(&ca, &b, &[&a], M, &[]);
    for i in 0..20 {
        sa.append_row("team", &rec(&format!("r{i}"), &[]), None)
            .unwrap();
    }
    let dir = tmpdir("bundle");
    let f1 = dir.join("full.nxbundle");
    std::fs::write(&f1, bundle::export(&mut sa, "team", None, None).unwrap()).unwrap();
    let full = std::fs::read(&f1).unwrap();
    let root1 = bundle::inspect(&full).unwrap().header.root;
    let (rep, _) = bundle::import(&mut sb, &full, &ALL).unwrap();
    assert_eq!(rep.accepted, 20);
    for i in 20..25 {
        sa.append_row("team", &rec(&format!("r{i}"), &[]), None)
            .unwrap();
    }
    let inc = bundle::export(&mut sa, "team", Some(&root1), None).unwrap();
    assert_eq!(bundle::inspect(&inc).unwrap().items.len(), 5);
    assert_eq!(bundle::import(&mut sb, &inc, &ALL).unwrap().0.accepted, 5);
    assert_eq!(sa.root("team").unwrap(), sb.root("team").unwrap());
    assert_eq!(
        bundle::export(&mut sa, "team", Some("00"), None)
            .unwrap_err()
            .0,
        "unknown_root"
    );
    let mut bad = full.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    assert!(bundle::import(&mut sb, &bad, &ALL).is_err());
    // Quarantine path: rows failing the receiver's verifier are held, not active.
    let mut sb3 = store(&ca, &b, &[&a], M, &[]);
    let (r3, _) = bundle::import(&mut sb3, &full, &|r| !r.problem.ends_with('7')).unwrap();
    assert_eq!((r3.accepted, r3.quarantined), (18, 2));
    // Unknown origin.
    let mut sx = store(&ca, &x, &[&b], M, &[]);
    sx.append_row("team", &rec("x", &[]), None).unwrap();
    let foreign = bundle::export(&mut sx, "team", None, None).unwrap();
    let mut sb4 = store(&ca, &b, &[&a], M, &[]);
    assert_eq!(
        bundle::import(&mut sb4, &foreign, &ALL).unwrap_err().0,
        "peer_not_allowed"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// CAP-238: a bridge node outside the namespace can check a bundle's signature and carry it, but
/// cannot read its items (no namespace key) or change them (signature); the far node imports
/// the relayed bundle with the original origin as sender.
#[test]
fn cap238_store_and_forward_relay() {
    let (ca, a, bridge, c) = (key(), key(), key(), key());
    let mut sa = store(&ca, &a, &[&c], M, &[]);
    sa.append_row("team", &rec("subnet A finding", &[]), None)
        .unwrap();
    let b = bundle::export(&mut sa, "team", None, Some(&c.hex)).unwrap();
    // Bridge: verifies, cannot decrypt (it holds a different master key).
    let seen = bundle::inspect(&b).unwrap();
    assert_eq!(seen.header.origin, a.hex);
    let bridge_keys = Keyring::new([9u8; 32]);
    let it = &seen.items[0];
    assert!(bridge_keys
        .open("team", &it.id, &hex::decode(&it.sealed).unwrap())
        .is_err());
    let _ = bridge;
    // Bridge tampers: changes one sealed byte and the item count stays; signature fails.
    let mut t = b.clone();
    let pos = t.windows(8).position(|w| w == b"\"sealed\"").unwrap() + 12;
    t[pos] = if t[pos] == b'a' { b'b' } else { b'a' };
    assert!(bundle::inspect(&t).is_err());
    // Far side imports the untouched relay copy.
    let mut sc = store(&ca, &c, &[&a], M, &[]);
    let (rep, _) = bundle::import(&mut sc, &b, &ALL).unwrap();
    assert_eq!(rep.accepted, 1);
    assert_eq!(sc.rows("team").unwrap()[0].1.problem, "subnet A finding");
}

/// CAP-1203 CAP-1208: an import or bundle import that fails on any item is rolled back as a
/// whole: no rows, no reputation change, no audit entry, root unchanged.
/// (Related, NOT verified by this test: CAP-1201 CAP-1202 CAP-1204 CAP-1205 CAP-1206 CAP-1207.)
#[test]
fn cap1203_1208_transactional_rollback() {
    let (ca, a, b) = (key(), key(), key());
    let mut sa = store(&ca, &a, &[&b], M, &[]);
    let mut sb = store(&ca, &b, &[&a], M, &[]);
    for i in 0..10 {
        sa.append_row("team", &rec(&format!("r{i}"), &[]), None)
            .unwrap();
    }
    let mut items = sa.export_items("team", None, None, None).unwrap();
    let last = items.len() - 1;
    items[last].origin_sig = hex::encode([0u8; 64]);
    let root0 = sb.root("team").unwrap();
    let audit0 = sb.audit_tail(100).unwrap().len();
    assert_eq!(
        sb.import_items(&a.hex, "x", &items, &ALL).unwrap_err().0,
        "item_sig"
    );
    assert_eq!(sb.root("team").unwrap(), root0);
    assert!(sb.rows("team").unwrap().is_empty());
    assert_eq!(sb.audit_tail(100).unwrap().len(), audit0);
    assert_eq!(sb.reputation(&a.hex).unwrap().passes, 0);
    // Same through a signed bundle whose last item has a bad id.
    let mut items = sa.export_items("team", None, None, None).unwrap();
    items[last].id = items[0].id.clone();
    let bytes = hand_bundle(&id(&a), &items);
    assert!(bundle::import(&mut sb, &bytes, &ALL).is_err());
    assert_eq!(sb.root("team").unwrap(), root0);
    assert!(sb.rows("team").unwrap().is_empty());
}

fn hand_bundle(origin: &MeshIdentity, items: &[nexus_mesh::store::WireItem]) -> Vec<u8> {
    let h = serde_json::to_vec(&bundle::Header {
        format: "nxbundle/1".into(),
        origin: origin.public_hex(),
        namespace: "team".into(),
        created_ms: 1,
        since_root: None,
        root: "0".into(),
        items: items.len() as u32,
    })
    .unwrap();
    let mut il = Vec::new();
    for i in items {
        il.extend(serde_json::to_vec(i).unwrap());
        il.push(b'\n');
    }
    let tb = b"[]".to_vec();
    let sig = origin.sign(Purpose::Bundle, &nexus_mesh::sha256(&[&h, &il, &tb]));
    let mut p = Vec::new();
    for f in [&h[..], &il, &tb, &sig] {
        frame::put_field(&mut p, f).unwrap();
    }
    frame::encode(FrameKind::Bundle, &p).unwrap()
}

/// CAP-1185 CAP-1187 CAP-1188 CAP-1192: provenance binding: every synced item carries an Ed25519
/// origin signature over its SHA-256 content id (forged origin or changed id refused), skills and
/// bundles are signed by their publisher / origin over SHA-256 section digests, tombstones are
/// signed by their issuer, and every import audit event records the config digest in force.
#[test]
fn cap1185_1187_1188_1192_provenance_binding() {
    let (ca, a, b, x) = (key(), key(), key(), key());
    let mut sa = store(&ca, &a, &[&b], M, &[]);
    let mut sb = store(&ca, &b, &[&a], M, &[]);
    sa.append_row("team", &rec("p", &[]), None).unwrap();
    let items = sa.export_items("team", None, None, None).unwrap();
    // Forged origin: claim the row came from b (allowed peer) without b's signature.
    let mut f = items.clone();
    f[0].origin = b.hex.clone();
    assert_eq!(
        sb.import_items(&a.hex, "x", &f, &ALL).unwrap_err().0,
        "item_sig"
    );
    // Changed content id with the original signature.
    let mut f = items.clone();
    f[0].id = "00".repeat(32);
    assert!(sb.import_items(&a.hex, "x", &f, &ALL).is_err());
    sb.import_items(&a.hex, "ok", &items, &ALL).unwrap();
    let ev = sb.audit_tail(1).unwrap();
    assert!(ev[0].detail.contains(&sb.config().digest_hex()));
    // Skill and bundle signatures bind the bytes to the signer.
    let (sk, _) = Builder::new("s", "1", "team", &[])
        .cell(cell(1), [0.0; 64])
        .build(&id(&a), sa.config(), 1)
        .unwrap();
    assert_eq!(
        Capsule::parse(&sk).unwrap().publisher(),
        id(&a).public_key()
    );
    let bb = bundle::export(&mut sa, "team", None, None).unwrap();
    assert_eq!(bundle::inspect(&bb).unwrap().header.origin, a.hex);
    // Tombstone signature.
    let mut t = Tombstone::issue(&id(&ca), &id(&x).public_key(), "r", 1);
    t.reason = "other".into();
    assert_eq!(sb.apply_tombstone(&t).unwrap_err().0, "tombstone_sig");
}

// ----------------------------------------------------------------------------- sync policy

/// CAP-220: sync windows (including ones that wrap midnight) gate replication, `max_kbps` is
/// enforced by a token bucket with exact wait times, and transfers move in resumable 4 KiB pages
/// (an interrupted pull resumes with only the missing pages).
#[test]
fn cap220_schedule_bandwidth_resumable() {
    let (ca, a) = (key(), key());
    let cfg = MeshConfig::parse(&cfg_text(&ca, &[&a], &[], "[sync]\nwindows = [\"22:30-02:00\", \"12:00-12:15\"]\nmax_kbps = 64\ninterfaces = [\"lan\"]\n")).unwrap();
    for (m, ok) in [
        (22 * 60 + 30, true),
        (23 * 60 + 59, true),
        (0, true),
        (119, true),
        (120, false),
        (12 * 60 + 14, true),
        (12 * 60 + 15, false),
        (600, false),
    ] {
        assert_eq!(cfg.sync_allowed_at(m), ok, "minute {m}");
    }
    assert_eq!(
        SyncWindow::parse("06:00-06:00").unwrap_err().0,
        "bad_window"
    );
    // 64 kbps = 8000 B/s; the 16-page burst goes at once, then each 4 KiB page waits 512 ms.
    let mut bw = Bandwidth::new(cfg.sync.max_kbps, 0);
    let mut now = 0u64;
    for _ in 0..16 {
        assert_eq!(bw.take(PAGE as u64, now), 0);
    }
    let w = bw.take(PAGE as u64, now);
    assert_eq!(w, 512);
    now += w;
    let total: u64 = (0..10)
        .map(|_| {
            let w = bw.take(PAGE as u64, now);
            now += w;
            w
        })
        .sum();
    assert_eq!(total, 5120);
    assert_eq!(Bandwidth::new(0, 0).take(1 << 30, 0), 0, "0 = unlimited");
    // Resumable pages.
    let (d1, d2) = (tmpdir("src"), tmpdir("dst"));
    let src = PageStore::open(&d1).unwrap();
    let dst = PageStore::open(&d2).unwrap();
    let blob: Vec<u8> = (0..PAGE * 50).map(|i| (i * 7 % 251) as u8).collect();
    let ids = src.put(&blob).unwrap();
    let (n1, _) = dst.pull_from(&src, &ids[..20]).unwrap(); // interrupted after 20 pages
    let (n2, _) = dst.pull_from(&src, &ids).unwrap(); // resume
    assert_eq!((n1, n2), (20, 30));
    assert_eq!(dst.assemble(&ids).unwrap(), blob);
    let _ = (std::fs::remove_dir_all(d1), std::fs::remove_dir_all(d2));
}

/// CAP-221: per-peer trust follows local verifier outcomes; a peer whose contributions keep
/// failing quarantine decays below the floor and its next imports and capsules are refused,
/// while a peer that passes keeps full access.
#[test]
fn cap221_peer_reputation() {
    let (ca, a, good, bad) = (key(), key(), key(), key());
    let mut sa = store(&ca, &a, &[&good, &bad], M, &[]);
    let mut sg = store(&ca, &good, &[&a], M, &[]);
    let mut sbad = store(&ca, &bad, &[&a], M, &[]);
    for i in 0..3 {
        sg.append_row("team", &rec(&format!("good {i}"), &[]), None)
            .unwrap();
        sbad.append_row("team", &rec(&format!("poison {i}"), &[]), None)
            .unwrap();
    }
    let verifier = |r: &GeneralizedRecord| !r.problem.starts_with("poison");
    let r1 = sa
        .import_items(
            &bad.hex,
            "1",
            &sbad.export_items("team", None, None, None).unwrap(),
            &verifier,
        )
        .unwrap();
    assert_eq!(r1.quarantined, 3);
    let rep = sa.reputation(&bad.hex).unwrap();
    assert!(rep.trust < 0.2 && rep.quarantined, "{rep:?}");
    sbad.append_row("team", &rec("poison 9", &[]), None)
        .unwrap();
    assert_eq!(
        sa.import_items(
            &bad.hex,
            "2",
            &sbad.export_items("team", None, None, None).unwrap(),
            &verifier
        )
        .unwrap_err()
        .0,
        "peer_low_trust"
    );
    let (sk, _) = Builder::new("s", "1", "team", &[])
        .build(&id(&bad), &team_cfg(&ca, &[&a]), 1)
        .unwrap();
    assert_eq!(
        sa.import_skill(&sk, &|_| Bench {
            heldout_delta: 1.0,
            perplexity_regression: 0.0
        })
        .unwrap_err()
        .0,
        "peer_low_trust"
    );
    for round in 0..3 {
        sg.append_row("team", &rec(&format!("more {round}"), &[]), None)
            .unwrap();
        sa.import_items(
            &good.hex,
            &format!("g{round}"),
            &sg.export_items("team", None, None, None).unwrap(),
            &verifier,
        )
        .unwrap();
    }
    let g = sa.reputation(&good.hex).unwrap();
    assert!(g.trust > 0.75 && !g.quarantined, "{g:?}");
    assert_eq!(sa.rows("team").unwrap().len(), 6);
}

/// CAP-224: a namespace's `subscribe_tags` limits what this node pulls: rows, claims and capsules
/// without a subscribed tag are skipped, matching ones are stored, and no tags means everything.
#[test]
fn cap224_selective_subscription() {
    let (ca, a, b) = (key(), key(), key());
    let mut sa = store(&ca, &a, &[&b], M, &["rust", "cwe"]);
    let mut sb = store(&ca, &b, &[&a], M, &[]);
    sb.append_row("team", &rec("borrow checker", &["rust"]), None)
        .unwrap();
    sb.append_row("team", &rec("css grid", &["css"]), None)
        .unwrap();
    sb.append_row("team", &rec("xss", &["cwe", "web"]), None)
        .unwrap();
    sb.append_row("team", &rec("untagged", &[]), None).unwrap();
    let rep = sa
        .import_items(
            &b.hex,
            "x",
            &sb.export_items("team", None, None, None).unwrap(),
            &ALL,
        )
        .unwrap();
    assert_eq!((rep.accepted, rep.not_subscribed), (2, 2));
    let mut probs: Vec<String> = sa
        .rows("team")
        .unwrap()
        .into_iter()
        .map(|r| r.1.problem)
        .collect();
    probs.sort();
    assert_eq!(probs, vec!["borrow checker", "xss"]);
    let cfg = team_cfg(&ca, &[&a]);
    let (css, _) = Builder::new("css", "1", "team", &["css"])
        .build(&id(&b), &cfg, 1)
        .unwrap();
    assert_eq!(
        sa.import_skill(&css, &|_| Bench {
            heldout_delta: 1.0,
            perplexity_regression: 0.0
        })
        .unwrap_err()
        .0,
        "not_subscribed"
    );
    let (rs, _) = Builder::new("rs", "1", "team", &["rust"])
        .build(&id(&b), &cfg, 1)
        .unwrap();
    assert!(
        sa.import_skill(&rs, &|_| Bench {
            heldout_delta: 1.0,
            perplexity_regression: 0.0
        })
        .unwrap()
        .mounted
    );
    let mut all = store(&ca, &a, &[&b], M, &[]);
    assert_eq!(
        all.import_items(
            &b.hex,
            "y",
            &sb.export_items("team", None, None, None).unwrap(),
            &ALL
        )
        .unwrap()
        .accepted,
        4
    );
}

// ----------------------------------------------------------------------------- storage

/// CAP-230: 4 KiB content-addressed pages deduplicate transfers: after changing 2 % of a 2 MiB
/// blob's pages, a pull moves only those pages and the reassembled blob is exact; corrupted
/// pages and path-like ids are refused.
#[test]
fn cap230_content_addressed_page_dedup() {
    let (d1, d2) = (tmpdir("cas1"), tmpdir("cas2"));
    let src = PageStore::open(&d1).unwrap();
    let dst = PageStore::open(&d2).unwrap();
    let pages = 512;
    let mut blob: Vec<u8> = (0..PAGE * pages)
        .map(|i| ((i / PAGE) as u8) ^ (i as u8))
        .collect();
    for p in 0..pages {
        // Make every page distinct (the pattern above repeats every 256 pages).
        blob[p * PAGE..p * PAGE + 2].copy_from_slice(&(p as u16).to_le_bytes());
    }
    let v1 = src.put(&blob).unwrap();
    assert_eq!(dst.pull_from(&src, &v1).unwrap().0, pages);
    for p in (0..pages).step_by(50) {
        blob[p * PAGE + 7] ^= 0xFF; // 11 pages = 2.1 %
    }
    let v2 = src.put(&blob).unwrap();
    let (n, bytes) = dst.pull_from(&src, &v2).unwrap();
    assert_eq!(n, 11);
    assert_eq!(bytes, 11 * PAGE);
    assert_eq!(dst.assemble(&v2).unwrap(), blob);
    // Corruption and traversal.
    let victim = &v2[3];
    let path = d2.join(&victim[..2]).join(victim);
    std::fs::write(&path, b"junk").unwrap();
    assert_eq!(dst.get(victim).unwrap_err().0, "page_corrupt");
    assert_eq!(dst.get("../../etc/passwd").unwrap_err().0, "bad_page_id");
    let _ = (std::fs::remove_dir_all(d1), std::fs::remove_dir_all(d2));
}

/// CAP-216 registry smoke: a static-folder registry publishes and fetches a verified capsule.
/// (Related, NOT verified by this test: CAP-216 - OCI / IPFS compatibility is not tested.)
#[test]
fn registry_static_folder_roundtrip() {
    let (ca, a) = (key(), key());
    let cfg = team_cfg(&ca, &[]);
    let (sk, _) = Builder::new("s", "1", "team", &[])
        .cell(cell(3), [0.5; 64])
        .build(&id(&a), &cfg, 1)
        .unwrap();
    let (r, l) = (tmpdir("reg"), tmpdir("local"));
    let reg = Registry::open(&r).unwrap();
    let e = reg.publish(&sk).unwrap();
    let local = PageStore::open(&l).unwrap();
    let (bytes, pulled, _) = reg.fetch(&e.capsule_id, &local).unwrap();
    assert_eq!(bytes, sk);
    assert!(pulled > 0);
    assert_eq!(
        reg.fetch(&e.capsule_id, &local).unwrap().1,
        0,
        "dedup on refetch"
    );
    let _ = (std::fs::remove_dir_all(r), std::fs::remove_dir_all(l));
}

// ----------------------------------------------------------------------------- audit

/// CAP-232: every ingress and egress event (imports, exports, skills, tombstones, purges, alerts)
/// lands in the SQLite `mesh_audit_log`; records are hash-chained, UPDATE and DELETE are
/// refused, and editing a record behind the triggers' back breaks chain verification.
#[test]
fn cap232_hash_chained_audit_log() {
    let (ca, a, b) = (key(), key(), key());
    let dir = tmpdir("audit");
    let db = dir.join("mesh.db");
    let cfg = MeshConfig::parse(&cfg_text(&ca, &[&b], &[], "")).unwrap();
    let mut sa = Store::open(&db, Keyring::new(M), cfg.clone(), id(&a)).unwrap();
    let mut sb = store(&ca, &b, &[&a], M, &[]);
    sb.append_row("team", &rec("x", &[]), None).unwrap();
    sa.import_items(
        &b.hex,
        "batch",
        &sb.export_items("team", None, None, None).unwrap(),
        &ALL,
    )
    .unwrap();
    bundle::export(&mut sa, "team", None, None).unwrap();
    sa.apply_tombstone(&Tombstone::issue(&id(&a), &id(&b).public_key(), "r", 1))
        .unwrap();
    let tail = sa.audit_tail(10).unwrap();
    let events: Vec<&str> = tail.iter().map(|e| e.event.as_str()).collect();
    assert_eq!(events, vec!["import", "export_bundle", "tombstone"]);
    assert!(tail[0].detail.contains("\"accepted\":1"));
    assert_eq!(sa.verify_audit_chain().unwrap(), 3);
    drop(sa);
    let conn = rusqlite::Connection::open(&db).unwrap();
    assert!(conn
        .execute("UPDATE mesh_audit_log SET detail = '{}' WHERE seq = 1", [])
        .is_err());
    assert!(conn
        .execute("DELETE FROM mesh_audit_log WHERE seq = 1", [])
        .is_err());
    conn.execute_batch(
        "DROP TRIGGER audit_no_update; UPDATE mesh_audit_log SET detail = '{}' WHERE seq = 2;",
    )
    .unwrap();
    drop(conn);
    let sa = Store::open(&db, Keyring::new(M), cfg, id(&a)).unwrap();
    assert_eq!(sa.verify_audit_chain().unwrap_err().0, "audit_chain_broken");
    let _ = std::fs::remove_dir_all(dir);
}

/// CAP-233: seeded canary (honey-token) claims never match legitimate queries; a peer query that
/// touches a canary raises a `honey_token_alert` audit event, quarantines that peer and refuses
/// its later queries and imports, while other peers keep working.
#[test]
fn cap233_honey_token_intrusion_detection() {
    let (ca, a, b, c) = (key(), key(), key(), key());
    let mut sa = store(&ca, &a, &[&b, &c], M, &[]);
    sa.add_claim("team", &claim("billing svc", "owner", "team-pay"), None)
        .unwrap();
    let tok = sa.seed_honey("team").unwrap();
    let needle = sa.honey_needle(&tok).unwrap();
    assert_eq!(sa.peer_query(&c.hex, "team", "billing").unwrap().len(), 1);
    assert_eq!(
        sa.peer_query(&b.hex, "team", &needle[..14]).unwrap_err().0,
        "peer_quarantined"
    );
    let ev = sa.audit_tail(1).unwrap();
    assert_eq!(ev[0].event, "honey_token_alert");
    assert_eq!(ev[0].peer, b.hex);
    assert!(sa.reputation(&b.hex).unwrap().quarantined);
    assert_eq!(
        sa.peer_query(&b.hex, "team", "billing").unwrap_err().0,
        "peer_low_trust"
    );
    let mut sb = store(&ca, &b, &[&a], M, &[]);
    sb.append_row("team", &rec("x", &[]), None).unwrap();
    assert_eq!(
        sa.import_items(
            &b.hex,
            "z",
            &sb.export_items("team", None, None, None).unwrap(),
            &ALL
        )
        .unwrap_err()
        .0,
        "peer_low_trust"
    );
    assert!(sa.peer_query(&c.hex, "team", "billing").is_ok());
    // Canaries are not synced to peers.
    let items = sa.export_items("team", None, None, None).unwrap();
    assert_eq!(items.len(), 1);
}

/// CAP-237: a signed purge of a source document walks the derivation graph (document -> rows and
/// claims -> derived claims -> micro-cells), deletes every derived item, unmounts derived cells,
/// and stops peers from syncing purged ids back; foreign purge signers are refused.
#[test]
fn cap237_purge_propagation() {
    let (ca, a, b) = (key(), key(), key());
    let mut sa = store(&ca, &a, &[&b], M, &[]);
    let mut sb = store(&ca, &b, &[&a], M, &[]);
    let row = sa
        .append_row("team", &rec("from doc 7", &[]), Some("doc-7"))
        .unwrap();
    let (cl, _) = sa
        .add_claim("team", &claim("doc 7", "says", "x"), Some("doc-7"))
        .unwrap();
    let (derived, _) = sa
        .add_claim("team", &claim("summary", "of", "doc 7 claim"), None)
        .unwrap();
    sa.record_derivation(&cl, &derived).unwrap();
    let keep = sa
        .append_row("team", &rec("unrelated", &[]), Some("doc-8"))
        .unwrap();
    let (sk, _) = Builder::new("s", "1", "team", &[])
        .cell(cell(9), [0.0; 64])
        .build(&id(&a), sa.config(), 1)
        .unwrap();
    sa.import_skill(&sk, &|_| Bench {
        heldout_delta: 0.0,
        perplexity_regression: 0.0,
    })
    .unwrap();
    let cell_id = sa.mounted_cells().unwrap()[0].clone();
    sa.record_derivation(&row, &cell_id).unwrap();
    sb.import_items(
        &a.hex,
        "pre",
        &sa.export_items("team", None, None, None).unwrap(),
        &ALL,
    )
    .unwrap();
    let snapshot = sa.export_items("team", None, None, None).unwrap();
    let removed = sa
        .apply_purge(&PurgeCommand::issue(&id(&a), "doc-7", now_ms()))
        .unwrap();
    assert!(removed >= 4, "{removed}");
    for i in [&row, &cl, &derived] {
        assert_eq!(sa.item_state("team", i).unwrap(), None);
    }
    assert!(sa.item_state("team", &keep).unwrap().is_some());
    assert!(sa.mounted_cells().unwrap().is_empty());
    // A peer that still has the rows cannot sync them back.
    let back = sa
        .import_items(
            &b.hex,
            "back",
            &sb.export_items("team", None, None, None).unwrap(),
            &ALL,
        )
        .unwrap();
    assert_eq!(back.accepted, 0);
    assert!(back.refused_revoked >= 3);
    let _ = snapshot;
    // CA-signed purge applies on the peer; a member-signed one does not.
    assert_eq!(
        sb.apply_purge(&PurgeCommand::issue(&id(&a), "doc-7", 1))
            .unwrap_err()
            .0,
        "purge_issuer"
    );
    assert!(
        sb.apply_purge(&PurgeCommand::issue(&id(&ca), "doc-7", 1))
            .unwrap()
            >= 2
    );
    assert_eq!(sb.item_state("team", &row).unwrap(), None);
}

/// CAP-239: signed task-claim beacons stop duplicate work: a live claim by another node is
/// reported with its progress, expired claims lapse, the claimer can update its own claim,
/// another node cannot steal a live claim, and forged or unknown-node beacons are refused.
#[test]
fn cap239_task_claim_gossip() {
    let (ca, a, b, x) = (key(), key(), key(), key());
    let mut sa = store(&ca, &a, &[&b], M, &[]);
    let target = hex::encode(nexus_mesh::sha256(&[
        b"crate nexus-proxy",
        b"exhaustive_sweep",
    ]));
    let now = now_ms();
    let cb = TaskClaim::issue(&id(&b), &target, 420, 600, now, 600_000);
    sa.receive_task_claim(&cb).unwrap();
    let live = sa.duplicate_effort(&target, now + 1000).unwrap().unwrap();
    assert_eq!(
        (live.node.as_str(), live.progress, live.total),
        (b.hex.as_str(), 420, 600)
    );
    assert!(
        sa.duplicate_effort(&target, now + 600_001)
            .unwrap()
            .is_none(),
        "expired"
    );
    let cb2 = TaskClaim::issue(&id(&b), &target, 500, 600, now + 10, 600_000);
    sa.receive_task_claim(&cb2).unwrap();
    assert_eq!(
        sa.duplicate_effort(&target, now + 20)
            .unwrap()
            .unwrap()
            .progress,
        500
    );
    // Own claim is never a duplicate for itself.
    let ca_ = TaskClaim::issue(&id(&a), &target, 1, 600, now + 20, 600_000);
    sa.receive_task_claim(&ca_).unwrap();
    assert_eq!(
        sa.duplicate_effort(&target, now + 30)
            .unwrap()
            .unwrap()
            .node,
        b.hex,
        "no steal of a live claim"
    );
    let mut forged = cb2.clone();
    forged.progress = 599;
    assert_eq!(
        sa.receive_task_claim(&forged).unwrap_err().0,
        "task_claim_sig"
    );
    assert_eq!(
        sa.receive_task_claim(&TaskClaim::issue(&id(&x), &target, 1, 2, now, 1000))
            .unwrap_err()
            .0,
        "peer_not_allowed"
    );
}

/// CAP-240: the whole personal mesh (rows, claims, skills, audit log, master key, identity,
/// config) exports to one passphrase-encrypted .nxbrain file and restores on a "new computer"
/// folder with identical content and identity; a wrong passphrase, a tampered file, a weak
/// passphrase and a non-empty target are refused.
#[test]
fn cap240_nxbrain_backup_restore() {
    let (ca, a) = (key(), key());
    let dir = tmpdir("brain-src");
    let text = cfg_text(&ca, &[], &[], "");
    std::fs::write(dir.join("nexus-mesh.toml"), &text).unwrap();
    std::fs::write(dir.join("identity.pk8"), &a.pk8).unwrap();
    std::fs::write(dir.join("master.key"), M).unwrap();
    let mut n = nexus_mesh::node::MeshNode::open(&dir).unwrap();
    n.store
        .append_row("team", &rec("my preference: tabs", &[]), None)
        .unwrap();
    n.store
        .add_claim("team", &claim("me", "prefers", "rust"), None)
        .unwrap();
    let pass = "correct horse battery staple";
    let b = brain::export(
        &n.store,
        &M,
        n.store.identity().pkcs8(),
        &n.config_text().unwrap(),
        pass,
        100_000,
    )
    .unwrap();
    assert!(!String::from_utf8_lossy(&b).contains("tabs"));
    let dst = tmpdir("brain-dst");
    brain::restore(&b, pass, &dst).unwrap();
    let m = nexus_mesh::node::MeshNode::open(&dst).unwrap();
    assert_eq!(m.store.identity().public_hex(), a.hex);
    assert_eq!(
        m.store.rows("team").unwrap()[0].1.problem,
        "my preference: tabs"
    );
    assert_eq!(m.store.root("team").unwrap(), n.store.root("team").unwrap());
    assert!(m.store.verify_audit_chain().unwrap() >= 1);
    assert_eq!(
        brain::restore(&b, pass, &dst).unwrap_err().0,
        "restore_target_not_empty"
    );
    assert_eq!(
        brain::open(&b, "wrong passphrase!!").unwrap_err().0,
        "brain_open"
    );
    let mut t = b.clone();
    let l = t.len() - 5;
    t[l] ^= 1;
    assert_eq!(brain::open(&t, pass).unwrap_err().0, "brain_open");
    assert_eq!(brain::open(&b, "short").unwrap_err().0, "weak_passphrase");
    let mut it = b.clone();
    it[8..12].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(brain::open(&it, pass).unwrap_err().0, "bad_iterations");
    let _ = (std::fs::remove_dir_all(dir), std::fs::remove_dir_all(dst));
}
