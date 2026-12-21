//! ADR-038 E4: the NEXUS stage worker and head over real mutual TLS 1.3 on loopback, with a small deterministic
//! compute instead of a model (the real-model check is scripts/p2pg_stage_e2e.sh). Covers the happy path and the
//! security refusals: plan replay (in memory and across a restart through the ledger), a certificate whose SPIFFE
//! id is not the plan's head, a certificate from another CA, an expired plan, a plan for other layers, a forged
//! Open, and a tail refusal the head reads as an authenticated code.
//!
//! The mutual-TLS test PKI (a cluster CA, node-a/b/c, and a foreign CA with node-x) is generated at test time with
//! rcgen into a fresh 0700 folder under CARGO_TARGET_TMPDIR, so no private key is committed (docs test T2-F20-03).
//! SECURITY-WARNING: those keys and the seeds below are TEST ONLY; they live only in the build folder.
//!
//! Security references in this file: CWE-377, CWE-732, CWE-290 (cited in the comments below).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use nexus_p2pg::frame::MsgType;
use nexus_p2pg::keys::{Identity, Verifier};
use nexus_p2pg::plan::{canonical_bytes, ExecutionPlan, StageAssignment, WorkerPolicy};
use nexus_p2pg::seal::{seal, stage_max_payload, StageDir, StageLimits, ZERO_HASH};
use nexus_p2pg::ErrorCode;
use nexus_runtime::p2pg_stage::{
    parse_head_args, parse_worker_args, sanitize_model_output, ServerConfig, StageCompute,
    StageHead, StageInput, StageOutput, StageServer,
};
use nexus_runtime::p2pg_tls::{client_config, server_config, Channel, TlsFiles};

const DIGEST: &str = "6d72363d9e535ebd72261b0917d6a97ce0225fecae42914ab4cf483722b4f611";
const N_LAYER: u32 = 4;
const SPLIT: u32 = 2;
const EMBD: u32 = 8;
const VOCAB: u32 = 50;

/// Head: hidden row = token id repeated; tail: next token = (sum of row / EMBD + n_past + 1) mod VOCAB.
struct Mock {
    begin: u32,
    end: u32,
    pos: u32,
}

impl StageCompute for Mock {
    fn layer_begin(&self) -> u32 {
        self.begin
    }
    fn layer_end(&self) -> u32 {
        self.end
    }
    fn n_layer(&self) -> u32 {
        N_LAYER
    }
    fn n_embd(&self) -> u32 {
        EMBD
    }
    fn n_ctx(&self) -> u32 {
        256
    }
    fn n_vocab(&self) -> u32 {
        VOCAB
    }
    fn reset(&mut self) -> Result<(), nexus_p2pg::P2pgError> {
        self.pos = 0;
        Ok(())
    }
    fn run(&mut self, i: &StageInput) -> Result<StageOutput, nexus_p2pg::P2pgError> {
        assert_eq!(i.n_past, self.pos);
        self.pos += i.n_tokens;
        if self.begin == 0 {
            return Ok(StageOutput {
                hidden: i
                    .tokens
                    .iter()
                    .flat_map(|&t| vec![t as f32; EMBD as usize])
                    .collect(),
                token: None,
            });
        }
        let last = &i.hidden[((i.n_tokens - 1) * EMBD) as usize..];
        let v = last.iter().sum::<f32>() / EMBD as f32;
        Ok(StageOutput {
            hidden: vec![],
            token: Some((v as u32 + self.pos) % VOCAB),
        })
    }
}

/// Makes the TEST-ONLY PKI once per test process and returns its folder. Same shape as the old committed fixtures
/// (scripts/gen-p2pg-test-pki.sh): EC P-256, leaves with SAN IP 127.0.0.1 + URI spiffe://p2p.test/peer/<id>,
/// serverAuth + clientAuth, CA basicConstraints + keyCertSign/cRLSign.
/// SECURITY: a new random key pair per run (rcgen with ring's CSPRNG), a folder created fresh (never reused, CWE-377)
/// and owner-only on Unix (CWE-732), so nothing secret-looking is committed and nothing is shared between runs.
fn pki_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| make_pki().expect("generate the p2pg test PKI"))
}

fn make_pki() -> Result<PathBuf, Box<dyn std::error::Error>> {
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose,
        IsCa, KeyPair, KeyUsagePurpose, SanType,
    };
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("p2pg-pki-{}-{stamp}", std::process::id()));
    // SECURITY: create_dir (not create_dir_all) fails if the folder already exists, so a planted folder is not used.
    std::fs::create_dir_all(dir.parent().unwrap())?;
    std::fs::create_dir(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let write = |name: &str, text: &str| std::fs::write(dir.join(name), text);
    let ca = |name: &str| -> Result<CertifiedIssuer<'static, KeyPair>, Box<dyn std::error::Error>> {
        let mut p = CertificateParams::new(Vec::<String>::new())?;
        p.distinguished_name
            .push(DnType::CommonName, format!("p2pg test {name}"));
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let c = CertifiedIssuer::self_signed(p, KeyPair::generate()?)?;
        write(&format!("{name}.pem"), &c.pem())?;
        Ok(c)
    };
    let leaf = |issuer: &CertifiedIssuer<'static, KeyPair>,
                id: &str|
     -> Result<(), Box<dyn std::error::Error>> {
        let key = KeyPair::generate()?;
        let mut p = CertificateParams::new(Vec::<String>::new())?;
        p.distinguished_name.push(DnType::CommonName, id);
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        p.subject_alt_names = vec![
            SanType::IpAddress(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)),
            SanType::URI(format!("spiffe://p2p.test/peer/{id}").try_into()?),
        ];
        let cert = p.signed_by(&key, issuer)?;
        write(&format!("{id}.pem"), &cert.pem())?;
        write(&format!("{id}.key"), &key.serialize_pem())?;
        Ok(())
    };
    let main_ca = ca("ca")?;
    let other_ca = ca("otherca")?;
    for id in ["node-a", "node-b", "node-c"] {
        leaf(&main_ca, id)?;
    }
    leaf(&other_ca, "node-x")?;
    Ok(dir)
}

fn fx(name: &str) -> PathBuf {
    pki_dir().join(name)
}

fn tls(id: &str, ca: &str) -> TlsFiles {
    TlsFiles {
        ca: fx("ca.pem"),
        cert: fx(&format!("{id}.pem")),
        key: fx(&format!("{id}.key")),
        crl: None,
        trust_domain: if ca == "ca" {
            "p2p.test".into()
        } else {
            String::new()
        },
    }
}

struct Keys {
    gw: Identity,
    head: Identity,
    tail: Identity,
    verifier: Verifier,
}

fn keys() -> Keys {
    let (gw, head, tail) = (
        Identity::from_seed(&[1; 32]).unwrap(),
        Identity::from_seed(&[2; 32]).unwrap(),
        Identity::from_seed(&[3; 32]).unwrap(),
    );
    let mut verifier = Verifier::new();
    verifier.add("gw-1", gw.public_key()).unwrap();
    verifier.add("node-a", head.public_key()).unwrap();
    verifier.add("node-b", tail.public_key()).unwrap();
    Keys {
        gw,
        head,
        tail,
        verifier,
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn plan(k: &Keys, session: u64, plan_id: u64, issued: i64, split: u32) -> ExecutionPlan {
    let mut p = ExecutionPlan {
        plan_id,
        session_id: session,
        model_name: "mock".into(),
        model_digest: DIGEST.into(),
        layer_count: N_LAYER,
        stages: vec![
            StageAssignment {
                index: 0,
                peer_id: "node-a".into(),
                device_index: 0,
                layer_begin: 0,
                layer_end: split,
            },
            StageAssignment {
                index: 1,
                peer_id: "node-b".into(),
                device_index: 0,
                layer_begin: split,
                layer_end: N_LAYER,
            },
        ],
        gateway_id: "gw-1".into(),
        issued_at_s: issued,
        expires_at_s: issued + 600,
        nonce: [plan_id as u8; 16],
        signature: vec![],
    };
    p.signature = k.gw.sign(&canonical_bytes(&p)).to_vec();
    p
}

fn server(k: &Keys, ledger: Option<PathBuf>) -> Arc<StageServer> {
    let policy = WorkerPolicy {
        local_peer_id: "node-b".into(),
        local_device_count: 1,
        allowed_digests: [DIGEST.to_owned()].into(),
        trusted_gateways: ["gw-1".to_owned()].into(),
        ..WorkerPolicy::default()
    };
    let identity = Identity::from_seed(&[3; 32]).unwrap();
    let _ = &k.tail;
    Arc::new(StageServer::new(
        ServerConfig {
            policy,
            verifier: k.verifier.clone(),
            identity,
            limits: StageLimits::default(),
            recv_timeout_ms: 5000,
            send_timeout_ms: 5000,
        },
        ledger,
    ))
}

/// Starts a one-connection tail on an ephemeral port; returns its address and the session result.
fn spawn_tail(
    srv: Arc<StageServer>,
) -> (
    SocketAddr,
    std::thread::JoinHandle<Result<u64, nexus_p2pg::P2pgError>>,
) {
    let l = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = l.local_addr().unwrap();
    let cfg = server_config(&tls("node-b", "ca")).unwrap();
    let h = std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        let mut ch = Channel::accept(
            cfg,
            tcp,
            "p2p.test",
            stage_max_payload(&StageLimits::default()),
            5000,
        )?;
        let mut tail = Mock {
            begin: SPLIT,
            end: N_LAYER,
            pos: 0,
        };
        srv.serve_session(&mut ch, &mut tail)
    });
    (addr, h)
}

fn connect(addr: SocketAddr, as_id: &str, session: u64) -> Result<Channel, nexus_p2pg::P2pgError> {
    let cfg = client_config(&tls(as_id, "ca")).unwrap();
    Channel::connect(
        cfg,
        addr,
        "p2p.test",
        session,
        stage_max_payload(&StageLimits::default()),
        5000,
    )
}

fn run_head(
    k: &Keys,
    addr: SocketAddr,
    p: &ExecutionPlan,
    as_id: &str,
) -> Result<Vec<u32>, nexus_p2pg::P2pgError> {
    let mut ch = connect(addr, as_id, p.session_id)?;
    let mut head = Mock {
        begin: 0,
        end: p.stages[0].layer_end,
        pos: 0,
    };
    let mut h = StageHead::new(
        p,
        "node-a",
        &k.verifier,
        &k.head,
        StageLimits::default(),
        5000,
        5000,
    );
    let g = h.generate(&mut ch, &mut head, &[3, 4, 5], 6, &|t| t == 49)?;
    assert_eq!(
        g.remote_steps as usize,
        1 + g.tokens.len() - 1 + usize::from(g.hit_eos)
    );
    Ok(g.tokens)
}

#[test]
fn happy_path_and_replay_refusal() {
    let k = keys();
    let srv = server(&k, None);
    let p = plan(&k, 77, 1, now(), SPLIT);
    let (addr, t) = spawn_tail(Arc::clone(&srv));
    let toks = run_head(&k, addr, &p, "node-a").unwrap();
    // Prompt [3,4,5]: last row 5, pos 3 -> 8; then token t at pos n -> (t + n) % 50.
    assert_eq!(toks, vec![8, 12, 17, 23, 30, 38]);
    assert_eq!(t.join().unwrap().unwrap(), 6);

    // Same plan again: the tail refuses with a SIGNED PlanReplay that the head reads as such.
    let (addr, t) = spawn_tail(Arc::clone(&srv));
    assert_eq!(
        run_head(&k, addr, &p, "node-a").unwrap_err().code,
        ErrorCode::PlanReplay
    );
    assert_eq!(t.join().unwrap().unwrap_err().code, ErrorCode::PlanReplay);
}

#[test]
fn ledger_refuses_replay_after_restart() {
    let k = keys();
    let dir = std::env::temp_dir().join(format!("p2pg-stage-ledger-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ledger = dir.join("ledger");
    let _ = std::fs::remove_file(&ledger);
    let p = plan(&k, 78, 2, now(), SPLIT);
    let (addr, t) = spawn_tail(server(&k, Some(ledger.clone())));
    run_head(&k, addr, &p, "node-a").unwrap();
    t.join().unwrap().unwrap();
    // A new server (restart) with the same ledger file.
    let (addr, t) = spawn_tail(server(&k, Some(ledger)));
    assert_eq!(
        run_head(&k, addr, &p, "node-a").unwrap_err().code,
        ErrorCode::PlanReplay
    );
    assert_eq!(t.join().unwrap().unwrap_err().code, ErrorCode::PlanReplay);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn wrong_tls_identity_is_refused_without_consuming_the_plan() {
    let k = keys();
    let srv = server(&k, None);
    let p = plan(&k, 79, 3, now(), SPLIT);
    // node-c has a valid certificate from the cluster CA, but the plan's head is node-a.
    let (addr, t) = spawn_tail(Arc::clone(&srv));
    let mut ch = connect(addr, "node-c", p.session_id).unwrap();
    let mut head = Mock {
        begin: 0,
        end: SPLIT,
        pos: 0,
    };
    let mut h = StageHead::new(
        &p,
        "node-a",
        &k.verifier,
        &k.head,
        StageLimits::default(),
        5000,
        5000,
    );
    // The head itself notices its channel is not to the plan's tail? No: node-c dials the real tail, which refuses.
    let hello = seal(
        &k.head,
        StageDir::HeadToTail,
        MsgType::Hello,
        p.session_id,
        0,
        &ZERO_HASH,
        &nexus_p2pg::plan::encode_plan(&p),
    );
    ch.send_frame(MsgType::Hello, 0, &hello, 5000).unwrap();
    let f = ch.recv_frame(5000).unwrap();
    assert_eq!(f.header.msg_type, MsgType::Error);
    assert_eq!(f.payload, vec![ErrorCode::NotAssigned.as_u16() as u8]); // unsigned: the head was not proven
    assert_eq!(t.join().unwrap().unwrap_err().code, ErrorCode::NotAssigned);
    let _ = (&mut head, &mut h);
    // The plan was not consumed: the real head can still use it.
    let (addr, t) = spawn_tail(srv);
    run_head(&k, addr, &p, "node-a").unwrap();
    t.join().unwrap().unwrap();
}

#[test]
fn certificate_from_another_ca_fails_the_handshake() {
    let l = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = l.local_addr().unwrap();
    let cfg = server_config(&tls("node-b", "ca")).unwrap();
    let t = std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        Channel::accept(cfg, tcp, "p2p.test", 1 << 20, 3000).map(|_| ())
    });
    let mut other = tls("node-x", "otherca");
    other.cert = fx("node-x.pem");
    other.key = fx("node-x.key");
    let c = Channel::connect(client_config(&other).unwrap(), addr, "", 1, 1 << 20, 3000);
    assert!(t.join().unwrap().is_err());
    assert!(c.is_err() || c.unwrap().recv_frame(500).is_err());
}

#[test]
fn expired_wrong_layers_and_forged_open_are_refused() {
    let k = keys();
    let srv = server(&k, None);
    // Expired: an authenticated refusal (the Open verified), read by the head as PlanExpired.
    let old = plan(&k, 80, 4, now() - 4000, SPLIT);
    let (addr, t) = spawn_tail(Arc::clone(&srv));
    assert_eq!(
        run_head(&k, addr, &old, "node-a").unwrap_err().code,
        ErrorCode::PlanExpired
    );
    assert_eq!(t.join().unwrap().unwrap_err().code, ErrorCode::PlanExpired);
    // Layers the tail did not load.
    let other = plan(&k, 81, 5, now(), 1);
    let (addr, t) = spawn_tail(Arc::clone(&srv));
    assert_eq!(
        run_head(&k, addr, &other, "node-a").unwrap_err().code,
        ErrorCode::NotAssigned
    );
    assert_eq!(t.join().unwrap().unwrap_err().code, ErrorCode::NotAssigned);
    // An Open sealed by the wrong key: unsigned BadSignature, plan not consumed.
    let p = plan(&k, 82, 6, now(), SPLIT);
    let (addr, t) = spawn_tail(Arc::clone(&srv));
    let mut ch = connect(addr, "node-a", p.session_id).unwrap();
    let forged = seal(
        &k.tail,
        StageDir::HeadToTail,
        MsgType::Hello,
        p.session_id,
        0,
        &ZERO_HASH,
        &nexus_p2pg::plan::encode_plan(&p),
    );
    ch.send_frame(MsgType::Hello, 0, &forged, 5000).unwrap();
    let f = ch.recv_frame(5000).unwrap();
    assert_eq!(f.payload, vec![ErrorCode::BadSignature.as_u16() as u8]);
    assert_eq!(t.join().unwrap().unwrap_err().code, ErrorCode::BadSignature);
    let (addr, t) = spawn_tail(srv);
    run_head(&k, addr, &p, "node-a").unwrap();
    t.join().unwrap().unwrap();
}

#[test]
fn command_line_parsing() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let base = [
        "--ca",
        "ca.pem",
        "--cert",
        "c.pem",
        "--key",
        "k.pem",
        "--peer-id",
        "node-b",
        "--identity-seed",
        "seed",
        "--trust",
        "trust",
        "--trusted-gateway",
        "gw-1",
        "--model",
        "m.gguf",
        "--model-sha256",
        DIGEST,
    ];
    let mut w = base.to_vec();
    w.extend([
        "--listen",
        "127.0.0.1:7000",
        "--ledger",
        "l",
        "--layers",
        "8:16",
        "--sessions",
        "2",
    ]);
    let o = parse_worker_args(&s(&w)).unwrap();
    assert_eq!((o.layers, o.sessions, o.listen.port()), ((8, 16), 2, 7000));
    for (flag, val) in [
        ("--layers", "0:16"),
        ("--sessions", "17"),
        ("--listen", "localhost:1"),
        ("--peer-id", "a:b"),
        ("--backend", "cuda"),
        ("--allow-digest", &"0".repeat(64)),
    ] {
        let mut x = w.clone();
        x.extend([flag, val]);
        assert!(parse_worker_args(&s(&x)).is_err(), "{flag} {val}");
    }
    let mut h = base.to_vec();
    h.extend([
        "--connect",
        "127.0.0.1:7000",
        "--plan",
        "p",
        "--prompt-file",
        "-",
    ]);
    assert!(parse_head_args(&s(&h)).is_ok());
    let mut x = h.clone();
    x.extend(["--prompt", "hi"]);
    assert!(parse_head_args(&s(&x)).is_err());
    let mut x = base.to_vec();
    x.extend([
        "--connect",
        "127.0.0.1:7000",
        "--mode",
        "serve",
        "--plan",
        "p",
    ]);
    assert!(parse_head_args(&s(&x)).is_err());
    assert_eq!(
        sanitize_model_output("a\u{1b}[2Jb\n\tc\u{7f}"),
        "a[2Jb\n\tc"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// C1: latent thought packets between two NEXUS peers on the same mutual-TLS channel (nexus_p2pg::latent,
// nexus_runtime::p2pg_latent). Reuses the test PKI above; node-a sends, node-b receives.
// ---------------------------------------------------------------------------------------------------------------

mod latent_over_mtls {
    use super::*;
    use nexus_p2pg::latent::{latent_max_payload, seal_latent, LatentLimits, LatentPacket};
    use nexus_runtime::fourth_mode::{EpistemicEstimate, LatentThoughtPacket};
    use nexus_runtime::p2pg_latent::{LatentReceiver, LatentSender};

    fn thought(i: usize) -> LatentThoughtPacket {
        LatentThoughtPacket {
            sender_slice_id: format!("slice-{i}"),
            anchor_vector_512d: (0..512).map(|j| (i * 1000 + j) as f32 / 512.0).collect(),
            epistemic_estimate: EpistemicEstimate {
                sigma_aleatoric: 0.0,
                sigma_epistemic: 0.125,
                p_supported: 0.0,
                p_contradicted: 0.0,
                should_abstain_and_ask: false,
            },
            provenance_artifact_ids: vec![format!("artifact-{i}")],
        }
    }

    /// Accepts one TLS connection as node-b and runs `f` on the receiving channel.
    fn serve<T: Send + 'static>(
        f: impl FnOnce(&mut Channel, &mut LatentReceiver) -> T + Send + 'static,
    ) -> (SocketAddr, std::thread::JoinHandle<T>) {
        let l = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = l.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (tcp, _) = l.accept().unwrap();
            let mut v = Verifier::new();
            v.add("node-a", keys().head.public_key()).unwrap();
            let mut rx = LatentReceiver::new(v, LatentLimits::default());
            let cfg = server_config(&tls("node-b", "ca")).unwrap();
            let mut ch = Channel::accept(cfg, tcp, "p2p.test", rx.max_payload(), 5000).unwrap();
            f(&mut ch, &mut rx)
        });
        (addr, h)
    }

    fn dial(addr: SocketAddr, as_id: &str) -> Channel {
        let cfg = client_config(&tls(as_id, "ca")).unwrap();
        Channel::connect(
            cfg,
            addr,
            "p2p.test",
            7,
            latent_max_payload(&LatentLimits::default()),
            5000,
        )
        .unwrap()
    }

    #[test]
    fn packets_arrive_verified_and_in_order() {
        let (addr, h) = serve(|ch, rx| {
            assert_eq!(ch.peer_id(), "node-a");
            (0..3)
                .map(|_| rx.recv(ch, 5000).unwrap())
                .collect::<Vec<_>>()
        });
        let mut ch = dial(addr, "node-a");
        let mut tx = LatentSender::new(keys().head, LatentLimits::default());
        for i in 0..3 {
            tx.send(&mut ch, &thought(i), 5000).unwrap();
        }
        let got = h.join().unwrap();
        for (i, t) in got.iter().enumerate() {
            assert_eq!(t.anchor_vector_512d, thought(i).anchor_vector_512d);
            assert_eq!(t.sender_slice_id, format!("slice-{i}"));
            assert_eq!(t.epistemic_estimate.sigma_epistemic, 0.125);
        }
    }

    #[test]
    fn replayed_sequence_is_refused() {
        let (addr, h) = serve(|ch, rx| {
            rx.recv(ch, 5000).unwrap();
            rx.recv(ch, 5000).unwrap_err().code
        });
        let mut ch = dial(addr, "node-a");
        let p = LatentPacket {
            sender_slice_id: "slice-0".into(),
            anchor: vec![1.0; 8],
            sigma_epistemic: 0.0,
            provenance: vec![],
        };
        let sealed = seal_latent(&keys().head, 7, 0, &p, &LatentLimits::default()).unwrap();
        ch.send_latent(0, &sealed, 5000).unwrap();
        ch.send_latent(0, &sealed, 5000).unwrap();
        assert_eq!(h.join().unwrap(), ErrorCode::SequenceReplay);
    }

    #[test]
    fn a_key_that_is_not_the_tls_peers_is_refused() {
        // node-a's certificate, but signed with node-b's key: the signer checked is the TLS peer (CWE-290).
        let (addr, h) = serve(|ch, rx| rx.recv(ch, 5000).unwrap_err().code);
        let mut ch = dial(addr, "node-a");
        let mut tx = LatentSender::new(keys().tail, LatentLimits::default());
        tx.send(&mut ch, &thought(0), 5000).unwrap();
        assert_eq!(h.join().unwrap(), ErrorCode::BadSignature);
    }

    #[test]
    fn a_stage_frame_on_a_latent_channel_is_refused() {
        let (addr, h) = serve(|ch, rx| rx.recv(ch, 5000).unwrap_err().code);
        let mut ch = dial(addr, "node-a");
        ch.send_frame(MsgType::Activation, 0, b"hidden", 5000)
            .unwrap();
        assert_eq!(h.join().unwrap(), ErrorCode::UnknownMessageType);
    }
}
