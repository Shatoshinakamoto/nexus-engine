//! File: crates/nexus-mesh/tests/fourth_mode_mesh_net_caps.rs
//!
//! Purpose: fourth mode CAP contract tests for the live parts of the private knowledge mesh
//! (encyclopedia Domain VI): the Noise_IK transport (transport.rs), offline-first gossip
//! (gossip.rs, CAP-231) and federated consultation (consult.rs, CAP-217). Each test's FIRST doc
//! line names the CAP ids it fully verifies (read by `scripts/fourth_mode_cap_evidence.py`).
//! Tests talk over real loopback TCP sockets (127.0.0.1, ephemeral ports) between threads.
//!
//! Security: fixtures never contain literal secret-looking strings (docs-tests T2-F20-03).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use nexus_mesh::config::MeshConfig;
use nexus_mesh::consult::{self, ConsultQuery};
use nexus_mesh::frame::{self, FrameKind};
use nexus_mesh::gossip::{self, Dial, Request, Response};
use nexus_mesh::identity::{MeshIdentity, NodeCert, Role};
use nexus_mesh::namespace::Keyring;
use nexus_mesh::store::{Claim, Store};
use nexus_mesh::transport::{self, Local, NoiseKey};
use nexus_mesh::now_ms;

// ----------------------------------------------------------------------------- helpers

struct Node {
    pk8: Vec<u8>,
    hex: String,
    pk: [u8; 32],
    noise: NoiseKey,
    cert: NodeCert,
}

fn ca() -> MeshIdentity {
    MeshIdentity::generate().unwrap()
}

fn node(ca: &MeshIdentity, label: &str) -> Node {
    let id = MeshIdentity::generate().unwrap();
    let now = now_ms();
    let cert = NodeCert::issue(ca, &id.public_key(), label, vec!["team".into()], true, Role::Member, now - 1000, now + 86_400_000).unwrap();
    Node { pk8: id.pkcs8().to_vec(), hex: id.public_hex(), pk: id.public_key(), noise: NoiseKey::generate().unwrap(), cert }
}

fn ident(n: &Node) -> MeshIdentity {
    MeshIdentity::from_pkcs8(&n.pk8).unwrap()
}

/// Config: `team` lists `team_peers`; every node in `known` is a `[[peers]]` entry.
fn cfg(ca: &MeshIdentity, known: &[&Node], team_peers: &[&Node]) -> MeshConfig {
    let mut s = format!("enabled = true\n[node]\nlabel = \"n\"\ntrusted_cluster_ca_pubkey = \"{}\"\n[transport]\nkind = \"noise_ik\"\n", ca.public_hex());
    for p in known {
        s += &format!("[[peers]]\nnode_pubkey = \"{}\"\nnoise_pubkey = \"{}\"\n", p.hex, p.noise.public_hex());
    }
    let list: Vec<String> = team_peers.iter().map(|p| format!("\"{}\"", p.hex)).collect();
    s += &format!("[namespaces.team]\npeers = [{}]\nallow_export = true\n", list.join(", "));
    MeshConfig::parse(&s).unwrap()
}

fn store(ca: &MeshIdentity, me: &Node, known: &[&Node], team: &[&Node]) -> Store {
    Store::open(std::path::Path::new(":memory:"), Keyring::new([9u8; 32]), cfg(ca, known, team), ident(me)).unwrap()
}

fn claim(s: &str, p: &str, o: &str) -> Claim {
    Claim { subject: s.into(), predicate: p.into(), object: o.into(), valid_from_ms: 0, tags: vec![] }
}

/// Starts a node that accepts sessions forever and serves each with `gossip::serve`.
fn serve_forever(listener: TcpListener, ca_pk: [u8; 32], n: Arc<Node>, known: Vec<[u8; 32]>, st: Arc<Mutex<Store>>) {
    thread::spawn(move || {
        let id = ident(&n);
        for s in listener.incoming() {
            let Ok(s) = s else { continue };
            let allowed = |pk: &[u8; 32]| known.contains(pk);
            let local = Local { id: &id, cert: &n.cert, noise: &n.noise, ca: ca_pk, allowed: &allowed, now_ms: now_ms() };
            if let Ok(mut ch) = transport::accept(s, &local) {
                let mut g = st.lock().unwrap();
                let _ = gossip::serve(&mut ch, &mut g);
            }
        }
    });
}

// ----------------------------------------------------------------------------- transport

/// CAP-1169: the declarative mesh's Noise_IK_25519_ChaChaPoly transport carries NXMF binary
/// frames between two CA-certified nodes over real TCP and the receiver decodes them zero-copy;
/// both ends prove their CA certificate bound to the Noise handshake hash, the expected peer is
/// enforced, a flipped ciphertext byte, an unknown peer, a foreign CA, a wrong Noise key and an
/// oversize message all end the session, and the config accepts `kind = "noise_ik"`.
#[test]
fn cap1169_noise_ik_transport_with_binary_frames() {
    let ca = ca();
    let (a, b) = (node(&ca, "a"), node(&ca, "b"));
    let cfgb = cfg(&ca, &[&a], &[&a]);
    assert_eq!(cfgb.transport.kind, "noise_ik");
    let ca_pk = ca.public_key();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (bpk8, bcert, bnoise, apk) = (b.pk8.clone(), b.cert.clone(), b.noise.clone(), a.pk);
    let server = thread::spawn(move || {
        let id = MeshIdentity::from_pkcs8(&bpk8).unwrap();
        let allowed = |pk: &[u8; 32]| *pk == apk;
        let local = Local { id: &id, cert: &bcert, noise: &bnoise, ca: ca_pk, allowed: &allowed, now_ms: now_ms() };
        let (s, _) = l.accept().unwrap();
        let mut ch = transport::accept(s, &local).unwrap();
        let msg = ch.recv(1 << 20).unwrap();
        // Zero-copy decode: the payload is a borrowed slice of the received buffer.
        let payload = frame::decode(&msg, FrameKind::Rpc, 1 << 20).unwrap();
        let inside = payload.as_ptr() as usize - msg.as_ptr() as usize;
        assert_eq!(inside, frame::HEADER_LEN);
        let reply = frame::encode(FrameKind::Rpc, &[payload, b"|ack"].concat()).unwrap();
        ch.send(&reply).unwrap();
        // Oversize: the client announces more than this side accepts.
        let e = ch.recv(16).unwrap_err();
        (ch.peer.pubkey, ch.handshake_hash, e)
    });
    let ida = ident(&a);
    let allowed = |pk: &[u8; 32]| *pk == b.pk;
    let local = Local { id: &ida, cert: &a.cert, noise: &a.noise, ca: ca_pk, allowed: &allowed, now_ms: now_ms() };
    let mut ch = transport::connect(TcpStream::connect(addr).unwrap(), &local, &b.noise.public(), &b.pk).unwrap();
    assert_eq!(ch.peer.pubkey, b.pk);
    let payload = vec![0x5au8; 100_000]; // spans two Noise messages
    ch.send(&frame::encode(FrameKind::Rpc, &payload).unwrap()).unwrap();
    let back = ch.recv(1 << 20).unwrap();
    let got = frame::decode(&back, FrameKind::Rpc, 1 << 20).unwrap();
    assert_eq!(&got[..100_000], &payload[..]);
    assert_eq!(&got[100_000..], b"|ack");
    ch.send(&[0u8; 64]).unwrap();
    let (peer_seen, h_server, e) = server.join().unwrap();
    assert_eq!(peer_seen, a.pk);
    assert_eq!(h_server, ch.handshake_hash);
    assert_eq!(e.0, "message_too_large");
    // Ciphertext on the wire is bigger than the plaintext (tags, framing): nothing sent in clear.
    assert!(ch.wire_bytes.0 > 100_000);

    // Tampering: a relay flips one byte of the first transport message (after the 98-byte IK
    // message 1); the responder's AEAD check fails and no peer is ever accepted.
    let ls = TcpListener::bind("127.0.0.1:0").unwrap();
    let srv_addr = ls.local_addr().unwrap();
    let lp = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = lp.local_addr().unwrap();
    thread::spawn(move || {
        let (mut c, _) = lp.accept().unwrap();
        let mut s = TcpStream::connect(srv_addr).unwrap();
        let mut s2 = s.try_clone().unwrap();
        let mut c2 = c.try_clone().unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = s2.read(&mut buf) {
                if n == 0 || c2.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            let _ = c2.shutdown(std::net::Shutdown::Both);
        });
        let mut seen = 0usize;
        let mut buf = [0u8; 4096];
        while let Ok(n) = c.read(&mut buf) {
            if n == 0 {
                break;
            }
            for (i, byte) in buf[..n].iter_mut().enumerate() {
                if seen + i == 98 + 10 {
                    *byte ^= 0x01;
                }
            }
            seen += n;
            if s.write_all(&buf[..n]).is_err() {
                break;
            }
        }
    });
    let (bpk8, bcert, bnoise) = (b.pk8.clone(), b.cert.clone(), b.noise.clone());
    let srv = thread::spawn(move || {
        let id = MeshIdentity::from_pkcs8(&bpk8).unwrap();
        let allowed = |pk: &[u8; 32]| *pk == apk;
        let local = Local { id: &id, cert: &bcert, noise: &bnoise, ca: ca_pk, allowed: &allowed, now_ms: now_ms() };
        let (s, _) = ls.accept().unwrap();
        transport::accept(s, &local).err().map(|e| e.0)
    });
    assert!(transport::connect(TcpStream::connect(proxy_addr).unwrap(), &local, &b.noise.public(), &b.pk).is_err());
    assert_eq!(srv.join().unwrap(), Some("noise_decrypt"));

    // Refusals: (1) b does not know a; (2) a node certified by another CA; (3) a dials with the
    // wrong Noise key for b; (4) a expects a different peer than the one that answers.
    let rogue_ca = MeshIdentity::generate().unwrap();
    let c = node(&rogue_ca, "c");
    let cases: Vec<(&Node, [u8; 32], [u8; 32], bool, &str)> = vec![
        (&a, b.noise.public(), b.pk, false, "peer_not_allowed"),
        (&c, b.noise.public(), b.pk, true, "cert_sig"),
        (&a, NoiseKey::generate().unwrap().public(), b.pk, true, "noise_handshake"),
        (&a, b.noise.public(), c.pk, true, "wrong_peer"),
    ];
    for (who, noise_pk, expect, b_allows, server_code) in cases {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let (bpk8, bcert, bnoise, who_pk) = (b.pk8.clone(), b.cert.clone(), b.noise.clone(), who.pk);
        let srv = thread::spawn(move || {
            let id = MeshIdentity::from_pkcs8(&bpk8).unwrap();
            let allowed = move |pk: &[u8; 32]| b_allows && *pk == who_pk;
            let local = Local { id: &id, cert: &bcert, noise: &bnoise, ca: ca_pk, allowed: &allowed, now_ms: now_ms() };
            let (s, _) = l.accept().unwrap();
            transport::accept(s, &local).err().map(|e| e.0)
        });
        let wid = ident(who);
        let allow_all = |_: &[u8; 32]| true;
        let lw = Local { id: &wid, cert: &who.cert, noise: &who.noise, ca: ca_pk, allowed: &allow_all, now_ms: now_ms() };
        let r = transport::connect(TcpStream::connect(addr).unwrap(), &lw, &noise_pk, &expect);
        assert!(r.is_err(), "{server_code}");
        let srv_err = srv.join().unwrap();
        if server_code == "wrong_peer" {
            assert_eq!(r.err().unwrap().0, "wrong_peer");
        } else {
            assert_eq!(srv_err, Some(server_code), "{server_code}");
        }
    }
}

// ----------------------------------------------------------------------------- gossip

/// CAP-231: offline-first operation with eventual consistency: three nodes keep
/// working while peers are unreachable, and background gossip ticks over the Noise transport
/// reconcile their Merkle-CRDT buckets whenever peers are reachable, until all three hold the
/// same items and the same root, moving only differing buckets (a second tick moves nothing).
#[test]
fn cap231_offline_first_gossip_converges() {
    let ca = ca();
    let (a, b, c) = (Arc::new(node(&ca, "a")), Arc::new(node(&ca, "b")), Arc::new(node(&ca, "c")));
    let all = [&*a, &*b, &*c];
    let known: Vec<[u8; 32]> = all.iter().map(|n| n.pk).collect();
    let sa = Arc::new(Mutex::new(store(&ca, &a, &[&b, &c], &[&b, &c])));
    let sb = Arc::new(Mutex::new(store(&ca, &b, &[&a, &c], &[&a, &c])));
    let sc = Arc::new(Mutex::new(store(&ca, &c, &[&a, &b], &[&a, &b])));
    let ca_pk = ca.public_key();
    let la = TcpListener::bind("127.0.0.1:0").unwrap();
    let lb = TcpListener::bind("127.0.0.1:0").unwrap();
    let (aa, ab) = (la.local_addr().unwrap(), lb.local_addr().unwrap());
    // c is offline: reserve a port and close it so dials to it are refused.
    let dead: SocketAddr = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    serve_forever(la, ca_pk, a.clone(), known.clone(), sa.clone());
    serve_forever(lb, ca_pk, b.clone(), known.clone(), sb.clone());
    let dial = |n: &Node, addr: SocketAddr| Dial { addr, pubkey: n.pk, noise: n.noise.public() };

    // Offline work on every node.
    sa.lock().unwrap().add_claim("team", &claim("svc-a", "uses", "tls13"), None).unwrap();
    sa.lock().unwrap().add_claim("team", &claim("svc-a", "port", "8443"), None).unwrap();
    sb.lock().unwrap().add_claim("team", &claim("svc-b", "uses", "grpc"), None).unwrap();
    sc.lock().unwrap().add_claim("team", &claim("svc-c", "uses", "sqlite"), None).unwrap();

    let tick = |st: &Arc<Mutex<Store>>, me: &Node, peers: Vec<Dial>| {
        let id = ident(me);
        let allowed = |pk: &[u8; 32]| known.contains(pk);
        let local = Local { id: &id, cert: &me.cert, noise: &me.noise, ca: ca_pk, allowed: &allowed, now_ms: now_ms() };
        // The store lock is taken for the tick only; the peer's server thread locks its own store.
        let mut g = st.lock().unwrap();
        gossip::tick(&mut g, &local, &peers, "team")
    };
    let r = tick(&sa, &a, vec![dial(&b, ab), dial(&c, dead)]);
    assert_eq!((r.reached, r.unreachable, r.pulled, r.pushed), (1, 1, 1, 2));
    // a keeps working offline after the failed dial.
    sa.lock().unwrap().add_claim("team", &claim("svc-a", "owner", "team-x"), None).unwrap();

    // c comes online on a new port.
    let lc = TcpListener::bind("127.0.0.1:0").unwrap();
    let ac = lc.local_addr().unwrap();
    serve_forever(lc, ca_pk, c.clone(), known.clone(), sc.clone());
    let r = tick(&sc, &c, vec![dial(&a, aa), dial(&b, ab)]);
    assert_eq!((r.reached, r.unreachable), (2, 0));
    tick(&sb, &b, vec![dial(&a, aa), dial(&c, ac)]);
    tick(&sa, &a, vec![dial(&b, ab), dial(&c, ac)]);

    let roots: Vec<String> = [&sa, &sb, &sc].iter().map(|s| s.lock().unwrap().root("team").unwrap()).collect();
    assert!(roots.windows(2).all(|w| w[0] == w[1]), "{roots:?}");
    for s in [&sa, &sb, &sc] {
        assert_eq!(s.lock().unwrap().claims("team").unwrap().len(), 5);
    }
    // Converged: another tick sends no items at all (only bucket hashes).
    let r = tick(&sa, &a, vec![dial(&b, ab), dial(&c, ac)]);
    assert_eq!((r.reached, r.pulled, r.pushed), (2, 0, 0));
}

// ----------------------------------------------------------------------------- consultation

/// CAP-217: federated consultation: node A sends a signed, scoped, zero-retention query over the
/// Noise channel to specialist node B, which answers with matching claims and citation digests
/// signed by B, without sending its private rows or the rest of its corpus; A verifies every
/// citation, B's audit log keeps only the query hash, and non-members, expired or forged
/// queries and honey-token probes are refused.
#[test]
fn cap217_federated_consultation() {
    let ca = ca();
    let (a, b, c) = (Arc::new(node(&ca, "a")), Arc::new(node(&ca, "b")), Arc::new(node(&ca, "c")));
    let known = vec![a.pk, c.pk];
    // b: a is in `team`, c is a known peer but not in `team`.
    let sb = Arc::new(Mutex::new(store(&ca, &b, &[&a, &c], &[&a])));
    {
        let mut g = sb.lock().unwrap();
        g.add_claim("team", &claim("libfoo-2.1", "affected_by", "heap overflow in parser"), None).unwrap();
        g.add_claim("team", &claim("libfoo-2.2", "fixes", "heap overflow in parser"), None).unwrap();
        g.add_claim("team", &claim("libbar", "license", "MIT"), None).unwrap();
        g.append_row("team", &nexus_mesh::scrubber::GeneralizedRecord {
            problem: "private incident write-up for libfoo".into(),
            solution_pattern: "pin libfoo to 2.2".into(),
            verifier_receipt: "0123456789abcdef0123456789abcdef".into(),
            tags: vec![],
        }, None).unwrap();
    }
    let honey = { let mut g = sb.lock().unwrap(); let t = g.seed_honey("team").unwrap(); g.honey_needle(&t).unwrap() };
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    serve_forever(l, ca.public_key(), b.clone(), known, sb.clone());

    let ask = |who: &Node, q: &ConsultQuery| -> Response {
        let id = ident(who);
        let allowed = |_: &[u8; 32]| true;
        let local = Local { id: &id, cert: &who.cert, noise: &who.noise, ca: ca.public_key(), allowed: &allowed, now_ms: now_ms() };
        let mut ch = transport::connect(TcpStream::connect(addr).unwrap(), &local, &b.noise.public(), &b.pk).unwrap();
        ch.send_json(&Request::Consult { query: q.clone() }).unwrap();
        let r: Response = ch.recv_json(1 << 20).unwrap();
        let _ = ch.send_json(&Request::Bye);
        r
    };
    let ida = ident(&a);
    let q = ConsultQuery::new(&ida, "team", "heap overflow", now_ms(), 60_000).unwrap();
    let ans = match ask(&a, &q) {
        Response::Consulted { answer } => answer,
        other => panic!("{other:?}"),
    };
    consult::verify_answer(&ans, &q, &b.pk).unwrap();
    assert_eq!(ans.claims.len(), 2);
    let wire = serde_json::to_string(&ans).unwrap();
    assert!(!wire.contains("private incident") && !wire.contains("libbar"));
    // A forged citation / altered claim is caught on the asking side.
    let mut bad = ans.clone();
    bad.claims[0].claim.object = "nothing to see".into();
    assert!(consult::verify_answer(&bad, &q, &b.pk).is_err());
    let mut bad = ans.clone();
    bad.claims[0].citation = "00".repeat(32);
    assert!(consult::verify_answer(&bad, &q, &b.pk).is_err());
    // Zero retention: the audit log has the query hash, never the needle.
    let tail = serde_json::to_string(&sb.lock().unwrap().audit_tail(50).unwrap()).unwrap();
    assert!(tail.contains(&consult::query_hash(&q)) && !tail.contains("heap overflow"));

    let code = |r: Response| match r {
        Response::Error { code } => code,
        other => panic!("{other:?}"),
    };
    // Non-member of the namespace.
    let idc = ident(&c);
    assert_eq!(code(ask(&c, &ConsultQuery::new(&idc, "team", "libfoo", now_ms(), 60_000).unwrap())), "peer_not_allowed");
    // Expired, over-long TTL, and a query signed by someone else than the channel peer.
    assert_eq!(code(ask(&a, &ConsultQuery::new(&ida, "team", "libfoo", now_ms() - 120_000, 60_000).unwrap())), "query_expired");
    assert_eq!(code(ask(&a, &ConsultQuery::new(&ida, "team", "libfoo", now_ms(), 3_600_000).unwrap())), "bad_ttl");
    assert_eq!(code(ask(&a, &ConsultQuery::new(&idc, "team", "libfoo", now_ms(), 60_000).unwrap())), "query_sig");
    // Honey-token probe: the peer is quarantined and gets nothing.
    assert_eq!(code(ask(&a, &ConsultQuery::new(&ida, "team", &honey, now_ms(), 60_000).unwrap())), "peer_quarantined");
}
