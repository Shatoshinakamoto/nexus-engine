// =============================================================================
// File: crates/nexus-swarm/tests/stuns_bin.rs
// Purpose: End-to-end tests of the `nexus-stuns` server binary (peer swarm plan SWM-2): STUN answers, abuse
//          handling (oversize and malformed datagrams, a flood from one source, private sources in public mode),
//          the rendezvous mode introducing two swarm managers, the relay mode splicing two nodes (SWM-12), and
//          signing / verifying the server list.
// Inputs:  the built binary; loopback UDP only (nothing leaves the host); temporary key files.
// Security controls exercised: CWE-406 / SWM-SR-2 (no answers to reserved sources in public mode, bounded answers),
//          CWE-770 (rate limits), CWE-20 (malformed input), CWE-290 (rendezvous registers own adverts only),
//          CWE-347 / CWE-295 (signed list, pinned signer).
// =============================================================================
#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::manager::{ManagerConfig, SwarmManager};
use nexus_swarm::manifest::{self, Manifest, Range, Shard, SourceFormat};
use nexus_swarm::settings::{SwarmSettings, CONSENT_VERSION};
use nexus_swarm::stun;
use serde_json::Value;
use sha2::{Digest, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_nexus-stuns");

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nexus_stuns_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Start `nexus-stuns serve` with `args`; returns the child, its stderr and the `listening` line.
fn start(args: &[&str]) -> (Child, BufReader<ChildStderr>, Value) {
    let mut child = Command::new(BIN)
        .arg("serve")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    err.read_line(&mut line).unwrap();
    let v: Value = serde_json::from_str(&line).unwrap_or_else(|_| panic!("listening line: {line}"));
    assert_eq!(v["event"], "listening", "{line}");
    (child, err, v)
}

/// SIGTERM the server and return its `stopped` counters.
fn stop(mut child: Child, mut err: BufReader<ChildStderr>) -> Value {
    let ok = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap()
        .success();
    assert!(ok);
    let mut line = String::new();
    loop {
        line.clear();
        if err.read_line(&mut line).unwrap() == 0 {
            panic!("no stopped line");
        }
        let v: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
        if v["event"] == "stopped" {
            let _ = child.wait();
            return v;
        }
    }
}

fn client() -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    s
}

fn answered(s: &UdpSocket) -> Option<Vec<u8>> {
    let mut buf = [0u8; 1500];
    s.recv(&mut buf).ok().map(|n| buf[..n].to_vec())
}

#[test]
fn stun_answers_and_survives_abuse() {
    let (child, err, v) = start(&[
        "--lab",
        "--listen",
        "127.0.0.1:0",
        "--rate",
        "20",
        "--burst",
        "20",
        "--stats-every",
        "1",
    ]);
    let server: SocketAddr = v["stun"][0].as_str().unwrap().parse().unwrap();
    let c = client();
    // A normal request: answered with our own address, no bigger than request + 24 bytes.
    let req = stun::build_binding_request(&[7; 12]);
    c.send_to(&req, server).unwrap();
    let ans = answered(&c).expect("answer");
    let p = stun::parse(&ans).unwrap();
    assert_eq!(p.xor_mapped, Some(c.local_addr().unwrap()));
    assert!(ans.len() <= req.len() + 24);
    // Oversize and malformed datagrams get no answer.
    c.send_to(&[0u8; 1400], server).unwrap();
    assert!(answered(&c).is_none());
    c.send_to(b"GET / HTTP/1.1\r\n\r\n", server).unwrap();
    assert!(answered(&c).is_none());
    // A flood from one source: at most the burst (plus refill) is answered.
    let f = client();
    f.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    for i in 0..300u32 {
        let mut tx = [0u8; 12];
        tx[..4].copy_from_slice(&i.to_be_bytes());
        f.send_to(&stun::build_binding_request(&tx), server)
            .unwrap();
    }
    let mut n = 0;
    while answered(&f).is_some() {
        n += 1;
    }
    assert!(n <= 30, "flood answered {n} times");
    let s = stop(child, err);
    // The kernel may drop some of the 300 flood datagrams before the server reads them when other tests run at
    // the same time (seen once: 236 rate-limited + 21 answered + 43 lost), so the bound leaves room for that.
    assert!(s["dropped_rate_limited"].as_u64().unwrap() >= 200, "{s}");
    assert!(
        s["dropped_malformed"].as_u64().unwrap()
            + s["dropped_oversize"].as_u64().unwrap()
            + s["dropped_not_request"].as_u64().unwrap()
            >= 2,
        "{s}"
    );
}

#[test]
fn one_port_serves_ipv4_and_ipv6() {
    if UdpSocket::bind("[::1]:0").is_err() {
        eprintln!("SKIP: this machine has no IPv6");
        return;
    }
    // A port that was free a moment ago; both addresses must name the same one.
    let port = UdpSocket::bind("0.0.0.0:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let (v4, v6) = (format!("0.0.0.0:{port}"), format!("[::]:{port}"));
    // The command of docs/commands/nexus-stuns.md; `--lab` because this test asks from the loopback addresses.
    let (child, err, v) = start(&["--lab", "--listen", &v4, "--listen", &v6]);
    assert_eq!(v["stun"], serde_json::json!([v4, v6]));
    for (from, to) in [("127.0.0.1:0", "127.0.0.1"), ("[::1]:0", "::1")] {
        let c = UdpSocket::bind(from).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.send_to(&stun::build_binding_request(&[4; 12]), (to, port))
            .unwrap();
        let ans = answered(&c).expect("answer");
        // The client's own address in its own family, never `::ffff:127.0.0.1`.
        assert_eq!(
            stun::parse(&ans).unwrap().xor_mapped,
            Some(c.local_addr().unwrap())
        );
    }
    // One `stopped` line for each address, in their order; `stop` returns the first, so it counts IPv4 only.
    assert_eq!(stop(child, err)["answered"], 1);
}

#[test]
fn public_mode_ignores_private_sources() {
    let (child, err, v) = start(&["--listen", "127.0.0.1:0"]);
    assert_eq!(v["lab"], false);
    let server: SocketAddr = v["stun"][0].as_str().unwrap().parse().unwrap();
    let c = client();
    c.send_to(&stun::build_binding_request(&[1; 12]), server)
        .unwrap();
    assert!(answered(&c).is_none(), "loopback is not a public source");
    let s = stop(child, err);
    assert_eq!(s["answered"], 0);
    assert!(s["dropped_reserved_source"].as_u64().unwrap() >= 1, "{s}");
}

#[test]
fn bad_flags_are_refused() {
    for args in [
        vec!["serve", "--nope"],
        vec!["serve", "--rate", "x"],
        vec!["serve", "--rate", "0"],
        vec!["serve", "--rendezvous-listen", "127.0.0.1:0"],
        vec!["serve", "--relay-listen", "127.0.0.1:0"],
        vec![
            "serve",
            "--relay-listen",
            "127.0.0.1:0",
            "--key",
            "/nonexistent-dir/k",
            "--relay-kbps",
            "0",
        ],
        vec![],
    ] {
        let out = Command::new(BIN).args(&args).output().unwrap();
        assert!(!out.status.success(), "{args:?}");
    }
}

fn model(dir: &Path) -> (Manifest, Vec<PathBuf>) {
    let f: Vec<u8> = (0..1u32 << 20)
        .map(|i| (i.wrapping_mul(2654435761) >> 11) as u8)
        .collect();
    let path = dir.join("m.gguf");
    std::fs::write(&path, &f).unwrap();
    let shards = vec![Shard {
        bytes: f.len() as u64,
        sha256: Sha256::digest(&f).into(),
    }];
    let tensors = vec![(
        "blk.0".to_string(),
        vec![Range {
            shard: 0,
            offset: 0,
            len: 500_000,
        }],
    )];
    let m = manifest::build(SourceFormat::Gguf, [1; 32], shards, tensors, |_, o, buf| {
        buf.copy_from_slice(&f[o as usize..o as usize + buf.len()]);
        Ok(())
    })
    .unwrap();
    (m, vec![path])
}

async fn manager(tag: &str, pin: &str) -> SwarmManager {
    let s = SwarmSettings {
        enabled: true,
        consent_version: CONSENT_VERSION,
        lan_listen: false,
        // The test uploads slices, which is off by default.
        seed: true,
        rendezvous: vec![pin.to_string()],
        ..Default::default()
    };
    let mut cfg = ManagerConfig::new(
        s,
        Arc::new(NodeIdentity::ephemeral().unwrap()),
        tmp(&format!("{tag}_state")),
    );
    cfg.bind = "127.0.0.1:0".parse().unwrap();
    cfg.lan = None;
    cfg.lab = true;
    SwarmManager::start(cfg).await.unwrap()
}

#[tokio::test]
async fn rendezvous_mode_introduces_two_managers() {
    let d = tmp("rv");
    let key = d.join("server").join("identity.pk8");
    let (child, err, v) = start(&[
        "--lab",
        "--listen",
        "127.0.0.1:0",
        "--rendezvous-listen",
        "127.0.0.1:0",
        "--key",
        key.to_str().unwrap(),
    ]);
    let pin = v["rendezvous"]["pin"].as_str().unwrap().to_string();
    // The pin is `<node id>@ip:port` and matches `nexus-stuns identity` on the same key file.
    let id_out = Command::new(BIN)
        .args(["identity", "--key", key.to_str().unwrap()])
        .output()
        .unwrap();
    let id: Value = serde_json::from_slice(&id_out.stdout).unwrap();
    assert!(
        pin.starts_with(&format!("{}@", id["node_id"].as_str().unwrap())),
        "{pin}"
    );
    let a = manager("a", &pin).await;
    let (m, files) = model(&tmp("rv_a"));
    let swarm = a.share(m, files).unwrap();
    a.refresh().await;
    let b = manager("b", &pin).await;
    let dest = tmp("rv_b");
    let r = b
        .fetch(swarm, &dest, vec!["m.gguf".into()], Duration::from_secs(5))
        .await
        .unwrap();
    assert!(r.complete);
    drop((a, b));
    let _ = stop(child, err);
}

#[test]
fn server_lists_are_signed_and_verified_with_a_pinned_key() {
    let d = tmp("list");
    let key = d.join("list-key").join("identity.pk8");
    // Signing never creates a key.
    let out = Command::new(BIN)
        .args(["list", "sign", "--key", key.to_str().unwrap(), "--seq", "1"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let id_out = Command::new(BIN)
        .args(["identity", "--key", key.to_str().unwrap()])
        .output()
        .unwrap();
    let signer = serde_json::from_slice::<Value>(&id_out.stdout).unwrap()["node_id"]
        .as_str()
        .unwrap()
        .to_string();
    let rv = format!("{signer}@rv.example.org:3479");
    let out = Command::new(BIN)
        .args([
            "list",
            "sign",
            "--key",
            key.to_str().unwrap(),
            "--seq",
            "4",
            "--days",
            "30",
            "--stun",
            "stun.example.org:3478",
            "--rendezvous",
            &rv,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let file = d.join("nexus-servers.json");
    std::fs::write(&file, &out.stdout).unwrap();
    let ok = Command::new(BIN)
        .args([
            "list",
            "verify",
            "--signer",
            &signer,
            file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let v: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(
        (v["seq"].as_u64(), v["stun"][0].as_str()),
        (Some(4), Some("stun.example.org:3478"))
    );
    let wrong = Command::new(BIN)
        .args([
            "list",
            "verify",
            "--signer",
            &"ab".repeat(32),
            file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!wrong.status.success());
    // Bad entries are not signed.
    let bad = Command::new(BIN)
        .args([
            "list",
            "sign",
            "--key",
            key.to_str().unwrap(),
            "--stun",
            "no-port",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success());
}

#[tokio::test]
async fn relay_mode_splices_two_nodes() {
    use nexus_swarm::capability::CapabilitySwitches;
    use nexus_swarm::relay::{self, RelayListener};
    use nexus_swarm::transport::{EndpointOptions, SwarmEndpoint};
    let d = tmp("relay");
    let key = d.join("server").join("identity.pk8");
    let (child, err, v) = start(&[
        "--lab",
        "--listen",
        "127.0.0.1:0",
        "--relay-listen",
        "127.0.0.1:0",
        "--key",
        key.to_str().unwrap(),
        "--relay-per-node",
        "4",
    ]);
    assert_eq!(v["relay"]["splices_per_node"], 4);
    let pin = v["relay"]["pin"].as_str().unwrap().to_string();
    let (id, addr) = pin.split_once('@').unwrap();
    let relay_key: [u8; 32] = hex::decode(id).unwrap().try_into().unwrap();
    let addr: SocketAddr = addr.parse().unwrap();
    let ep = || {
        let sw = CapabilitySwitches {
            enabled: true,
            ..Default::default()
        };
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        Arc::new(
            SwarmEndpoint::bind(
                sock,
                Arc::new(NodeIdentity::ephemeral().unwrap()),
                &sw,
                EndpointOptions {
                    lab: true,
                    ..Default::default()
                },
            )
            .unwrap(),
        )
    };
    let (a, b) = (ep(), ep());
    let rb = b.connect(addr, relay_key).await.unwrap();
    relay::listen(&rb).await.unwrap();
    let lb = RelayListener::start(rb, Arc::clone(&b)).unwrap();
    tokio::spawn(async move {
        while let Some(s) = lb.accept().await {
            tokio::spawn(async move {
                while let Some((m, r)) = s.next_request().await {
                    let _ = r.send(&m).await;
                }
            });
        }
    });
    let ra = a.connect(addr, relay_key).await.unwrap();
    let bk: [u8; 32] = hex::decode(b.node_id()).unwrap().try_into().unwrap();
    let s = relay::connect(&ra, &a, bk, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        s.request(b"hello through the relay").await.unwrap(),
        b"hello through the relay"
    );
    drop(s);
    let st = stop(child, err);
    assert_eq!(st["relay"]["splices"], 1, "{st}");
    assert_eq!(st["relay"]["listeners"], 1, "{st}");
}
