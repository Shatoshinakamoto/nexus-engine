// =============================================================================
// File: crates/nexus-swarm/src/bin/nexus-stuns.rs
// Purpose: `nexus-stuns`, NEXUS's own public server (peer swarm plan SWM-2): a STUN Binding responder (RFC 8489)
//          and, optionally, a rendezvous directory where swarm nodes register their own signed adverts and look up
//          peers. Also signs and verifies the NEXUS server list. It is separate from the P2P-AI network (SWM-D1).
// Inputs:  UDP datagrams from the internet (untrusted); QUIC sessions from swarm nodes (authenticated by their
//          keys, otherwise untrusted); command-line flags; the server key file.
// Outputs: STUN answers; directory answers; JSON lines on stderr: `listening` at start (bound ports, rendezvous
//          pin), `alive` every `--stats-every` seconds, `stopped` with the counters at shutdown (no peer addresses).
// Security controls:
//   - Public mode by default: requests from private, loopback and reserved sources are dropped (CWE-406); `--lab`
//     turns that off for tests (INSECURE — DEV ONLY).
//   - Per-prefix and global rate limits, bounded prefix table, no answer larger than request + 24 bytes, no error
//     answers (CWE-406, CWE-770; SWM-SR-2), all in `responder`.
//   - Rendezvous: QUIC + TLS 1.3 with raw Ed25519 keys, a node may register only its own advert, lookups capped
//     (`discovery::Directory`, CWE-290, CWE-400).
//   - No free text from the network is logged (CWE-117, CWE-532); the key file is created 0600 in a 0700 folder and
//     never printed (CWE-732).
//   - Runs as a normal user; needs no privileges (ports above 1023, NIST AC-6). Stops cleanly on SIGTERM / Ctrl-C.
// Dependencies: tokio (sockets, signals), crate modules.
// =============================================================================

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use nexus_swarm::capability::CapabilitySwitches;
use nexus_swarm::discovery::{self, Directory, PeerTable};
use nexus_swarm::identity::NodeIdentity;
use nexus_swarm::responder::{self, Responder, ResponderConfig};
use nexus_swarm::servers;
use nexus_swarm::transport::{EndpointOptions, SwarmEndpoint};

const USAGE: &str = "usage:
  nexus-stuns serve [--listen ADDR]... [--rate N] [--burst N] [--global-rate N] [--global-burst N]
                    [--stats-every SECS] [--rendezvous-listen ADDR --key FILE] [--lab]
  nexus-stuns identity --key FILE
  nexus-stuns list sign --key FILE --seq N --days N [--stun HOST:PORT]... [--rendezvous ID@HOST:PORT]...
  nexus-stuns list verify --signer HEX FILE";

/// Print a one-line error and exit 1 (no internals, CWE-209).
fn fail(msg: &str) -> ! {
    eprintln!("nexus-stuns: {msg}");
    std::process::exit(1);
}

/// Simple flag reader: `--name value` pairs and bare `--flag` switches; unknown flags are refused (CWE-20).
struct Flags {
    pairs: Vec<(String, String)>,
    switches: Vec<String>,
}

impl Flags {
    fn parse(args: &[String], with_value: &[&str], bare: &[&str]) -> Self {
        let (mut pairs, mut switches) = (Vec::new(), Vec::new());
        let mut i = 0;
        while i < args.len() {
            let a = args[i].as_str();
            if bare.contains(&a) {
                switches.push(a.to_string());
                i += 1;
            } else if with_value.contains(&a) {
                let v = args.get(i + 1).unwrap_or_else(|| fail(&format!("{a} needs a value")));
                pairs.push((a.to_string(), v.clone()));
                i += 2;
            } else {
                fail(&format!("unknown argument {a:?}\n{USAGE}"));
            }
        }
        Self { pairs, switches }
    }

    fn all(&self, name: &str) -> Vec<&str> {
        self.pairs.iter().filter(|(k, _)| k == name).map(|(_, v)| v.as_str()).collect()
    }

    fn one(&self, name: &str) -> Option<&str> {
        self.all(name).last().copied()
    }

    fn num<T: std::str::FromStr>(&self, name: &str, default: T) -> T {
        match self.one(name) {
            Some(v) => v.parse().unwrap_or_else(|_| fail(&format!("{name}: not a number"))),
            None => default,
        }
    }

    fn has(&self, name: &str) -> bool {
        self.switches.iter().any(|s| s == name)
    }
}

fn now() -> u64 {
    discovery::unix_now()
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("serve") => serve(&args[1..]).await,
        Some("identity") => {
            let f = Flags::parse(&args[1..], &["--key"], &[]);
            let key = f.one("--key").unwrap_or_else(|| fail("--key FILE is required"));
            let id = NodeIdentity::load_or_create(std::path::Path::new(key)).unwrap_or_else(|e| fail(e));
            println!("{}", serde_json::json!({"node_id": id.node_id()}));
        }
        Some("list") => list(&args[1..]),
        _ => fail(USAGE),
    }
}

fn list(args: &[String]) {
    match args.first().map(String::as_str) {
        Some("sign") => {
            let f = Flags::parse(&args[1..], &["--key", "--seq", "--days", "--stun", "--rendezvous"], &[]);
            let key = f.one("--key").unwrap_or_else(|| fail("--key FILE is required"));
            // SECURITY: the list key must already exist; signing never creates one by accident (NIST SC-12).
            let id = NodeIdentity::load(std::path::Path::new(key)).unwrap_or_else(|e| fail(e));
            let seq: u64 = f.num("--seq", 0);
            let days: u64 = f.num("--days", 30);
            let stun: Vec<String> = f.all("--stun").iter().map(|s| s.to_string()).collect();
            let rv: Vec<String> = f.all("--rendezvous").iter().map(|s| s.to_string()).collect();
            let issued = now();
            let wire = servers::sign_list(&id, seq, issued, issued.saturating_add(days.saturating_mul(86_400)), &stun, &rv)
                .unwrap_or_else(|e| fail(&e.to_string()));
            println!("{}", String::from_utf8_lossy(&wire));
        }
        Some("verify") => {
            let f = Flags::parse(&args[1..args.len().saturating_sub(1)], &["--signer"], &[]);
            let file = args.last().filter(|_| args.len() >= 2).unwrap_or_else(|| fail(USAGE));
            let signer_hex = f.one("--signer").unwrap_or_else(|| fail("--signer HEX is required"));
            let mut signer = [0u8; 32];
            hex::decode_to_slice(signer_hex, &mut signer).unwrap_or_else(|_| fail("--signer must be 64 hex characters"));
            // SECURITY: read at most the envelope cap (CWE-400).
            let wire = std::fs::read(file).unwrap_or_else(|_| fail("cannot read the list file"));
            if wire.len() > nexus_swarm::envelope::MAX_ENVELOPE_LEN {
                fail("list file too large");
            }
            let l = servers::verify_list(wire.trim_ascii(), &[signer], now()).unwrap_or_else(|e| fail(&e.to_string()));
            println!("{}", servers::list_json(&l));
        }
        _ => fail(USAGE),
    }
}

async fn serve(args: &[String]) {
    let f = Flags::parse(
        args,
        &["--listen", "--rate", "--burst", "--global-rate", "--global-burst", "--stats-every", "--rendezvous-listen", "--key"],
        &["--lab"],
    );
    let lab = f.has("--lab");
    let d = ResponderConfig::default();
    let cfg = ResponderConfig {
        // SECURITY-WARNING: `--lab` answers private and loopback sources; for tests only (INSECURE — DEV ONLY).
        public_only: !lab,
        per_prefix_rate: f.num("--rate", d.per_prefix_rate),
        per_prefix_burst: f.num("--burst", d.per_prefix_burst),
        global_rate: f.num("--global-rate", d.global_rate),
        global_burst: f.num("--global-burst", d.global_burst),
        max_tracked_prefixes: d.max_tracked_prefixes,
    };
    if !(cfg.per_prefix_rate > 0.0 && cfg.per_prefix_burst >= 1.0 && cfg.global_rate > 0.0 && cfg.global_burst >= 1.0) {
        fail("rates must be above 0 and bursts at least 1");
    }
    let every: u64 = f.num("--stats-every", 60);
    let mut listen: Vec<SocketAddr> =
        f.all("--listen").iter().map(|a| a.parse().unwrap_or_else(|_| fail("--listen must be IP:PORT"))).collect();
    if listen.is_empty() {
        listen.push("0.0.0.0:3478".parse().unwrap_or_else(|_| fail("internal")));
    }
    if listen.len() > 4 {
        fail("at most 4 --listen addresses");
    }
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut stun_tasks = Vec::new();
    let mut bound = Vec::new();
    for a in listen {
        let sock = Arc::new(tokio::net::UdpSocket::bind(a).await.unwrap_or_else(|_| fail("cannot bind a --listen address")));
        bound.push(sock.local_addr().map(|x| x.to_string()).unwrap_or_default());
        let mut rx = stop_rx.clone();
        let r = Responder::new(cfg.clone());
        stun_tasks.push(tokio::spawn(async move {
            responder::serve(&sock, r, async move {
                let _ = rx.wait_for(|v| *v).await;
            })
            .await
        }));
    }
    // Optional rendezvous directory on its own UDP port (QUIC).
    let mut rendezvous = serde_json::Value::Null;
    if let Some(rl) = f.one("--rendezvous-listen") {
        let key = f.one("--key").unwrap_or_else(|| fail("--rendezvous-listen needs --key FILE"));
        let id = Arc::new(NodeIdentity::load_or_create(std::path::Path::new(key)).unwrap_or_else(|e| fail(e)));
        let addr: SocketAddr = rl.parse().unwrap_or_else(|_| fail("--rendezvous-listen must be IP:PORT"));
        let sock = std::net::UdpSocket::bind(addr).unwrap_or_else(|_| fail("cannot bind --rendezvous-listen"));
        // The server is not a user's node: it always serves the directory while it runs (consent is the operator's).
        let sw = CapabilitySwitches { enabled: true, ..Default::default() };
        let ep = Arc::new(
            SwarmEndpoint::bind(sock, Arc::clone(&id), &sw, EndpointOptions { lab, ..Default::default() })
                .unwrap_or_else(|_| fail("cannot start the rendezvous endpoint")),
        );
        let table = Arc::new(PeerTable::new(id.public_key(), 100_000));
        let dir = Arc::new(Directory::new(Arc::clone(&table), true, || true));
        rendezvous = serde_json::json!({
            "pin": format!("{}@{}", id.node_id(), ep.local_addr().map(|a| a.to_string()).unwrap_or_default()),
        });
        let (ep2, dir2) = (Arc::clone(&ep), Arc::clone(&dir));
        tokio::spawn(async move {
            while let Some(s) = ep2.accept().await {
                tokio::spawn(discovery::serve_node_session(s, None, Some(Arc::clone(&dir2))));
            }
        });
        // Drop expired adverts once a minute so the table never fills with stale entries (CWE-400).
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                table.prune(now());
            }
        });
    }
    eprintln!("{}", serde_json::json!({"event": "listening", "stun": bound, "rendezvous": rendezvous, "lab": lab}));
    let stats_every = Duration::from_secs(every.max(1));
    let ticker = tokio::spawn(async move {
        loop {
            tokio::time::sleep(stats_every).await;
            eprintln!("{}", serde_json::json!({"event": "alive", "t": now()}));
        }
    });
    shutdown_signal().await;
    let _ = stop_tx.send(true);
    ticker.abort();
    for t in stun_tasks {
        if let Ok(s) = t.await {
            eprintln!(
                "{}",
                serde_json::json!({
                    "event": "stopped",
                    "answered": s.answered,
                    "dropped_malformed": s.dropped_malformed,
                    "dropped_not_request": s.dropped_not_request,
                    "dropped_reserved_source": s.dropped_reserved_source,
                    "dropped_rate_limited": s.dropped_rate_limited,
                    "dropped_table_full": s.dropped_table_full,
                    "dropped_oversize": s.dropped_oversize,
                })
            );
        }
    }
}

/// Resolve on Ctrl-C or SIGTERM (containers stop with SIGTERM).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap_or_else(|_| fail("signals"));
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
