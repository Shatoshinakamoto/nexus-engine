//! File: claude-rust/core/tests/a2a_client_e2e.rs
//!
//! Purpose: end-to-end checks of the `nexus a2a` client (plan A2A-2) against a small A2A 1.0 agent served on
//! 127.0.0.1 by this test: allow-listing with a pinned key, a signed card, SendMessage with an input-required write
//! question, the approval answer, and the fail-closed gates (switch off, Offline Mode on, wrong key, card that
//! points its JSON-RPC address at another host).
//! Security checks covered: CWE-345/CWE-347 (pinned card signature), CWE-918 (JSON-RPC only on the card host),
//! CWE-522/CWE-532 (token from NEXUS_A2A_TOKEN_* only, never stored), NIST SC-7 (Offline Mode fail closed),
//! CWE-150 (remote control characters removed).
//! Dependencies: aws-lc-rs (test signer), std::net (the mock agent); no network beyond loopback.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use claude_rust_core::a2a_client::{canonical_json, cli_main, load_agents, parse_key, ENV_GATE};
use serde_json::{json, Value};

/// What the mock agent saw.
#[derive(Default)]
struct Seen {
    auth: Vec<String>,
    versions: Vec<String>,
    methods: Vec<String>,
    decisions: Vec<Value>,
    /// What GET /a2a/directory answers (A2A-4a); None = 404.
    directory: Option<Value>,
}

/// Signs `card` like the Go gateway (JWS EdDSA, detached RFC 8785 payload).
fn sign(card: &Value, kp: &aws_lc_rs::signature::Ed25519KeyPair) -> Value {
    let hdr = URL_SAFE_NO_PAD.encode(canonical_json(&json!({"alg": "EdDSA", "typ": "JOSE", "kid": "k1"})).unwrap());
    let payload = URL_SAFE_NO_PAD.encode(canonical_json(card).unwrap());
    let sig = kp.sign(format!("{hdr}.{payload}").as_bytes());
    let mut c = card.clone();
    c["signatures"] = json!([{"protected": hdr, "signature": URL_SAFE_NO_PAD.encode(sig.as_ref())}]);
    c
}

/// Starts the mock agent; returns its base URL. `offline` is what /v1/nexus/offline reports; `rpc_host` is the
/// host the card names for JSON-RPC.
fn start(kp: Arc<aws_lc_rs::signature::Ed25519KeyPair>, offline: bool, rpc_host: Option<&str>, seen: Arc<Mutex<Seen>>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let rpc = format!("{}/a2a/v1", rpc_host.map(str::to_string).unwrap_or_else(|| base.clone()));
    let card = sign(
        &json!({"name": "Mock\u{1b}[31m agent", "description": "test", "version": "1.0.0",
            "supportedInterfaces": [{"url": rpc, "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
            "capabilities": {"streaming": false}, "skills": [{"id": "s", "name": "s", "description": "d"}]}),
        &kp,
    );
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = vec![];
            let mut tmp = [0u8; 8192];
            let (head, body) = loop {
                let n = s.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break (String::new(), vec![]);
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..p]).to_string();
                    let len = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                    while buf.len() < p + 4 + len {
                        let n = s.read(&mut tmp).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    break (head, buf[p + 4..].to_vec());
                }
            };
            let line = head.lines().next().unwrap_or("").to_string();
            let hdr = |name: &str| head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string()));
            let dir_doc = if line.starts_with("GET /a2a/directory") { seen.lock().unwrap().directory.clone() } else { None };
            let reply: Value = if let Some(d) = dir_doc {
                d
            } else if line.starts_with("GET /v1/nexus/offline") {
                json!({"offline_mode": offline})
            } else if line.starts_with("GET /.well-known/agent-card.json") {
                card.clone()
            } else if line.starts_with("POST /a2a/v1") {
                let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let mut sn = seen.lock().unwrap();
                sn.auth.push(hdr("authorization").unwrap_or_default());
                sn.versions.push(hdr("a2a-version").unwrap_or_default());
                let m = req["method"].as_str().unwrap_or("").to_string();
                sn.methods.push(m.clone());
                let msg = &req["params"]["message"];
                if m == "SendMessage" && msg.get("taskId").is_some() {
                    sn.decisions.push(msg["parts"][0]["data"].clone());
                    json!({"jsonrpc": "2.0", "id": req["id"], "result": {"task": {"id": "run_1", "contextId": "run_1",
                        "status": {"state": "TASK_STATE_COMPLETED"},
                        "artifacts": [{"artifactId": "result", "parts": [{"text": "written\u{1b}[2J ok"}]}]}}})
                } else if m == "SendMessage" {
                    json!({"jsonrpc": "2.0", "id": req["id"], "result": {"task": {"id": "run_1", "contextId": "run_1",
                        "status": {"state": "TASK_STATE_INPUT_REQUIRED", "message": {"role": "ROLE_AGENT", "parts": [
                            {"text": "approve the write"},
                            {"data": {"approvalId": "ap_1", "tool": "write_file", "access": "write", "arguments": {"path": "a.txt"},
                                "argumentsSha256": "ab".repeat(32), "expiresAt": "2026-12-21T05:00:00.000Z"}}]}}}}})
                } else {
                    json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32001, "message": "Task not found"}})
                }
            } else {
                json!({"error": "not found"})
            };
            let b = serde_json::to_vec(&reply).unwrap();
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len());
            let _ = s.write_all(&b);
        }
    });
    base
}

fn args(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn keypair(seed: u8) -> Arc<aws_lc_rs::signature::Ed25519KeyPair> {
    Arc::new(aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap())
}

fn pub_hex(kp: &aws_lc_rs::signature::Ed25519KeyPair) -> String {
    use aws_lc_rs::signature::KeyPair;
    kp.public_key().as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Env vars are process-wide, so the scenarios run in one test, in order.
#[test]
fn a2a_client_end_to_end_and_fail_closed() {
    let dir = std::env::temp_dir().join(format!("nexus-a2a-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let kp = keypair(7);
    let seen = Arc::new(Mutex::new(Seen::default()));
    let base = start(kp.clone(), false, None, seen.clone());
    let card = format!("{base}/.well-known/agent-card.json");
    let key = pub_hex(&kp);
    let common = |v: &[&str]| {
        let mut a = args(v);
        a.extend(args(&["--runtime", &base]));
        a
    };

    // Switch off: network commands refused; list still works.
    std::env::remove_var(ENV_GATE);
    assert_eq!(cli_main(&common(&["add", "gw", "--card", &card, "--key", &key]), Some(&dir)), 1);
    assert_eq!(cli_main(&args(&["list"]), Some(&dir)), 0);
    assert!(load_agents(&dir).unwrap().is_empty());

    std::env::set_var(ENV_GATE, "1");
    // Wrong pinned key: refused, nothing saved.
    let other = pub_hex(&keypair(8));
    assert_eq!(cli_main(&common(&["add", "gw", "--card", &card, "--key", &other]), Some(&dir)), 1);
    assert!(load_agents(&dir).unwrap().is_empty());
    // A token variable outside NEXUS_A2A_TOKEN_* is refused (usage error).
    assert_eq!(cli_main(&common(&["add", "gw", "--card", &card, "--key", &key, "--token-env", "HOME"]), Some(&dir)), 2);
    // Right key: saved with the variable's name only.
    std::env::set_var("NEXUS_A2A_TOKEN_GW", "tok-secret-1");
    assert_eq!(cli_main(&common(&["add", "gw", "--card", &card, "--key", &key, "--token-env", "NEXUS_A2A_TOKEN_GW"]), Some(&dir)), 0);
    let reg = std::fs::read_to_string(dir.join("a2a").join("agents.json")).unwrap();
    assert!(reg.contains("NEXUS_A2A_TOKEN_GW") && !reg.contains("tok-secret-1"), "{reg}");
    assert_eq!(cli_main(&common(&["card", "gw"]), Some(&dir)), 0);

    // Send: the write question comes back; the token and version header were sent.
    assert_eq!(cli_main(&common(&["send", "gw", "write a.txt", "--project", "prj-1", "--tools", "write_file"]), Some(&dir)), 0);
    // Approve with the digest.
    let sha = "ab".repeat(32);
    assert_eq!(cli_main(&common(&["approve", "gw", "run_1", "--approval", "ap_1", "--sha256", &sha]), Some(&dir)), 0);
    // Unknown task: the agent's error is a failure.
    assert_eq!(cli_main(&common(&["get", "gw", "run_9"]), Some(&dir)), 1);
    {
        let s = seen.lock().unwrap();
        assert_eq!(s.methods, vec!["SendMessage", "SendMessage", "GetTask"]);
        assert!(s.auth.iter().all(|a| a == "Bearer tok-secret-1"));
        assert!(s.versions.iter().all(|v| v == "1.0"));
        assert_eq!(s.decisions[0], json!({"decision": "approve", "approvalId": "ap_1", "argumentsSha256": sha}));
    }

    // A2A-4a: the hub's signed directory, then adopting a listed member with the listed key.
    let member_kp = keypair(9);
    let member = start(member_kp.clone(), false, None, Arc::new(Mutex::new(Seen::default())));
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let dir_doc = |signer: &aws_lc_rs::signature::Ed25519KeyPair, issued: i64| {
        sign(
            &json!({"version": 1, "issuer": card, "issuedAt": issued, "expiresAt": issued + 3600, "agents": [
                {"id": "mem-1", "name": "Member\u{1b}[2J site", "cardUrl": format!("{member}/.well-known/agent-card.json"),
                 "key": pub_hex(&member_kp), "publishedAt": issued}]}),
            signer,
        )
    };
    seen.lock().unwrap().directory = Some(dir_doc(&kp, now));
    assert_eq!(cli_main(&common(&["directory", "gw"]), Some(&dir)), 0);
    assert_eq!(cli_main(&common(&["adopt", "gw", "mem-1"]), Some(&dir)), 2); // --as is required
    assert_eq!(cli_main(&common(&["adopt", "gw", "mem-9", "--as", "site"]), Some(&dir)), 1);
    assert_eq!(cli_main(&common(&["adopt", "gw", "mem-1", "--as", "site"]), Some(&dir)), 0);
    let site = load_agents(&dir).unwrap().into_iter().find(|a| a.name == "site").expect("adopted");
    assert_eq!(site.key, parse_key(&pub_hex(&member_kp)).unwrap());
    assert_eq!(site.token_env, None);
    assert_eq!(cli_main(&args(&["remove", "site"]), Some(&dir)), 0);
    // Expired, or signed by anyone but the pinned hub key: refused.
    seen.lock().unwrap().directory = Some(dir_doc(&kp, now - 7200));
    assert_eq!(cli_main(&common(&["directory", "gw"]), Some(&dir)), 1);
    seen.lock().unwrap().directory = Some(dir_doc(&keypair(8), now));
    assert_eq!(cli_main(&common(&["adopt", "gw", "mem-1", "--as", "site"]), Some(&dir)), 1);
    seen.lock().unwrap().directory = None;
    assert_eq!(load_agents(&dir).unwrap().len(), 1);

    // Missing token variable: refused before anything is sent.
    std::env::remove_var("NEXUS_A2A_TOKEN_GW");
    assert_eq!(cli_main(&common(&["get", "gw", "run_1"]), Some(&dir)), 1);
    assert_eq!(seen.lock().unwrap().methods.len(), 3);

    // Offline Mode on (or runtime unreachable): refused.
    let offline_base = start(kp.clone(), true, None, Arc::new(Mutex::new(Seen::default())));
    assert_eq!(cli_main(&args(&["card", "gw", "--runtime", &offline_base]), Some(&dir)), 1);
    assert_eq!(cli_main(&args(&["card", "gw", "--runtime", "http://127.0.0.1:9"]), Some(&dir)), 1);
    // --runtime must be on this computer.
    assert_eq!(cli_main(&args(&["card", "gw", "--runtime", "https://example.com"]), Some(&dir)), 1);

    // A signed card whose JSON-RPC address is another host is refused at add time.
    let s2 = Arc::new(Mutex::new(Seen::default()));
    let elsewhere = start(kp.clone(), false, Some("http://localhost:1"), s2.clone());
    let card2 = format!("{elsewhere}/.well-known/agent-card.json");
    assert_eq!(cli_main(&args(&["add", "gw2", "--card", &card2, "--key", &key, "--runtime", &elsewhere]), Some(&dir)), 1);
    assert!(s2.lock().unwrap().methods.is_empty());

    // remove works with the switch off.
    std::env::remove_var(ENV_GATE);
    assert_eq!(cli_main(&args(&["remove", "gw"]), Some(&dir)), 0);
    assert!(load_agents(&dir).unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
