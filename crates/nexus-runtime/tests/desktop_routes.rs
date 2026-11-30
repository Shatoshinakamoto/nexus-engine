// =============================================================================
// File: crates/nexus-runtime/tests/desktop_routes.rs
// Purpose: End-to-end test of the desktop parity routes (owner request 2026-11-30, "Bring all new features into
//          the desktop app"): start `nexus-runtime serve` on a synthetic `.nexus` model, run a LoRA training job
//          over HTTP (`POST /v1/nexus/jobs/lora-train`), poll it to the end, inspect the produced `.nxu`
//          (`POST /v1/nexus/updates/inspect`), install it as the model's chat adapter (`POST /v1/nexus/adapters`),
//          see it listed (`GET /v1/nexus/adapters`), chat with it, then remove it. A second test scans for growable
//          models (`POST /v1/nexus/grow/scan`) and grows one by depth as a job (`POST /v1/nexus/jobs/grow`).
// Inputs: the built binary, a free loopback port, files in a fresh temp folder (never the user's key or limits).
// Security controls exercised: management token on every route (CWE-306), unconfirmed jobs refused (UNX-SR-24),
//          a relative or traversing data path refused (CWE-22), the adapter verified before install (CWE-345).
// =============================================================================
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nexus_ollama::{build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy};

const TOKEN: &str = "desktop-routes-test-token-0123456789";

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// One HTTP/1.1 request; returns (status, body).
fn http(port: u16, method: &str, path: &str, token: Option<&str>, body: &str) -> Option<(u16, String)> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(120))).ok()?;
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    let status = out.split_whitespace().nth(1)?.parse().ok()?;
    let body = out.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    // Chunked bodies: keep only the JSON object.
    let body = match (body.find('{'), body.rfind('}')) {
        (Some(a), Some(b)) if b > a => body[a..=b].to_string(),
        _ => body,
    };
    Some((status, body))
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap_or_else(|_| panic!("not JSON: {s}"))
}

fn setup(tag: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("desktop_routes_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("models")).unwrap();
    let src = d.join("s.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    compile_gguf(&src, &d.join("models").join("toy.nexus"), &CompileOptions { policy: QuantPolicy::F16, group_size: 32, verify_digest: false })
        .unwrap();
    let rows: String = (0..8).map(|i| format!("{{\"prompt\":\"say {i}\",\"answer\":\"ok {i}\"}}\n")).collect();
    std::fs::write(d.join("data.jsonl"), &rows).unwrap();
    std::fs::write(d.join("eval.jsonl"), &rows).unwrap();
    d
}

fn wait_job(port: u16, id: &str) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        let (_, b) = http(port, "GET", &format!("/v1/nexus/jobs/{id}"), Some(TOKEN), "").unwrap();
        let v = json(&b);
        let st = v["state"].as_str().or_else(|| v["job"]["state"].as_str()).unwrap_or("").to_string();
        if matches!(st.as_str(), "completed" | "failed" | "cancelled") {
            return v;
        }
        assert!(Instant::now() < deadline, "job did not finish: {b}");
        std::thread::sleep(Duration::from_millis(300));
    }
}

fn start(d: &Path, port: u16) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .args(["serve", "--host", "127.0.0.1", "--port", &port.to_string(), "--models-dir"])
        .arg(d.join("models"))
        .env("NEXUS_GROWTH_LIMITS", d.join("growth-limits.json"))
        .env("NEXUS_UPDATE_KEY", d.join("keys").join("ed25519.pk8"))
        .env("NEXUS_PASSIVE_TRAINING", d.join("passive-training.json"))
        .env("NEXUS_MANAGEMENT_TOKEN", TOKEN)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

#[test]
fn lora_job_trains_inspects_and_installs_an_adapter_over_http() {
    let d = setup("lora");
    let port = free_port();
    let mut child = start(&d, port);
    let result = std::panic::catch_unwind(|| {
        let deadline = Instant::now() + Duration::from_secs(30);
        while http(port, "GET", "/health", None, "").is_none() {
            assert!(Instant::now() < deadline, "no /health");
            std::thread::sleep(Duration::from_millis(100));
        }
        let data = d.join("data.jsonl").to_string_lossy().to_string();
        let eval = d.join("eval.jsonl").to_string_lossy().to_string();
        let body = |confirmed: bool, data: &str| {
            serde_json::json!({
                "model": "toy", "data": data, "eval": eval, "output_name": "toy-lora",
                "rank": 4, "alpha": 8.0, "lr": 0.0005, "steps": 4, "batch": 2, "confirmed": confirmed
            })
            .to_string()
        };
        // SECURITY: no token, no job (CWE-306).
        let (st, _) = http(port, "POST", "/v1/nexus/jobs/lora-train", None, &body(true, &data)).unwrap();
        assert!(st == 401 || st == 403, "status {st}");
        // A relative data path is refused (CWE-22).
        let (st, b) = http(port, "POST", "/v1/nexus/jobs/lora-train", Some(TOKEN), &body(true, "../data.jsonl")).unwrap();
        assert_eq!(st, 422, "{b}");
        // Unconfirmed: refused (UNX-SR-24).
        let (st, b) = http(port, "POST", "/v1/nexus/jobs/lora-train", Some(TOKEN), &body(false, &data)).unwrap();
        assert_eq!(st, 422, "{b}");

        let (st, b) = http(port, "POST", "/v1/nexus/jobs/lora-train", Some(TOKEN), &body(true, &data)).unwrap();
        assert_eq!(st, 202, "{b}");
        let id = json(&b)["job"]["id"].as_str().unwrap().to_string();
        let done = wait_job(port, &id);
        let (_, res) = http(port, "GET", &format!("/v1/nexus/jobs/{id}/result"), Some(TOKEN), "").unwrap();
        assert!(done.to_string().contains("completed"), "job: {done} result: {res}");
        let res = json(&res);
        assert_eq!(res["op"], "lora-train", "{res}");
        assert!(res["report"]["update_id"].as_str().is_some_and(|s| !s.is_empty()), "{res}");

        let (st, b) = http(port, "POST", "/v1/nexus/updates/inspect", Some(TOKEN), &serde_json::json!({"job_id": id}).to_string()).unwrap();
        assert_eq!(st, 200, "{b}");
        assert_eq!(json(&b)["update_id"], res["report"]["update_id"]);

        let (st, b) = http(port, "POST", "/v1/nexus/adapters", Some(TOKEN), &serde_json::json!({"model": "toy", "job_id": id}).to_string()).unwrap();
        assert_eq!(st, 200, "{b}");
        let (_, b) = http(port, "GET", "/v1/nexus/adapters", Some(TOKEN), "").unwrap();
        assert!(b.contains(res["report"]["update_id"].as_str().unwrap()), "{b}");

        // Chat still answers with the adapter installed.
        let chat = serde_json::json!({"model": "toy", "messages": [{"role": "user", "content": "say 1"}], "stream": false, "options": {"num_predict": 3}});
        let (st, b) = http(port, "POST", "/api/chat", None, &chat.to_string()).unwrap();
        assert_eq!(st, 200, "{b}");

        let (st, _) = http(port, "POST", "/v1/nexus/adapters", Some(TOKEN), &serde_json::json!({"model": "toy"}).to_string()).unwrap();
        assert_eq!(st, 200);
        let (_, b) = http(port, "GET", "/v1/nexus/adapters", Some(TOKEN), "").unwrap();
        assert!(b.contains("\"has_adapter\":false"), "{b}");
    });
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

#[test]
fn grow_scan_lists_a_model_and_a_grow_job_publishes_a_deeper_one() {
    let d = setup("grow");
    let port = free_port();
    let mut child = start(&d, port);
    let result = std::panic::catch_unwind(|| {
        let deadline = Instant::now() + Duration::from_secs(30);
        while http(port, "GET", "/health", None, "").is_none() {
            assert!(Instant::now() < deadline, "no /health");
            std::thread::sleep(Duration::from_millis(100));
        }
        let src = d.join("s.gguf").to_string_lossy().to_string();
        let scan = serde_json::json!({"paths": [src], "target_b": 0}).to_string();
        // SECURITY: the scan reads local folders: token required (CWE-306); '..' refused (CWE-22).
        let (st, _) = http(port, "POST", "/v1/nexus/grow/scan", None, &scan).unwrap();
        assert!(st == 401 || st == 403, "status {st}");
        let bad = serde_json::json!({"paths": [format!("{}/../x", d.display())]}).to_string();
        let (st, _) = http(port, "POST", "/v1/nexus/grow/scan", Some(TOKEN), &bad).unwrap();
        assert_eq!(st, 422);
        let (st, b) = http(port, "POST", "/v1/nexus/grow/scan", Some(TOKEN), &scan).unwrap();
        assert_eq!(st, 200, "{b}");
        assert!(b.contains("s.gguf"), "{b}");

        let plan = serde_json::json!({
            "method": "depth", "base": src,
            "segments": [{"model": src, "from": 0, "to": 1}, {"model": src, "from": 0, "to": 1}]
        });
        let body = |confirmed: bool| serde_json::json!({"plan": plan, "output_name": "toy-deeper", "max_output_gib": 1, "confirmed": confirmed}).to_string();
        let (st, b) = http(port, "POST", "/v1/nexus/jobs/grow", Some(TOKEN), &body(false)).unwrap();
        assert_eq!(st, 422, "unconfirmed: {b}");
        let (st, b) = http(port, "POST", "/v1/nexus/jobs/grow", Some(TOKEN), &body(true)).unwrap();
        assert_eq!(st, 202, "{b}");
        let id = json(&b)["job"]["id"].as_str().unwrap().to_string();
        let done = wait_job(port, &id);
        let (_, res) = http(port, "GET", &format!("/v1/nexus/jobs/{id}/result"), Some(TOKEN), "").unwrap();
        assert!(done.to_string().contains("completed"), "job: {done} result: {res}");
        let res = json(&res);
        assert_eq!(res["op"], "grow", "{res}");
        assert_eq!(res["report"]["layers"], 2, "{res}");
        assert_eq!(res["published"]["ok"], true, "{res}");
        let name = res["published"]["name"].as_str().unwrap().to_string();
        assert!(d.join("models").join(&name).is_file(), "{name}");
    });
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}
