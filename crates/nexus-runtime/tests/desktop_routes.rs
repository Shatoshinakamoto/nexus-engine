// =============================================================================
// File: crates/nexus-runtime/tests/desktop_routes.rs
// Purpose: End-to-end test of the desktop parity routes (owner request 2026-11-30, "Bring all new features into
//          the desktop app"): start `nexus-runtime serve` on a synthetic `.nexus` model, run a LoRA training job
//          over HTTP (`POST /v1/nexus/jobs/lora-train`), poll it to the end, inspect the produced `.nxu`
//          (`POST /v1/nexus/updates/inspect`), install it as the model's chat adapter (`POST /v1/nexus/adapters`),
//          see it listed (`GET /v1/nexus/adapters`), chat with it, then remove it. A second test scans for growable
//          models (`POST /v1/nexus/grow/scan`) and grows one by depth as a job (`POST /v1/nexus/jobs/grow`). A third
//          verifies signed `.nxu` updates against the model (`POST /v1/nexus/updates/verify`) and combines three
//          peers' updates from an inbox folder (`POST /v1/nexus/jobs/aggregate`), then installs the result.
// Inputs: the built binary, a free loopback port, files in a fresh temp folder (never the user's key or limits).
// Security controls exercised: management token on every route (CWE-306), unconfirmed jobs refused (UNX-SR-24),
//          a relative or traversing data path refused (CWE-22), the adapter verified before install (CWE-345),
//          junk and linked updates refused or left out (CWE-345, CWE-59), the norm cap bounded (CWE-20).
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
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// One HTTP/1.1 request; returns (status, body).
fn http(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> Option<(u16, String)> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(120))).ok()?;
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    let status = out.split_whitespace().nth(1)?.parse().ok()?;
    let body = out
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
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
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("desktop_routes_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("models")).unwrap();
    let src = d.join("s.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    compile_gguf(
        &src,
        &d.join("models").join("toy.nexus"),
        &CompileOptions {
            policy: QuantPolicy::F16,
            group_size: 32,
            verify_digest: false,
        },
    )
    .unwrap();
    let rows: String = (0..8)
        .map(|i| format!("{{\"prompt\":\"say {i}\",\"answer\":\"ok {i}\"}}\n"))
        .collect();
    std::fs::write(d.join("data.jsonl"), &rows).unwrap();
    std::fs::write(d.join("eval.jsonl"), &rows).unwrap();
    d
}

fn wait_job(port: u16, id: &str) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        let (_, b) = http(
            port,
            "GET",
            &format!("/v1/nexus/jobs/{id}"),
            Some(TOKEN),
            "",
        )
        .unwrap();
        let v = json(&b);
        let st = v["state"]
            .as_str()
            .or_else(|| v["job"]["state"].as_str())
            .unwrap_or("")
            .to_string();
        if matches!(st.as_str(), "completed" | "failed" | "cancelled") {
            return v;
        }
        assert!(Instant::now() < deadline, "job did not finish: {b}");
        std::thread::sleep(Duration::from_millis(300));
    }
}

fn start(d: &Path, port: u16) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .args([
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--models-dir",
        ])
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
        let (st, _) = http(
            port,
            "POST",
            "/v1/nexus/jobs/lora-train",
            None,
            &body(true, &data),
        )
        .unwrap();
        assert!(st == 401 || st == 403, "status {st}");
        // A relative data path is refused (CWE-22).
        let (st, b) = http(
            port,
            "POST",
            "/v1/nexus/jobs/lora-train",
            Some(TOKEN),
            &body(true, "../data.jsonl"),
        )
        .unwrap();
        assert_eq!(st, 422, "{b}");
        // Unconfirmed: refused (UNX-SR-24).
        let (st, b) = http(
            port,
            "POST",
            "/v1/nexus/jobs/lora-train",
            Some(TOKEN),
            &body(false, &data),
        )
        .unwrap();
        assert_eq!(st, 422, "{b}");
        // SECURITY: out-of-range DP, and a DP clip without the noise that turns DP on, are refused (CWE-20, CWE-693).
        for extra in [
            serde_json::json!({"dp_noise": 50.0}),
            serde_json::json!({"dp_clip": 1.0}),
        ] {
            let mut v = json(&body(true, &data));
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let (st, b) = http(
                port,
                "POST",
                "/v1/nexus/jobs/lora-train",
                Some(TOKEN),
                &v.to_string(),
            )
            .unwrap();
            assert_eq!(st, 422, "{extra}: {b}");
        }

        let (st, b) = http(
            port,
            "POST",
            "/v1/nexus/jobs/lora-train",
            Some(TOKEN),
            &body(true, &data),
        )
        .unwrap();
        assert_eq!(st, 202, "{b}");
        let id = json(&b)["job"]["id"].as_str().unwrap().to_string();
        let done = wait_job(port, &id);
        let (_, res) = http(
            port,
            "GET",
            &format!("/v1/nexus/jobs/{id}/result"),
            Some(TOKEN),
            "",
        )
        .unwrap();
        assert!(
            done.to_string().contains("completed"),
            "job: {done} result: {res}"
        );
        let res = json(&res);
        assert_eq!(res["op"], "lora-train", "{res}");
        assert!(
            res["report"]["update_id"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "{res}"
        );

        let (st, b) = http(
            port,
            "POST",
            "/v1/nexus/updates/inspect",
            Some(TOKEN),
            &serde_json::json!({"job_id": id}).to_string(),
        )
        .unwrap();
        assert_eq!(st, 200, "{b}");
        assert_eq!(json(&b)["update_id"], res["report"]["update_id"]);

        let (st, b) = http(
            port,
            "POST",
            "/v1/nexus/adapters",
            Some(TOKEN),
            &serde_json::json!({"model": "toy", "job_id": id}).to_string(),
        )
        .unwrap();
        assert_eq!(st, 200, "{b}");
        let (_, b) = http(port, "GET", "/v1/nexus/adapters", Some(TOKEN), "").unwrap();
        assert!(
            b.contains(res["report"]["update_id"].as_str().unwrap()),
            "{b}"
        );

        // Chat still answers with the adapter installed.
        let chat = serde_json::json!({"model": "toy", "messages": [{"role": "user", "content": "say 1"}], "stream": false, "options": {"num_predict": 3}});
        let (st, b) = http(port, "POST", "/api/chat", None, &chat.to_string()).unwrap();
        assert_eq!(st, 200, "{b}");

        let (st, _) = http(
            port,
            "POST",
            "/v1/nexus/adapters",
            Some(TOKEN),
            &serde_json::json!({"model": "toy"}).to_string(),
        )
        .unwrap();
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
        let body = |confirmed: bool| {
            serde_json::json!({"plan": plan, "output_name": "toy-deeper", "max_output_gib": 1, "confirmed": confirmed}).to_string()
        };
        let (st, b) = http(
            port,
            "POST",
            "/v1/nexus/jobs/grow",
            Some(TOKEN),
            &body(false),
        )
        .unwrap();
        assert_eq!(st, 422, "unconfirmed: {b}");
        let (st, b) = http(
            port,
            "POST",
            "/v1/nexus/jobs/grow",
            Some(TOKEN),
            &body(true),
        )
        .unwrap();
        assert_eq!(st, 202, "{b}");
        let id = json(&b)["job"]["id"].as_str().unwrap().to_string();
        let done = wait_job(port, &id);
        let (_, res) = http(
            port,
            "GET",
            &format!("/v1/nexus/jobs/{id}/result"),
            Some(TOKEN),
            "",
        )
        .unwrap();
        assert!(
            done.to_string().contains("completed"),
            "job: {done} result: {res}"
        );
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

/// Signs a small LoRA update for `model` with the key of `peer` (a fresh key per peer, so the Sybil rule of the
/// aggregator counts each once). The target is the model's first allowed 2-D projection.
fn peer_update(d: &Path, model: &Path, peer: u64) -> Vec<u8> {
    use nexus_runtime::lora_overlay::{file_sha256, NexusBase};
    use nexus_runtime::native_io::{encode, Dt};
    use nexus_runtime::nxu::{self, BaseView};
    let file = nexus_ollama::NexusFile::open(model).unwrap();
    let base = NexusBase::new(&file, file_sha256(model).unwrap());
    let t = file
        .manifest()
        .tensors
        .iter()
        .find(|t| t.shape.len() == 2 && nxu::is_allowed_target(&t.name))
        .expect("an allowed target")
        .clone();
    let (out, inp, r) = (t.shape[0], t.shape[1], 2usize);
    let stem = t
        .name
        .strip_suffix(".weight")
        .unwrap_or(&t.name)
        .to_string();
    // A shared direction plus a little per-peer noise, small enough for the 5 % norm cap.
    let val = |i: usize, salt: u64| {
        (((i as u64 * 2654435761 + salt) % 1000) as f32 / 1000.0 - 0.5) * 2e-3
    };
    let a: Vec<f32> = (0..r * inp)
        .map(|i| val(i, 7) + val(i, peer) * 0.05)
        .collect();
    let b: Vec<f32> = (0..out * r)
        .map(|i| val(i, 11) + val(i, peer + 50) * 0.05)
        .collect();
    let key = nexus_runtime::media_signing::SigningKey::load_or_create_at(
        &d.join(format!("peer{peer}.pk8")),
    )
    .unwrap();
    let req = nxu::SignRequest {
        base: nxu::BaseRef {
            sha256: base.sha256().to_string(),
            arch: base.arch_id().to_string(),
            params: base.param_count(),
        },
        alpha_milli: (r as u64) * 1000,
        parent: None,
        stats: nxu::Stats {
            rows: 10,
            steps: 5,
            dp_epsilon_milli: None,
            clip_norm_milli: 0,
        },
        issued_at: nxu::unix_now(),
        lifetime_s: 86_400,
    };
    let tensors = vec![
        nxu::AdapterTensor {
            name: format!("{stem}.lora_A.weight"),
            dtype: Dt::F32,
            shape: vec![r, inp],
            data: encode(Dt::F32, &a),
        },
        nxu::AdapterTensor {
            name: format!("{stem}.lora_B.weight"),
            dtype: Dt::F32,
            shape: vec![out, r],
            data: encode(Dt::F32, &b),
        },
    ];
    let bytes = nxu::build_update(&key, &tensors, &req).unwrap();
    nxu::verify(&bytes, &base, &nxu::VerifyPolicy::at(nxu::unix_now())).unwrap();
    bytes
}

/// `update aggregate` on the command line takes the same `.nexus` base the updates were trained for, and its output
/// passes `update verify --require-pq` against that base. Another family name, and a file that is no model, are refused.
#[test]
fn update_aggregate_on_the_command_line_accepts_a_nexus_base() {
    use nexus_runtime::lora_overlay::{file_sha256, NexusBase};
    let d = setup("agg_cli");
    let inbox = d.join("inbox");
    std::fs::create_dir_all(&inbox).unwrap();
    let model = d.join("models").join("toy.nexus");
    for p in 1..=3 {
        std::fs::write(
            inbox.join(format!("peer{p}.nxu")),
            peer_update(&d, &model, p),
        )
        .unwrap();
    }
    let arch = {
        let file = nexus_ollama::NexusFile::open(&model).unwrap();
        let base = NexusBase::new(&file, file_sha256(&model).unwrap());
        base.arch_id().to_string()
    };
    let aggregate = |base: &Path, arch: &str, out: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
            .args(["update", "aggregate", "--rank", "2", "--arch", arch])
            .arg("--inbox")
            .arg(&inbox)
            .arg("--base")
            .arg(base)
            .arg("--out")
            .arg(d.join(out))
            .env("NEXUS_UPDATE_KEY", d.join("keys").join("ed25519.pk8"))
            .env("NEXUS_GROWTH_MIN_FREE_GIB", "0")
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).to_string(),
        )
    };
    let (ok, js) = aggregate(&model, &arch, "round.nxu");
    assert!(ok, "{js}");
    let rep = json(&js);
    assert_eq!(rep["counted"], 3, "{rep}");
    assert_eq!(rep["update"]["manifest"]["v"], 2, "{rep}");
    let verified = Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .args(["update", "verify", "--require-pq", "--arch", &arch])
        .arg(d.join("round.nxu"))
        .arg("--base")
        .arg(&model)
        .output()
        .unwrap();
    assert!(verified.status.success());
    // SECURITY: fail closed on another family and on a base that is not a readable model (CWE-345).
    assert!(!aggregate(&model, "another-family", "x.nxu").0);
    let junk = d.join("junk.nexus");
    std::fs::write(&junk, b"not a model").unwrap();
    assert!(!aggregate(&junk, &arch, "y.nxu").0);
    assert!(!d.join("x.nxu").exists() && !d.join("y.nxu").exists());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn updates_verify_against_a_model_and_an_aggregate_job_combines_them() {
    let d = setup("agg");
    let inbox = d.join("inbox");
    std::fs::create_dir_all(&inbox).unwrap();
    let model = d.join("models").join("toy.nexus");
    for p in 1..=3 {
        std::fs::write(
            inbox.join(format!("peer{p}.nxu")),
            peer_update(&d, &model, p),
        )
        .unwrap();
    }
    std::fs::write(inbox.join("junk.nxu"), b"not an update").unwrap();
    std::fs::write(inbox.join("notes.txt"), b"ignored").unwrap();
    std::os::unix::fs::symlink(inbox.join("peer1.nxu"), inbox.join("link.nxu")).unwrap();
    let port = free_port();
    let mut child = start(&d, port);
    let result = std::panic::catch_unwind(|| {
        let deadline = Instant::now() + Duration::from_secs(30);
        while http(port, "GET", "/health", None, "").is_none() {
            assert!(Instant::now() < deadline, "no /health");
            std::thread::sleep(Duration::from_millis(100));
        }
        let peer1 = inbox.join("peer1.nxu").to_string_lossy().to_string();
        // Verify against the model: the full verifier, nothing installed.
        let v = serde_json::json!({"model": "toy", "path": peer1}).to_string();
        let (st, _) = http(port, "POST", "/v1/nexus/updates/verify", None, &v).unwrap();
        assert!(st == 401 || st == 403, "status {st}");
        let (st, b) = http(port, "POST", "/v1/nexus/updates/verify", Some(TOKEN), &v).unwrap();
        assert_eq!(st, 200, "{b}");
        assert!(
            json(&b)["update"]["update_id"]
                .as_str()
                .is_some_and(|s| s.len() == 64),
            "{b}"
        );
        let junk = serde_json::json!({"model": "toy", "path": inbox.join("junk.nxu")}).to_string();
        let (st, b) = http(port, "POST", "/v1/nexus/updates/verify", Some(TOKEN), &junk).unwrap();
        assert_eq!(st, 422, "{b}");
        // SECURITY: the norm cap cannot be lifted above 1 (CWE-20); unknown keys refused (CWE-915).
        let loose =
            serde_json::json!({"model": "toy", "path": peer1, "max_rel_norm": 5.0}).to_string();
        assert_eq!(
            http(
                port,
                "POST",
                "/v1/nexus/updates/verify",
                Some(TOKEN),
                &loose
            )
            .unwrap()
            .0,
            422
        );
        let extra =
            serde_json::json!({"model": "toy", "path": peer1, "base": "/etc/passwd"}).to_string();
        assert_eq!(
            http(
                port,
                "POST",
                "/v1/nexus/updates/verify",
                Some(TOKEN),
                &extra
            )
            .unwrap()
            .0,
            422
        );

        let body = |confirmed: bool, inbox: &str| {
            serde_json::json!({"model": "toy", "inbox": inbox, "rank": 2, "output_name": "toy-combined", "confirmed": confirmed}).to_string()
        };
        let ib = inbox.to_string_lossy().to_string();
        let (st, _) = http(
            port,
            "POST",
            "/v1/nexus/jobs/aggregate",
            None,
            &body(true, &ib),
        )
        .unwrap();
        assert!(st == 401 || st == 403, "status {st}");
        let (st, b) = http(
            port,
            "POST",
            "/v1/nexus/jobs/aggregate",
            Some(TOKEN),
            &body(true, "inbox"),
        )
        .unwrap();
        assert_eq!(st, 422, "relative inbox: {b}");
        let (st, b) = http(
            port,
            "POST",
            "/v1/nexus/jobs/aggregate",
            Some(TOKEN),
            &body(false, &ib),
        )
        .unwrap();
        assert_eq!(st, 422, "unconfirmed: {b}");
        let (st, b) = http(
            port,
            "POST",
            "/v1/nexus/jobs/aggregate",
            Some(TOKEN),
            &body(true, &ib),
        )
        .unwrap();
        assert_eq!(st, 202, "{b}");
        let started = json(&b);
        assert_eq!(started["skipped"], serde_json::json!(["link.nxu"]), "{b}");
        let id = started["job"]["id"].as_str().unwrap().to_string();
        let done = wait_job(port, &id);
        let (_, res) = http(
            port,
            "GET",
            &format!("/v1/nexus/jobs/{id}/result"),
            Some(TOKEN),
            "",
        )
        .unwrap();
        assert!(
            done.to_string().contains("completed"),
            "job: {done} result: {res}"
        );
        let res = json(&res);
        assert_eq!(res["op"], "aggregate", "{res}");
        assert_eq!(res["report"]["counted"], 3, "{res}");
        // SECURITY: a runtime job signs with both keys (Ed25519 and ML-DSA-65), like the command line.
        assert_eq!(res["report"]["update"]["manifest"]["v"], 2, "{res}");
        assert!(res["report"]["update"]["pq_key_id"].is_string(), "{res}");
        assert_eq!(
            res["report"]["refused_files"][0]["file"], "junk.nxu",
            "{res}"
        );
        // The combined update installs like a trained one (verified again on install).
        let (st, b) = http(
            port,
            "POST",
            "/v1/nexus/adapters",
            Some(TOKEN),
            &serde_json::json!({"model": "toy", "job_id": id}).to_string(),
        )
        .unwrap();
        assert_eq!(st, 200, "{b}");
    });
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}
