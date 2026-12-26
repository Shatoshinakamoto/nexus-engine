// =============================================================================
// File: crates/nexus-runtime/tests/passive_server.rs
// Purpose: End-to-end test of the passive training loop inside the runtime
//          server (roadmap NT-03b). Starts `nexus-runtime serve` with a
//          temporary policy (one enabled native MLP, 1 idle minute, mains
//          power not required), growth limits, key and a 5 s tick, then waits
//          for the loop to keep a generation on its own. Also checks the
//          routes: GET views carry no file paths; POST needs the management
//          token and can only toggle a listed model.
// Inputs:  The built binary, a free loopback port, files in a fresh temp
//          folder (never the user's own policy, limits or key).
// Security controls exercised: NIST AC-3 / CWE-306 (management token),
//          CWE-200 (no paths in the GET view), deny by default.
// Runtime: about 70-90 s (the idle gate needs one quiet minute).
// =============================================================================
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nexus_runtime::native_io::{encode, write_streaming, Dt, PlannedTensor};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn http(port: u16, method: &str, path: &str, token: Option<&str>, body: &str) -> Option<String> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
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
    Some(out)
}

fn fixture(d: &Path) -> (String, String) {
    let (h, dim, c) = (8usize, 4usize, 2usize);
    let base = d.join("base.safetensors");
    let t = [
        (
            "fc1.weight",
            vec![h, dim],
            (0..h * dim)
                .map(|i| ((i * 7 % 11) as f32 - 5.0) * 0.4)
                .collect::<Vec<f32>>(),
        ),
        ("fc1.bias", vec![h], vec![0.0; h]),
        (
            "fc2.weight",
            vec![c, h],
            (0..c * h)
                .map(|i| ((i * 3 % 5) as f32 - 2.0) * 0.6)
                .collect(),
        ),
        ("fc2.bias", vec![c], vec![0.0; c]),
    ];
    let plan: Vec<PlannedTensor> = t
        .iter()
        .map(|(n, s, _)| PlannedTensor {
            name: n.to_string(),
            dtype: Dt::F32,
            shape: s.clone(),
        })
        .collect();
    write_streaming(&base, &[], &plan, 1 << 20, |i, _| {
        Ok(encode(Dt::F32, &t[i].2))
    })
    .unwrap();
    let ds = d.join("data.jsonl");
    let mut f = std::fs::File::create(&ds).unwrap();
    let mut x: u64 = 12345;
    for _ in 0..400 {
        let mut row = [0f32; 4];
        for v in row.iter_mut() {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *v = ((x >> 33) as f32 / (1u64 << 31) as f32) * 2.0 - 1.0;
        }
        writeln!(
            f,
            "{{\"x\":[{},{},{},{}],\"y\":{}}}",
            row[0],
            row[1],
            row[2],
            row[3],
            u8::from(row[0] > row[1])
        )
        .unwrap();
    }
    (base.display().to_string(), ds.display().to_string())
}

#[test]
fn the_server_loop_trains_an_enabled_model_when_idle_and_routes_are_guarded() {
    let d = std::env::temp_dir().join(format!("nexus_passive_server_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("models")).unwrap();
    let (base, ds) = fixture(&d);
    std::fs::write(d.join("growth-limits.json"), "{\"min_free_disk_bytes\": 0}").unwrap();
    let policy = serde_json::json!({
        "idle_minutes": 1, "require_ac_power": false,
        "models": [
            {"id": "toy", "enabled": true, "kind": "mlp_lora", "base": base, "dataset": ds,
             "rank": 4, "alpha": 4.0, "epochs": 2, "lr": 0.001, "batch": 16},
            {"id": "spare", "enabled": false, "kind": "mlp_lora", "base": base, "dataset": ds}
        ]
    });
    std::fs::write(d.join("passive-training.json"), policy.to_string()).unwrap();
    let port = free_port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .args([
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--models-dir",
        ])
        .arg(d.join("models"))
        .env("NEXUS_PASSIVE_TRAINING", d.join("passive-training.json"))
        .env("NEXUS_GROWTH_LIMITS", d.join("growth-limits.json"))
        .env("NEXUS_UPDATE_KEY", d.join("keys").join("ed25519.pk8"))
        .env("NEXUS_PASSIVE_TICK_SECONDS", "5")
        .env("NEXUS_MANAGEMENT_TOKEN", "test-token-123")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let result = std::panic::catch_unwind(|| {
        let deadline = Instant::now() + Duration::from_secs(30);
        while http(port, "GET", "/health", None, "").is_none() {
            assert!(Instant::now() < deadline, "no /health");
            std::thread::sleep(Duration::from_millis(100));
        }
        let view = http(port, "GET", "/v1/nexus/training/passive", None, "").unwrap();
        assert!(
            view.contains("\"loop_enabled\":true") && view.contains("\"id\":\"toy\""),
            "{view}"
        );
        assert!(
            !view.contains("base.safetensors") && !view.contains("data.jsonl"),
            "no paths in the view: {view}"
        );
        // The view says why a model does not train now.
        assert!(
            view.contains("\"waiting_for\":\"not_idle\"")
                && view.contains("\"waiting_for\":\"model_disabled\""),
            "{view}"
        );
        // POST needs the management token.
        let r = http(
            port,
            "POST",
            "/v1/nexus/training/passive",
            None,
            "{\"id\":\"spare\",\"enabled\":false}",
        )
        .unwrap();
        assert!(r.starts_with("HTTP/1.1 401"), "{r}");
        // Unknown keys and unlisted models are refused.
        let r = http(
            port,
            "POST",
            "/v1/nexus/training/passive",
            Some("test-token-123"),
            "{\"id\":\"spare\",\"enabled\":false,\"base\":\"/etc/passwd\"}",
        )
        .unwrap();
        assert!(r.starts_with("HTTP/1.1 4"), "{r}");
        let r = http(
            port,
            "POST",
            "/v1/nexus/training/passive",
            Some("test-token-123"),
            "{\"id\":\"ghost\",\"enabled\":true}",
        )
        .unwrap();
        assert!(r.starts_with("HTTP/1.1 404"), "{r}");
        let r = http(
            port,
            "POST",
            "/v1/nexus/training/passive",
            Some("test-token-123"),
            "{\"id\":\"spare\",\"enabled\":false}",
        )
        .unwrap();
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        // Wait (quietly: reading the training routes does not count as activity)
        // for the loop to keep a generation after one idle minute.
        let deadline = Instant::now() + Duration::from_secs(150);
        loop {
            let runs = http(port, "GET", "/v1/nexus/training/runs", None, "").unwrap_or_default();
            if runs.contains("\"outcome\":\"kept\"") {
                assert!(runs.contains("\"model\":\"toy\""), "{runs}");
                break;
            }
            assert!(!runs.contains("\"outcome\":\"refused\""), "{runs}");
            assert!(
                Instant::now() < deadline,
                "the loop kept nothing in time: {runs}"
            );
            std::thread::sleep(Duration::from_secs(2));
        }
        assert!(d
            .join("passive-training")
            .join("toy")
            .join("gen-0001.nxu")
            .exists());
        assert!(
            !d.join("passive-training")
                .join("spare")
                .join("gen-0001.nxu")
                .exists(),
            "disabled model never trains"
        );
    });
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}
