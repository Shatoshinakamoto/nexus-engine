// =============================================================================
// File: crates/nexus-runtime/tests/swarm_routes.rs
// Purpose: End-to-end test of the peer swarm settings, consent and kill switch
//          (roadmap SWM-5) through the real `nexus-runtime serve` binary and the
//          `nexus-runtime swarm` CLI, and the swarm manager running inside `serve`
//          (SWM-9): it starts only after consent, joins the swarm of a GGUF model
//          in the models folder, checks fetch requests and stops on the kill switch.
// Inputs:  The built binary, a free loopback port, a swarm.json in a fresh temp
//          folder (NEXUS_SWARM_SETTINGS), never the user's own settings.
// Security controls exercised:
//   - Deny by default: the swarm reports "off" with no settings file (CISA
//     Secure by Design; NIST CM-7).
//   - Management token on every change (NIST AC-3, CWE-306).
//   - Turning on needs the current consent version (NIST AC-8 style notice).
//   - Unknown keys are refused (CWE-20, ASVS V5.1).
//   - The kill switch turns the swarm off and saves it off (fail safe, SC-24).
//   - No settings path or key material in the HTTP views (CWE-200).
// Runtime: a few seconds.
// =============================================================================
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const TOKEN: &str = "swarm-test-token-1";

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Minimal HTTP/1.1 client: returns the whole response (status line + body).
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

fn status_code(resp: &str) -> u16 {
    resp.split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

/// Run the CLI with the given settings file; returns (success, stdout+stderr).
fn cli(settings: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_nexus-runtime"))
        .arg("swarm")
        .arg("--settings")
        .arg(settings)
        .args(args)
        .output()
        .unwrap();
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

#[test]
fn swarm_routes_are_off_by_default_need_consent_and_token_and_kill() {
    let d = std::env::temp_dir().join(format!("nexus_swarm_routes_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("models")).unwrap();
    let settings = d.join("swarm.json");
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
        .env("NEXUS_SWARM_SETTINGS", &settings)
        .env("NEXUS_GROWTH_LIMITS", d.join("growth-limits.json"))
        .env("NEXUS_PASSIVE_TRAINING", d.join("passive-training.json"))
        .env("NEXUS_MANAGEMENT_TOKEN", TOKEN)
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
        // Deny by default: no file means off, and nothing is networked.
        let st = http(port, "GET", "/v1/nexus/swarm/status", None, "").unwrap();
        assert!(st.contains("\"state\":\"off\""), "{st}");
        assert!(st.contains("\"networking\":\"not running\""), "{st}");
        let get = http(port, "GET", "/v1/nexus/swarm/settings", None, "").unwrap();
        assert!(
            get.contains("\"enabled\":false") && get.contains("\"consent\""),
            "{get}"
        );
        assert!(get.contains("\"seed\":false"), "upload starts off: {get}");
        // SECURITY: the view never names a local path (CWE-200).
        assert!(!get.contains(d.to_str().unwrap()), "no paths: {get}");

        // SWM-10: the peer list needs the management token (CWE-200) and is empty while the swarm is off.
        let r = http(port, "GET", "/v1/nexus/swarm/peers", None, "").unwrap();
        assert_eq!(status_code(&r), 401, "{r}");
        let r = http(port, "GET", "/v1/nexus/swarm/peers", Some(TOKEN), "").unwrap();
        assert_eq!(status_code(&r), 200, "{r}");
        assert!(
            r.contains("\"running\":false") && r.contains("\"peers\":[]"),
            "{r}"
        );

        // SECURITY: changes need the management token (CWE-306).
        let r = http(
            port,
            "POST",
            "/v1/nexus/swarm/settings",
            None,
            "{\"seed\":false}",
        )
        .unwrap();
        assert_eq!(status_code(&r), 401, "{r}");
        let r = http(port, "POST", "/v1/nexus/swarm/kill", Some("wrong"), "").unwrap();
        assert_eq!(status_code(&r), 401, "{r}");

        // Turning on without consent is refused and leaves it off.
        let r = http(
            port,
            "POST",
            "/v1/nexus/swarm/settings",
            Some(TOKEN),
            "{\"enabled\":true}",
        )
        .unwrap();
        assert_eq!(status_code(&r), 422, "{r}");
        // A stale consent version is refused.
        let r = http(
            port,
            "POST",
            "/v1/nexus/swarm/settings",
            Some(TOKEN),
            "{\"enabled\":true,\"accept_consent\":0}",
        )
        .unwrap();
        assert_eq!(status_code(&r), 422, "{r}");
        // Unknown keys are refused (no silent widening, e.g. trusted_peers over HTTP).
        let r = http(
            port,
            "POST",
            "/v1/nexus/swarm/settings",
            Some(TOKEN),
            "{\"trusted_peers\":[\"x\"]}",
        )
        .unwrap();
        assert!(matches!(status_code(&r), 400 | 422), "{r}");
        let st = http(port, "GET", "/v1/nexus/swarm/status", None, "").unwrap();
        assert!(st.contains("\"state\":\"off\""), "{st}");

        // With consent it turns on, and the "all peers" switch is accepted.
        let r = http(
            port,
            "POST",
            "/v1/nexus/swarm/settings",
            Some(TOKEN),
            "{\"enabled\":true,\"accept_consent\":1,\"inference_enabled\":true,\"inference_peers\":\"all\"}",
        )
        .unwrap();
        assert_eq!(status_code(&r), 200, "{r}");
        let st = http(port, "GET", "/v1/nexus/swarm/status", None, "").unwrap();
        assert!(st.contains("\"state\":\"on\""), "{st}");
        let saved = std::fs::read_to_string(&settings).unwrap();
        assert!(
            saved.contains("\"enabled\": true") || saved.contains("\"enabled\":true"),
            "{saved}"
        );

        // The kill switch: state killed, and the file is saved off.
        let r = http(port, "POST", "/v1/nexus/swarm/kill", Some(TOKEN), "").unwrap();
        assert_eq!(status_code(&r), 200, "{r}");
        assert!(r.contains("\"state\":\"killed\""), "{r}");
        let st = http(port, "GET", "/v1/nexus/swarm/status", None, "").unwrap();
        assert!(st.contains("\"state\":\"killed\""), "{st}");
        let saved = std::fs::read_to_string(&settings).unwrap();
        assert!(
            saved.contains("\"enabled\": false") || saved.contains("\"enabled\":false"),
            "{saved}"
        );
    });
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

#[test]
fn swarm_cli_needs_accept_and_creates_identity_with_tight_permissions() {
    let d = std::env::temp_dir().join(format!("nexus_swarm_cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let settings = d.join("swarm.json");

    let (ok, out) = cli(&settings, &["status"]);
    assert!(ok && out.contains("\"state\": \"off\""), "{out}");
    // Turning on without --accept fails and writes nothing that is on.
    let (ok, out) = cli(&settings, &["enable"]);
    assert!(!ok, "enable without --accept must fail: {out}");
    let (ok, out) = cli(&settings, &["consent"]);
    assert!(
        ok && out.contains("\"version\": 1") && out.contains("kill switch"),
        "{out}"
    );
    let (ok, out) = cli(&settings, &["enable", "--accept"]);
    assert!(ok, "{out}");
    let (_, out) = cli(&settings, &["status"]);
    assert!(out.contains("\"state\": \"on\""), "{out}");
    // Bad values are refused.
    let (ok, _) = cli(&settings, &["set", "max_upload_kbps", "not-a-number"]);
    assert!(!ok);
    let (ok, _) = cli(&settings, &["trust", "add", "zz-not-hex"]);
    assert!(!ok);
    // Identity: created once, same id on the second call, file 0600.
    let (ok, id1) = cli(&settings, &["identity"]);
    assert!(ok, "{id1}");
    let (ok, id2) = cli(&settings, &["identity"]);
    assert!(ok && id1 == id2, "{id1} vs {id2}");
    {
        use std::os::unix::fs::PermissionsExt;
        let key = d.join("swarm").join("identity.pk8");
        let mode = std::fs::metadata(&key).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "key mode {mode:o}");
    }
    // Kill: off, and saved off.
    let (ok, out) = cli(&settings, &["kill"]);
    assert!(ok, "{out}");
    let saved = std::fs::read_to_string(&settings).unwrap();
    assert!(
        saved.contains("\"enabled\": false") || saved.contains("\"enabled\":false"),
        "{saved}"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// A tiny valid GGUF v3 file: one metadata key and three F32 tensors.
fn tiny_gguf(path: &Path) {
    fn put_str(b: &mut Vec<u8>, s: &str) {
        b.extend_from_slice(&(s.len() as u64).to_le_bytes());
        b.extend_from_slice(s.as_bytes());
    }
    let tensors = [
        ("token_embd.weight", 64u64),
        ("blk.0.attn_q.weight", 128),
        ("output.weight", 64),
    ];
    let mut b = Vec::new();
    b.extend_from_slice(b"GGUF");
    b.extend_from_slice(&3u32.to_le_bytes());
    b.extend_from_slice(&(tensors.len() as u64).to_le_bytes());
    b.extend_from_slice(&1u64.to_le_bytes());
    put_str(&mut b, "general.architecture");
    b.extend_from_slice(&8u32.to_le_bytes());
    put_str(&mut b, "llama");
    let mut off = 0u64;
    for (name, rows) in tensors {
        put_str(&mut b, name);
        b.extend_from_slice(&2u32.to_le_bytes());
        b.extend_from_slice(&32u64.to_le_bytes());
        b.extend_from_slice(&rows.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&off.to_le_bytes());
        off += 32 * rows * 4;
    }
    b.resize(b.len().div_ceil(32) * 32, 0);
    b.extend((0..off).map(|i| (i * 7 % 251) as u8));
    std::fs::write(path, b).unwrap();
}

/// Poll the status route until `pred` holds (or fail after 30 s).
fn wait_status(port: u16, what: &str, pred: impl Fn(&str) -> bool) -> String {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let st = http(port, "GET", "/v1/nexus/swarm/status", None, "").unwrap_or_default();
        if pred(&st) {
            return st;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: {st}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn swarm_manager_runs_inside_serve_after_consent_and_stops_on_kill() {
    let d = std::env::temp_dir().join(format!("nexus_swarm_node_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("models")).unwrap();
    let settings = d.join("swarm.json");
    // Consent given in the file; no STUN servers and no LAN (nothing leaves the host in this test).
    let s = nexus_swarm::settings::SwarmSettings {
        enabled: true,
        consent_version: nexus_swarm::settings::CONSENT_VERSION,
        lan_listen: false,
        seed: true,
        stun_servers: Vec::new(),
        ..Default::default()
    };
    nexus_swarm::settings::save(&settings, &s).unwrap();
    let model = d.join("models").join("tiny.gguf");
    tiny_gguf(&model);
    let swarm = hex::encode(
        nexus_runtime::swarm_node::gguf_manifest(&model)
            .unwrap()
            .0
            .swarm_id(),
    );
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
        .env("NEXUS_SWARM_SETTINGS", &settings)
        .env("NEXUS_GROWTH_LIMITS", d.join("growth-limits.json"))
        .env("NEXUS_PASSIVE_TRAINING", d.join("passive-training.json"))
        .env("NEXUS_MANAGEMENT_TOKEN", TOKEN)
        .env_remove("NEXUS_SWARM_NETWORK")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let result = std::panic::catch_unwind(|| {
        // The manager starts on its own and joins the model's swarm.
        let st = wait_status(port, "the model's swarm", |st| {
            st.contains("\"networking\":\"running\"") && st.contains(&swarm)
        });
        assert!(st.contains("\"state\":\"on\""), "{st}");
        assert!(!st.contains(d.to_str().unwrap()), "no paths: {st}");
        // SECURITY: turning the upload off leaves the model's swarm at once, without a restart of the server. Shared
        // compute alone also needs the swarm, so it joins again, and so does turning the upload on again.
        let post = |body: &str| {
            let r = http(port, "POST", "/v1/nexus/swarm/settings", Some(TOKEN), body).unwrap();
            assert_eq!(status_code(&r), 200, "{r}");
        };
        let left =
            |st: &str| st.contains("\"networking\":\"running\"") && st.contains("\"swarms\":[]");
        post("{\"seed\":false}");
        wait_status(port, "leaving after seed off", left);
        post("{\"inference_enabled\":true}");
        wait_status(port, "joining to compute", |st| st.contains(&swarm));
        post("{\"inference_enabled\":false}");
        wait_status(port, "leaving after compute off", left);
        post("{\"seed\":true}");
        wait_status(port, "joining after seed on", |st| st.contains(&swarm));
        // Fetch requests: token required, bad shapes refused.
        let body = format!(
            "{{\"swarm\":\"{}\",\"names\":[\"copy.gguf\"]}}",
            "ab".repeat(32)
        );
        let r = http(port, "POST", "/v1/nexus/swarm/fetch", None, &body).unwrap();
        assert_eq!(status_code(&r), 401, "{r}");
        for bad in [
            "{\"swarm\":\"zz\",\"names\":[\"a.gguf\"]}".to_string(),
            format!(
                "{{\"swarm\":\"{}\",\"names\":[\"../a.gguf\"]}}",
                "ab".repeat(32)
            ),
            format!(
                "{{\"swarm\":\"{}\",\"names\":[\"a.gguf\"],\"dest\":\"/tmp\"}}",
                "ab".repeat(32)
            ),
        ] {
            let r = http(port, "POST", "/v1/nexus/swarm/fetch", Some(TOKEN), &bad).unwrap();
            assert!(matches!(status_code(&r), 400 | 422), "{bad}: {r}");
        }
        // A swarm nobody offers: accepted, then reported as "no peers"; nothing is written.
        let r = http(port, "POST", "/v1/nexus/swarm/fetch", Some(TOKEN), &body).unwrap();
        assert_eq!(status_code(&r), 202, "{r}");
        wait_status(port, "the fetch result", |st| {
            st.contains("swarm-fetch-failed: swarm-no-peers")
        });
        assert!(!d.join("models").join("copy.gguf").exists());
        // Deleting the model leaves its swarm (checked on the next rescan, forced here by a settings change).
        std::fs::remove_file(&model).unwrap();
        let r = http(
            port,
            "POST",
            "/v1/nexus/swarm/settings",
            Some(TOKEN),
            "{\"seed\":true}",
        )
        .unwrap();
        assert_eq!(status_code(&r), 200, "{r}");
        wait_status(port, "leaving the swarm", |st| st.contains("\"swarms\":[]"));
        // Kill: the manager stops, and fetch is refused.
        let r = http(port, "POST", "/v1/nexus/swarm/kill", Some(TOKEN), "").unwrap();
        assert_eq!(status_code(&r), 200, "{r}");
        let st = http(port, "GET", "/v1/nexus/swarm/status", None, "").unwrap();
        assert!(
            st.contains("\"networking\":\"not running\"") && st.contains("\"state\":\"killed\""),
            "{st}"
        );
        let r = http(port, "POST", "/v1/nexus/swarm/fetch", Some(TOKEN), &body).unwrap();
        assert_eq!(status_code(&r), 409, "{r}");
    });
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}
