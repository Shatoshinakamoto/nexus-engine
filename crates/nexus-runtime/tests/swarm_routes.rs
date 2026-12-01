// =============================================================================
// File: crates/nexus-runtime/tests/swarm_routes.rs
// Purpose: End-to-end test of the peer swarm settings, consent and kill switch
//          (roadmap SWM-5) through the real `nexus-runtime serve` binary and the
//          `nexus-runtime swarm` CLI.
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
        assert!(st.contains("\"networking\":\"not started\""), "{st}");
        let get = http(port, "GET", "/v1/nexus/swarm/settings", None, "").unwrap();
        assert!(
            get.contains("\"enabled\":false") && get.contains("\"consent\""),
            "{get}"
        );
        // SECURITY: the view never names a local path (CWE-200).
        assert!(!get.contains(d.to_str().unwrap()), "no paths: {get}");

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
