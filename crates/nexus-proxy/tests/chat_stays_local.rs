// =============================================================================
// File: crates/nexus-proxy/tests/chat_stays_local.rs
// Purpose: privacy regression test for the real `nexus-proxy` program: a chat for the local model reaches that model and
//          nothing else, also when proxy variables are set and when the model's server answers with a redirect. The
//          published v0.1.0-alpha.4 sent the whole chat to both (found 2026-12-22, docs/SECURITY-LOG.md).
// Inputs:  HTTP listeners on 127.0.0.1 that stand in for Ollama, the proxy and the redirect target and record every byte.
// Security: CWE-200, CWE-601, CWE-918, NIST SC-7. The proxy variables are set for the child program only. Nothing leaves
//          the machine. Test-only code, never shipped (NIST SP 800-218 PW.8).
// Dependencies: the standard library only.
// =============================================================================

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MARKER: &str = "MARKER-7731-PRIVATE";

/// Stops the program when the test ends, also after a failed assertion.
struct Running(Child, std::path::PathBuf);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// True when `seen` holds a request head and as many body bytes as its Content-Length says.
fn complete(seen: &[u8]) -> bool {
    let text = String::from_utf8_lossy(seen);
    let Some((head, _)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    let length = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    seen.len() >= head.len() + 4 + length
}

/// Reads one whole request (or answer) with a time limit.
fn read_message(s: &mut TcpStream) -> String {
    let _ = s.set_read_timeout(Some(Duration::from_secs(20)));
    let (mut seen, mut buf) = (Vec::new(), [0u8; 4096]);
    while !complete(&seen) {
        match s.read(&mut buf) {
            Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&seen).into_owned()
}

/// A recording listener. `reply` maps a request to a complete HTTP answer.
fn listener(reply: impl Fn(&str) -> String + Send + 'static) -> (u16, Arc<Mutex<String>>) {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let got = Arc::new(Mutex::new(String::new()));
    let log = Arc::clone(&got);
    std::thread::spawn(move || {
        for mut s in socket.incoming().flatten() {
            let request = read_message(&mut s);
            log.lock().unwrap().push_str(&request);
            let _ = s.write_all(reply(&request).as_bytes());
        }
    });
    (port, got)
}

/// Ollama's answers for the routes the proxy asks: the model list and one chat reply.
fn ollama(_request: &str) -> String {
    let body = r#"{"model":"m","models":[{"name":"m","model":"m"}],"message":{"role":"assistant","content":"hello"},"done":true}"#;
    format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len())
}

/// Starts the real program in front of `model`, with `proxy` in every proxy variable, and sends one chat.
/// Returns the program's answer.
fn chat(tag: &str, model: u16, proxy: Option<u16>) -> String {
    let dir = std::env::temp_dir().join(format!("nexus-chat-local-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // A free port, given back just before the program takes it.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nexus-proxy"));
    cmd.current_dir(&dir)
        .args(["--port", &port.to_string()])
        .args(["--ollama-url", &format!("http://localhost:{model}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for name in ["http_proxy", "https_proxy", "all_proxy", "no_proxy"] {
        for name in [name.to_string(), name.to_uppercase()] {
            cmd.env_remove(&name);
            if let (Some(p), false) = (proxy, name.eq_ignore_ascii_case("no_proxy")) {
                cmd.env(&name, format!("http://127.0.0.1:{p}"));
            }
        }
    }
    let _running = Running(cmd.spawn().unwrap(), dir);
    let started = Instant::now();
    let mut s = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => break s,
            Err(_) if started.elapsed() < Duration::from_secs(30) => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(e) => panic!("nexus-proxy did not start: {e}"),
        }
    };
    let body = format!(
        r#"{{"model":"m","stream":false,"messages":[{{"role":"user","content":"{MARKER}"}}]}}"#
    );
    write!(s, "POST /api/chat HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).unwrap();
    read_message(&mut s)
}

/// With every proxy variable set, the local model gets the chat and the proxy gets nothing at all.
#[test]
fn a_proxy_setting_never_receives_the_chat() {
    let (model, model_got) = listener(ollama);
    let (proxy, proxy_got) = listener(ollama);
    let answer = chat("proxy", model, Some(proxy));
    assert!(answer.contains("hello"), "{answer}");
    assert!(model_got.lock().unwrap().contains(MARKER));
    assert_eq!(
        *proxy_got.lock().unwrap(),
        "",
        "the proxy received something"
    );
}

/// A redirect from the model's server is not followed: its target gets nothing.
#[test]
fn a_redirect_never_receives_the_chat() {
    let (away, away_got) = listener(ollama);
    let (model, model_got) = listener(move |r| {
        if r.starts_with("POST") {
            format!("HTTP/1.1 307 Temporary Redirect\r\nlocation: http://127.0.0.1:{away}/api/chat\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
        } else {
            ollama(r)
        }
    });
    let answer = chat("redirect", model, None);
    // An error that says what happened, without the address that the model's server named.
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    assert!(answer.contains("307"), "{answer}");
    assert!(!answer.contains(&format!(":{away}")), "{answer}");
    assert!(!answer.contains("hello"), "{answer}");
    assert!(model_got.lock().unwrap().contains(MARKER));
    assert_eq!(
        *away_got.lock().unwrap(),
        "",
        "the target received something"
    );
}
