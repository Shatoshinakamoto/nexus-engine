// =============================================================================
// File: crates/nexus-runtime/tests/front_matter_stays_local.rs
// Purpose: privacy regression test for `nexus-docconv FILE --front-matter MODEL` (front_matter.rs): the document's
//          text goes to the loopback model endpoint and to nothing else, also when proxy variables are set and when
//          the endpoint answers with a redirect. Both leaked the whole text before 2026-12-22.
// Inputs:  a small HTML page with a marker text, written to a temporary folder; HTTP listeners on 127.0.0.1 that
//          stand in for the model, the proxy and the redirect target and record every byte they receive.
// Security: CWE-200, CWE-441, CWE-601, CWE-918, NIST SC-7. The real program is started as a child process with its own
//          environment, so the test does not change the environment of other tests. Nothing leaves the machine.
//          Test-only code, never shipped (NIST SP 800-218 PW.8).
// Depends: the standard library only; needs the feature that builds the program.
// Run:     cargo test -p nexus-runtime --features docconv --test front_matter_stays_local
// =============================================================================
#![cfg(all(feature = "docconv", target_os = "linux", target_arch = "x86_64"))]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Text that must reach the model and nobody else.
const MARKER: &str = "MARKER-7731-PRIVATE";

/// A one-purpose HTTP listener on loopback that records what it receives.
struct Listener {
    port: u16,
    got: Arc<Mutex<Vec<u8>>>,
}

impl Listener {
    /// Starts it. Every request gets `answer`, a complete HTTP response.
    fn start(answer: String) -> Self {
        let socket = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = socket.local_addr().expect("address").port();
        let got = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&got);
        // The thread ends with the test process.
        std::thread::spawn(move || {
            for stream in socket.incoming().flatten() {
                let mut stream = stream;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut seen = Vec::new();
                let mut buf = [0u8; 4096];
                // Read until the whole body announced by Content-Length is here, or the peer stops.
                while !complete(&seen) {
                    match stream.read(&mut buf) {
                        Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
                        _ => break,
                    }
                }
                log.lock().expect("log").extend_from_slice(&seen);
                let _ = stream.write_all(answer.as_bytes());
            }
        });
        Self { port, got }
    }

    /// Everything received so far, as text.
    fn received(&self) -> String {
        String::from_utf8_lossy(&self.got.lock().expect("log")).into_owned()
    }
}

/// `true` when `seen` holds a request head and as many body bytes as its Content-Length says.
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

/// A model's answer in the OpenAI shape, as a complete HTTP response.
fn model_answer() -> String {
    let body = r#"{"choices":[{"message":{"content":"{\"title\":\"Quarterly note\"}"}}]}"#;
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Runs the real converter on a page that holds [`MARKER`]. `proxy` is put into every proxy variable, and
/// NO_PROXY is removed so that nothing exempts loopback addresses.
fn convert(tag: &str, endpoint: &str, proxy: Option<u16>) -> Output {
    let dir = std::env::temp_dir().join(format!("nexus-fm-local-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp folder");
    let page = dir.join("note.html");
    std::fs::write(&page, format!("<h1>Quarterly note</h1><p>{MARKER}</p>")).expect("page");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nexus-docconv"));
    cmd.arg(&page)
        .args(["--front-matter", "test-model", "--fm-endpoint", endpoint]);
    for name in ["http_proxy", "https_proxy", "all_proxy", "no_proxy"] {
        for name in [name.to_string(), name.to_uppercase()] {
            cmd.env_remove(&name);
            if let (Some(port), false) = (proxy, name.eq_ignore_ascii_case("no_proxy")) {
                cmd.env(&name, format!("http://127.0.0.1:{port}"));
            }
        }
    }
    let out = cmd.output().expect("run nexus-docconv");
    let _ = std::fs::remove_dir_all(&dir);
    out
}

/// With every proxy variable set, the model gets the text and the proxy gets no connection data at all.
#[test]
fn a_proxy_setting_never_receives_the_document() {
    for host in ["127.0.0.1", "localhost"] {
        let model = Listener::start(model_answer());
        let proxy = Listener::start(model_answer());
        let out = convert(
            host,
            &format!("http://{host}:{}", model.port),
            Some(proxy.port),
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(model.received().contains(MARKER), "the model was asked");
        assert_eq!(proxy.received(), "", "the proxy received something");
    }
}

/// A redirect is not followed, whatever its kind: the target gets nothing and the conversion is refused.
#[test]
fn a_redirect_never_receives_the_document() {
    // 307 and 308 repeat the body at the new address; 302 repeats the request without it.
    for status in [
        "302 Found",
        "307 Temporary Redirect",
        "308 Permanent Redirect",
    ] {
        let target = Listener::start(model_answer());
        let model = Listener::start(format!(
            "HTTP/1.1 {status}\r\nlocation: http://127.0.0.1:{}/v1/chat/completions\r\n\
             content-length: 0\r\nconnection: close\r\n\r\n",
            target.port
        ));
        let out = convert(
            &status[..3],
            &format!("http://127.0.0.1:{}", model.port),
            None,
        );
        assert_eq!(out.status.code(), Some(2), "{status}: refused");
        assert!(!String::from_utf8_lossy(&out.stderr).contains(MARKER));
        assert_eq!(
            target.received(),
            "",
            "{status}: the target received something"
        );
    }
}

/// An address that is not loopback is refused before anything is sent, also through a proxy.
#[test]
fn an_address_that_is_not_local_is_refused() {
    let proxy = Listener::start(model_answer());
    for (i, endpoint) in [
        "http://192.0.2.1:11436",
        "http://localhost.example:11436",
        "http://127.0.0.1@192.0.2.1:11436",
        "http://0.0.0.0:11436",
    ]
    .iter()
    .enumerate()
    {
        let out = convert(&format!("remote{i}"), endpoint, Some(proxy.port));
        assert_eq!(out.status.code(), Some(64), "{endpoint}");
    }
    assert_eq!(proxy.received(), "");
}
