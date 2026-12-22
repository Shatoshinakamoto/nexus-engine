// =============================================================================
// File: crates/nexus-tls/tests/local_only/body.rs
// Purpose: The tests of the shared local-only client (crates/nexus-tls/src/local.rs), run in both workspaces that
//          compile it. The including file names the library as `lib`.
// Inputs:  HTTP listeners on 127.0.0.1 that stand in for a model, a proxy and a redirect target, and record every byte.
// Security: CWE-200, CWE-350, CWE-601, CWE-918, NIST SC-7. The proxy variables are set only in a child process (this test
//          program, started again), so other tests are not affected. Nothing leaves the machine. Test-only code.
// Dependencies: tokio (already used) to run the requests; the standard library.
// =============================================================================

use super::lib::{client_for, LocalClient, RoutedClient};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MARKER: &str = "MARKER-7731-PRIVATE";
/// Set in the child process: the URL to post to.
const CHILD: &str = "NEXUS_LOCAL_ONLY_CHILD";

/// Starts a loopback listener that records one request per connection and answers `answer`.
fn listener(answer: String) -> (u16, Arc<Mutex<String>>) {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let got = Arc::new(Mutex::new(String::new()));
    let log = Arc::clone(&got);
    std::thread::spawn(move || {
        for mut s in socket.incoming().flatten() {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let mut buf = [0u8; 4096];
            // The marker is the end of every body this test sends.
            loop {
                match s.read(&mut buf) {
                    Ok(n) if n > 0 => {
                        let mut l = log.lock().unwrap();
                        l.push_str(&String::from_utf8_lossy(&buf[..n]));
                        if l.ends_with(MARKER) {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            let _ = s.write_all(answer.as_bytes());
        }
    });
    (port, got)
}

fn answer(status: &str, extra: &str) -> String {
    format!("HTTP/1.1 {status}\r\n{extra}content-length: 0\r\nconnection: close\r\n\r\n")
}

fn block<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

/// Posts the marker to `url` with each kind of client and returns the statuses.
fn post_with_every_client(url: &str) -> Vec<u16> {
    block(async {
        let u = reqwest::Url::parse(url).unwrap();
        // A caller that asks for redirects does not get them for a local address.
        let follow = |b: reqwest::ClientBuilder| b.redirect(reqwest::redirect::Policy::limited(5));
        let all = [
            LocalClient::new(follow).unwrap().post(url).unwrap(),
            RoutedClient::new(follow).unwrap().post(url),
            client_for(&u, follow).unwrap().post(u.clone()),
        ];
        let mut out = Vec::new();
        for r in all {
            out.push(r.body(MARKER).send().await.unwrap().status().as_u16());
        }
        out
    })
}

/// The child half of the proxy test; does nothing in a normal run.
#[test]
fn child_posts_with_proxy_variables() {
    let Ok(url) = std::env::var(CHILD) else {
        return;
    };
    assert_eq!(post_with_every_client(&url), [200, 200, 200]);
    // The control: the routed client still uses the proxy for the internet, so the variables were really in force.
    let status = block(async {
        let c = RoutedClient::new(|b| b).unwrap();
        c.get("http://internet.invalid/control").send().await
    });
    assert_eq!(status.unwrap().status().as_u16(), 200);
}

/// With every proxy variable set, all three clients reach the local server and the proxy sees only the internet request.
#[test]
fn a_proxy_setting_never_receives_local_text() {
    for host in ["127.0.0.1", "localhost"] {
        let (model, model_got) = listener(answer("200 OK", ""));
        let (proxy, proxy_got) = listener(answer("200 OK", ""));
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        // `body::` or not: the filter matches the end of the test's path.
        cmd.args(["child_posts_with_proxy_variables", "--nocapture"])
            .env(CHILD, format!("http://{host}:{model}/v1/chat"));
        for name in ["http_proxy", "https_proxy", "all_proxy"] {
            for name in [name.to_string(), name.to_uppercase()] {
                cmd.env(name, format!("http://127.0.0.1:{proxy}"));
            }
        }
        // Nothing may exempt loopback addresses; and a CGI marker would switch HTTP_PROXY off.
        for name in ["no_proxy", "NO_PROXY", "REQUEST_METHOD"] {
            cmd.env_remove(name);
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(model_got.lock().unwrap().matches(MARKER).count(), 3);
        let seen = proxy_got.lock().unwrap();
        assert!(!seen.contains(MARKER), "local text reached the proxy");
        assert!(seen.contains("http://internet.invalid/control"), "{seen}");
    }
}

/// A redirect from a local server is handed back, whatever the caller asked for; the target gets nothing.
#[test]
fn a_redirect_never_receives_local_text() {
    for status in [
        "302 Found",
        "307 Temporary Redirect",
        "308 Permanent Redirect",
    ] {
        let (away, away_got) = listener(answer("200 OK", ""));
        let (model, _) = listener(answer(
            status,
            &format!("location: http://127.0.0.1:{away}/away\r\n"),
        ));
        let code: u16 = status[..3].parse().unwrap();
        let got = post_with_every_client(&format!("http://127.0.0.1:{model}/v1/chat"));
        assert_eq!(got, [code; 3]);
        assert_eq!(*away_got.lock().unwrap(), "", "{status}");
    }
}
