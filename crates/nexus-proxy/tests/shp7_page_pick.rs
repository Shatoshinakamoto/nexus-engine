//! SHP-7: `nexus-browse --pick-pipe` against a local test site, with real headless Chromium.
//!
//! Purpose: a point and an area give the right element, its text and a cut-out; form contents and tokens stay out;
//!     a page's script cannot send anything; only a page of this computer offers a result; wrong commands do nothing.
//! Trust boundaries: the site is served on loopback and named `localhost` through an exact private exception; the
//!     other name (`shop.test`) points at a loopback address too and is refused because it is not on the list.
//! Security references: CWE-20, CWE-200, CWE-918, NIST AC-6.
//! Security notes: SECURITY-WARNING: Chromium's sandbox is off only when the tests run as root (a throw-away cloud
//!     container). INSECURE — DEV ONLY, never the default.
#![cfg(unix)]

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};

const PAGE: &str = r#"<!doctype html><title>Orders</title><style>body{margin:0}</style>
<h1 id="top" style="height:100px;margin:0">Orders</h1>
<ul style="margin:0;padding:0;list-style:none"><li style="height:50px">First</li><li style="height:50px" onclick="1"><b>Second</b> row</li></ul>
<form style="height:100px" action="/send" method="post"><input type="hidden" name="csrf" value="CSRF-VALUE"><input name="mail" value="me@home.test"><textarea>my words</textarea></form>
<script nonce="NONCE-VALUE">fetch('/send', {method: 'POST', body: 'x'}).catch(() => {})</script>
<script type="application/nexus-result+json">{"summary": "2 orders chosen", "data": {"ids": [1, 2]}}</script>
<div style="height:3000px"></div><p id="end">The end</p>"#;

/// Serves [`PAGE`] everywhere; gives the port and the methods and paths that arrived.
fn site() -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(vec![]));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let log = Arc::clone(&log);
            std::thread::spawn(move || {
                let mut c = c;
                let mut buf = [0u8; 4096];
                let n = c.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let line = head.lines().next().unwrap_or("").to_string();
                log.lock().unwrap().push(line);
                let _ = write!(
                    c,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PAGE}",
                    PAGE.len()
                );
            });
        }
    });
    (port, seen)
}

struct Pick {
    child: Child,
    to: Option<ChildStdin>,
    from: BufReader<ChildStdout>,
}

impl Pick {
    fn start(port: u16) -> Self {
        let chromium = std::env::var("NEXUS_TEST_CHROMIUM")
            .unwrap_or_else(|_| "/opt/pw-browsers/chromium_headless_shell-1243/chrome-headless-shell-linux64/chrome-headless-shell".into());
        let mut c = Command::new(env!("CARGO_BIN_EXE_nexus-browse"));
        c.args(["--pick-pipe", "--allow=localhost", "--allow-http"])
            .arg(format!("--private=localhost=127.0.0.1:{port}"))
            .arg(format!("--start=http://localhost:{port}/"))
            .arg(format!("--chromium={chromium}"));
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            c.arg("--insecure-no-sandbox");
        }
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let to = child.stdin.take();
        let from = BufReader::new(child.stdout.take().unwrap());
        Self { child, to, from }
    }

    fn read(&mut self) -> Value {
        let mut l = String::new();
        self.from.read_line(&mut l).unwrap();
        serde_json::from_str(&l).unwrap_or_else(|_| panic!("not an answer: {l}"))
    }

    fn ask(&mut self, c: Value) -> Value {
        writeln!(self.to.as_mut().unwrap(), "{c}").unwrap();
        self.read()
    }
}

#[test]
fn a_person_points_and_gets_the_element_without_secrets() {
    let (port, seen) = site();
    let mut p = Pick::start(port);
    let v = p.read();
    assert_eq!(
        (&v["type"], &v["title"]),
        (&json!("view"), &json!("Orders")),
        "{v}"
    );
    assert!(v["image"].as_str().unwrap().starts_with("/9j/"), "a JPEG");
    assert_eq!(
        v["result"],
        json!({"summary": "2 orders chosen", "data": {"ids": [1, 2]}})
    );

    // A point inside <b>: the element itself, with a selector that finds it again.
    let b = p.ask(json!({"op": "point", "n": 1, "x": 5, "y": 160}));
    assert_eq!((&b["n"], &b["text"]), (&json!(1), &json!("Second")), "{b}");
    assert_eq!(b["selector"], "html > body > ul > li:nth-of-type(2) > b");
    assert!(b["crop"].as_str().unwrap().starts_with("iVBOR"), "a PNG");
    // An area over both rows: the list that holds them.
    let ul = p.ask(json!({"op": "region", "n": 2, "x": 0, "y": 105, "w": 60, "h": 90}));
    assert_eq!(
        (&ul["tag"], &ul["text"]),
        (&json!("ul"), &json!("First Second row")),
        "{ul}"
    );

    // SECURITY: what stands in fields, hidden values, scripts and nonces does not leave the page (CWE-200).
    let all = p.ask(json!({"op": "region", "n": 3, "x": 0, "y": 0, "w": 1200, "h": 290}));
    let html = all["html"].as_str().unwrap();
    assert!(html.contains("csrf") && html.contains("First"), "{html}");
    for word in ["CSRF-VALUE", "me@home", "my words", "NONCE", "fetch("] {
        assert!(!all.to_string().contains(word), "{word} in {all}");
    }

    // Scrolling shows the end of the page; coordinates are those of the picture.
    let end = p.ask(json!({"op": "scroll", "n": 4, "dy": 20000}));
    assert!(
        end["scrollY"].as_u64().unwrap() > 2000,
        "{}",
        end["scrollY"]
    );
    let last = p.ask(json!({"op": "point", "n": 5, "x": 10, "y": 775}));
    assert_eq!(last["selector"], "#end", "{last}");
    assert!(last["crop"].as_str().unwrap().len() > 100);

    // SECURITY: nothing outside the picture, no unknown command, no other site (CWE-20, CWE-918).
    for (c, code) in [
        (json!({"op": "point", "n": 6, "x": 5000, "y": 1}), "nothing"),
        (json!({"op": "click", "n": 7, "x": 1, "y": 1}), "nothing"),
        (
            json!({"op": "open", "n": 8, "url": format!("http://shop.test:{port}/")}),
            "refused",
        ),
        (
            json!({"op": "open", "n": 9, "url": "file:///etc/passwd"}),
            "refused",
        ),
    ] {
        let a = p.ask(c);
        assert_eq!(
            (&a["type"], &a["code"]),
            (&json!("error"), &json!(code)),
            "{a}"
        );
    }
    assert_eq!(p.ask(json!({"op": "view", "n": 10}))["title"], "Orders");

    // The end of the pipe ends the program; the page's own POST never arrived (NIST AC-6).
    drop(p.to.take());
    assert!(p.child.wait().unwrap().success());
    let seen = seen.lock().unwrap();
    assert!(seen.iter().any(|l| l.starts_with("GET / ")));
    assert!(
        seen.iter().all(|l| l.is_empty() || l.starts_with("GET ")),
        "{seen:?}"
    );
}
