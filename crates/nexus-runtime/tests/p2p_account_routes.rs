// =============================================================================
// File: crates/nexus-runtime/tests/p2p_account_routes.rs
// Purpose: Live HTTP test of the account routes (src/p2p_account.rs, NEXUS Desktop P2P-AI Network Account page) against
//          a small fake account service on 127.0.0.1 (the real service needs Go and is P2P-AI's own live test). The
//          test plays the browser: it finds the sign-in URL the runtime returned and calls the runtime's one-shot
//          loopback listener the way the account service's redirect would. Its own file: the control switch is
//          process-wide.
// Security controls exercised: deny by default (NIST AC-3), home URL allow-list with no request made for a refused
//          home (CWE-20, CWE-918), unknown body fields and oversize bodies refused (CWE-915, CWE-400), stray and
//          wrong-state callbacks ignored (CWE-352), tokens never in any answer (CWE-522, CWE-532), control characters
//          stripped from profile text (CWE-117), session id allow-list (CWE-22), one sign-in at a time, cancel closes
//          the attempt (CWE-362), sign-out revokes at the home and forgets, foreign Origin refused (CWE-346).
// Dependencies: tokio, reqwest, serde_json (dev-dependencies already used by the runtime tests).
// =============================================================================

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nexus_runtime::server::{build_router, RuntimeAppState};
use serde_json::{json, Value};

const CODE: &str = "dummy-auth-code-not-a-secret";
const ACCESS: &str = "dummy-access-token-not-a-secret";
const REFRESH: &str = "dummy-refresh-token-not-a-secret";

/// Starts the fake account service; returns its URL and the list of requests it saw ("METHOD /path").
fn fake_home() -> (String, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let log = log.clone();
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                // Read the head, then the body by Content-Length.
                loop {
                    let n = s.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(i) = text.find("\r\n\r\n") {
                        let len = text[..i]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if buf.len() >= i + 4 + len {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                let first = text.lines().next().unwrap_or("").to_string();
                let mut it = first.split(' ');
                let (method, path) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
                log.lock().unwrap().push(format!("{method} {path}"));
                let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
                let authed = text
                    .to_ascii_lowercase()
                    .contains(&format!("authorization: bearer {ACCESS}").to_ascii_lowercase());
                let (status, out) = match (method, path) {
                    ("POST", "/token") if body.contains("grant_type=authorization_code") => {
                        // The code and a PKCE verifier must be there; the verifier is checked only for presence.
                        if body.contains(CODE) && body.contains("code_verifier=") {
                            (
                                200,
                                json!({"access_token": ACCESS, "refresh_token": REFRESH, "account_id": "acct-1", "expires_in": 300}),
                            )
                        } else {
                            (400, json!({"error": "invalid_grant"}))
                        }
                    }
                    ("POST", "/token") => (
                        200,
                        json!({"access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 300}),
                    ),
                    ("GET", "/v1/me") if authed => (
                        200,
                        json!({"id": "acct-1", "email": "owner@example.test", "name": "Owner\u{7}Name", "totp": false, "must_change": false, "passkeys": 0}),
                    ),
                    ("GET", "/v1/me/sessions") if authed => (
                        200,
                        json!({"sessions": [{"id": "s1", "client": "p2p-desktop", "device": "pc", "created": 1, "last_used": 2, "current": true}, {"id": "s2", "client": "p2pai-cli", "device": "laptop\u{1b}[2J", "created": 3, "last_used": 4, "current": false}]}),
                    ),
                    ("DELETE", "/v1/me/sessions/s2") if authed => (200, json!({})),
                    ("POST", "/revoke") => (200, json!({})),
                    _ => (404, json!({"error": "not_found"})),
                };
                let b = out.to_string();
                let _ = write!(s, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len());
            });
        }
    });
    (url, seen)
}

fn q(url: &str, key: &str) -> String {
    reqwest::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.to_string())
        .unwrap()
}

#[tokio::test]
async fn account_sign_in_flow_keeps_tokens_inside_and_refuses_hostile_input() {
    let dir = std::env::temp_dir().join(format!("nexus-p2pacct-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let state = Arc::new(RuntimeAppState::new(&dir, Some(512)));
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!(
        "http://{}/v1/nexus/p2p/control/account",
        listener.local_addr().unwrap()
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client_builder().no_proxy().build().unwrap();
    let (home, seen) = fake_home();

    // SECURITY: deny by default, for reads and writes.
    assert_eq!(c.get(&base).send().await.unwrap().status().as_u16(), 404);
    assert_eq!(
        c.post(format!("{base}/begin"))
            .json(&json!({"home": home}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );
    nexus_runtime::p2p_control::enable();

    let v: Value = c.get(&base).send().await.unwrap().json().await.unwrap();
    assert_eq!(v["signed_in"], false);
    assert_eq!(v["waiting"], false);

    // SECURITY: hostile homes are refused before any listener or request exists (CWE-20, CWE-918).
    for bad in [
        "",
        "http://example.com",
        "https://user:pw@evil.example",
        "ftp://x.example",
        "http://localhost:80",
        "https://h.example/../x",
        "javascript:alert(1)",
        "https://h.example/?a=b",
        "https://h.example/#f",
        "http://169.254.169.254:80/",
    ] {
        let r = c
            .post(format!("{base}/begin"))
            .json(&json!({"home": bad}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 400, "{bad}");
        assert_eq!(r.json::<Value>().await.unwrap()["code"], "invalid", "{bad}");
    }
    let r = c
        .post(format!("{base}/begin"))
        .json(&json!({"home": home, "refresh_token": "x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    assert_eq!(r.json::<Value>().await.unwrap()["code"], "bad_json");
    let r = c
        .post(format!("{base}/begin"))
        .json(&json!({"home": "h".repeat(70 * 1024)}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 413);
    assert!(
        seen.lock().unwrap().is_empty(),
        "no request reaches the home before a valid sign-in callback"
    );

    // Sign-in: the runtime returns the page URL; the person's browser would open it.
    let r = c
        .post(format!("{base}/begin"))
        .json(&json!({"home": home}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let begin: Value = r.json().await.unwrap();
    let url = begin["url"].as_str().unwrap().to_string();
    assert!(url.starts_with(&format!("{home}/authorize?")));
    assert!(url.contains("code_challenge_method=S256"));
    assert_eq!(begin["wait_seconds"], 300);
    let (redirect, st) = (q(&url, "redirect_uri"), q(&url, "state"));
    assert!(redirect.starts_with("http://127.0.0.1:"));
    let v: Value = c.get(&base).send().await.unwrap().json().await.unwrap();
    assert_eq!(v["waiting"], true);
    assert_eq!(v["sign_in_url"], url);

    // A second sign-in while one is waiting is allowed to replace it only through begin/cancel; wrong state and a stray
    // path are ignored and do not end the attempt (CWE-352).
    let r = c
        .get(format!("{redirect}?code={CODE}&state=wrong"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
    let r = c
        .get(format!(
            "{}/other?code={CODE}&state={st}",
            redirect.trim_end_matches("/callback")
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
    assert_eq!(
        c.get(&base)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["waiting"],
        true
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "a wrong callback never reaches the home"
    );

    // The right callback finishes the sign-in.
    let r = c
        .get(format!("{redirect}?code={CODE}&state={st}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let mut text = String::new();
    for _ in 0..50 {
        text = c.get(&base).send().await.unwrap().text().await.unwrap();
        if text.contains("\"signed_in\":true") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["signed_in"], true, "{text}");
    assert_eq!(v["profile"]["email"], "owner@example.test");
    assert_eq!(
        v["profile"]["name"], "OwnerName",
        "control characters are removed"
    );
    assert_eq!(v["waiting"], false);
    assert_eq!(v["host"], home.trim_start_matches("http://"));

    // Already signed in: a second begin is refused.
    let r = c
        .post(format!("{base}/begin"))
        .json(&json!({"home": home}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 409);

    // Sessions, with other devices' text cleaned.
    let r = c.get(format!("{base}/sessions")).send().await.unwrap();
    let st_text = r.text().await.unwrap();
    assert!(!st_text.contains('\u{1b}') && !st_text.contains("\\u001b"));
    let v: Value = serde_json::from_str(&st_text).unwrap();
    assert_eq!(v["sessions"].as_array().unwrap().len(), 2);

    // SECURITY: session ids are allow-listed before they join a path (CWE-22).
    for bad in ["", "../me", "a/b", "s2?x=1", "s2%2f..", &"a".repeat(81)] {
        let r = c
            .post(format!("{base}/sessions/end"))
            .json(&json!({"id": bad}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 400, "{bad}");
    }
    let r = c
        .post(format!("{base}/sessions/end"))
        .json(&json!({"id": "s2"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(seen
        .lock()
        .unwrap()
        .iter()
        .any(|s| s == "DELETE /v1/me/sessions/s2"));
    assert!(
        !seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.contains("..") || s.contains("%2f")),
        "no hostile path reached the home"
    );

    // SECURITY: the home never learns a hostile path, and no answer so far carried a token (checked on every body below).
    // Sign-out takes an empty body only, revokes at the home and forgets the sign-in.
    let r = c
        .post(format!("{base}/sign-out"))
        .json(&json!({"all": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let r = c
        .post(format!("{base}/sign-out"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(seen.lock().unwrap().iter().any(|s| s == "POST /revoke"));
    let v: Value = c.get(&base).send().await.unwrap().json().await.unwrap();
    assert_eq!(v["signed_in"], false);
    assert_eq!(
        c.get(format!("{base}/sessions"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    let r = c
        .post(format!("{base}/sign-out"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);

    // Cancel closes the attempt: nothing is stored when the old redirect is called afterwards (CWE-362).
    let begin: Value = c
        .post(format!("{base}/begin"))
        .json(&json!({"home": home}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let url = begin["url"].as_str().unwrap().to_string();
    let r = c
        .post(format!("{base}/cancel"))
        .json(&json!({"x": 1}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let r = c
        .post(format!("{base}/cancel"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    tokio::time::sleep(Duration::from_millis(600)).await;
    let late = c
        .get(format!(
            "{}?code={CODE}&state={}",
            q(&url, "redirect_uri"),
            q(&url, "state")
        ))
        .send()
        .await;
    assert!(
        late.map(|r| r.status().as_u16() != 200).unwrap_or(true),
        "the listener is closed after cancel"
    );
    let v: Value = c.get(&base).send().await.unwrap().json().await.unwrap();
    assert_eq!(
        (v["signed_in"].clone(), v["waiting"].clone()),
        (json!(false), json!(false))
    );

    // SECURITY: a foreign Origin is refused by the management guard (CWE-346).
    let r = c
        .post(format!("{base}/begin"))
        .header("Origin", "https://attacker.example")
        .json(&json!({"home": home}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);

    // The refresh token and access token were never part of any answer: the full flow above compared bodies as text;
    // this last probe asks every read route once more.
    for p in ["", "/sessions"] {
        let t = c
            .get(format!("{base}{p}"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!t.contains(REFRESH) && !t.contains(ACCESS) && !t.contains(CODE));
    }
    assert!(!text.contains(REFRESH) && !text.contains(ACCESS) && !text.contains(CODE));
    assert!(!st_text.contains(REFRESH) && !st_text.contains(ACCESS));
    let _ = std::fs::remove_dir_all(&dir);
}
