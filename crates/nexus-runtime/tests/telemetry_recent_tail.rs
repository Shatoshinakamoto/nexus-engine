//! Tests for `GET /v1/nexus/telemetry/recent` (the polling page the desktop Live telemetry panel and
//! `nexus-runtime telemetry tail` read) and for the tail loop itself, against a real in-process server.
//!
//! Security checks covered: the route needs the management token (401 without it, NIST AC-3), a bad topic filter or
//! a negative `after` gets a fixed 400 (CWE-20, CWE-209), the filter only passes requested topics, the cursor only
//! returns newer events, a page is capped at RECENT_MAX (CWE-400), and the tail client refuses plain http to a
//! non-loopback host before sending anything (NIST SC-8).

use nexus_runtime::server::{build_router, RuntimeAppState};
use nexus_runtime::telemetry_bus::{publish, TelemetryKind, RECENT_MAX};
use nexus_runtime::telemetry_tail::{tail, TailOptions};
use serde_json::Value;

const TOKEN: &str = "telemetry-recent-test";

#[test]
fn recent_route_and_tail() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = std::env::temp_dir().join(format!("nexus_tel_recent_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mut st = RuntimeAppState::new(&dir, Some(256));
        st.management_token = Some(TOKEN.into());
        let app = build_router(std::sync::Arc::new(st));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = nexus_tls::http_client();
        let url = format!("{base}/v1/nexus/telemetry/recent");

        // Token required; bad filter and bad cursor refused with a fixed message.
        assert_eq!(
            client.get(&url).send().await.unwrap().status().as_u16(),
            401
        );
        let bad = client
            .get(&url)
            .query(&[("topics", "Bad Topic")])
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status().as_u16(), 400);
        let neg = client
            .get(&url)
            .query(&[("after", "-1")])
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(neg.status().as_u16(), 400);
        assert_eq!(neg.text().await.unwrap(), "invalid query");

        // Publish on two topics; the filter passes only the requested one, oldest first.
        let a = format!("unit-recent-a-{}", std::process::id());
        let b = format!("unit-recent-b-{}", std::process::id());
        for i in 0..3 {
            assert!(publish(
                &a,
                &format!("job{i}"),
                TelemetryKind::Progress,
                i as f64,
                Some(3.0),
                true
            ));
            assert!(publish(
                &b,
                &format!("job{i}"),
                TelemetryKind::Coverage,
                i as f64,
                None,
                true
            ));
        }
        let page: Value = client
            .get(&url)
            .query(&[("topics", a.as_str())])
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ev = page["events"].as_array().unwrap();
        assert_eq!(ev.len(), 3);
        assert!(ev.iter().all(|e| e["topic"] == a.as_str()));
        assert!(ev
            .windows(2)
            .all(|w| w[0]["seq"].as_u64() < w[1]["seq"].as_u64()));
        assert_eq!(page["ring_cap"], 4096);
        assert!(page["stats"]["delivered"].as_u64().unwrap() >= 6);
        let last = page["last_seq"].as_u64().unwrap();
        assert!(last >= ev[2]["seq"].as_u64().unwrap());

        // The cursor returns only newer events.
        let mid = ev[0]["seq"].as_u64().unwrap();
        let page2: Value = client
            .get(&url)
            .query(&[("topics", a.as_str()), ("after", &mid.to_string())])
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(page2["events"].as_array().unwrap().len(), 2);

        // A page holds at most RECENT_MAX events, the newest ones.
        let c = format!("unit-recent-c-{}", std::process::id());
        for i in 0..(RECENT_MAX + 20) {
            assert!(publish(
                &c,
                &format!("j{i}"),
                TelemetryKind::Progress,
                i as f64,
                None,
                true
            ));
        }
        let big: Value = client
            .get(&url)
            .query(&[("topics", c.as_str())])
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let big_ev = big["events"].as_array().unwrap();
        assert_eq!(big_ev.len(), RECENT_MAX);
        assert_eq!(
            big_ev.last().unwrap()["id"],
            format!("j{}", RECENT_MAX + 19)
        );

        // The tail loop prints the filtered events with the token, and fails closed without it.
        let opts = TailOptions {
            url: base.clone(),
            topics: a.clone(),
            interval_ms: 100,
            polls: Some(1),
            stats: true,
        };
        let mut out = Vec::new();
        let n = tail(&opts, Some(TOKEN), &mut out).await.unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(n, 3, "{text}");
        assert!(
            text.contains(&format!("{a} job2 progress 2 / 3 done")),
            "{text}"
        );
        assert!(text.contains("stats: published"));
        let err = tail(&opts, None, &mut Vec::new()).await.unwrap_err();
        assert!(err.contains("NEXUS_MANAGEMENT_TOKEN"), "{err}");
        let remote = TailOptions {
            url: "http://192.0.2.10:11436".into(),
            ..opts.clone()
        };
        assert!(tail(&remote, Some(TOKEN), &mut Vec::new())
            .await
            .unwrap_err()
            .contains("https"));

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    });
}
