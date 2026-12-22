//! `nexus-runtime telemetry tail`: a terminal view of the shared fourth mode telemetry bus.
//!
//! Purpose: the CLI twin of the desktop "Live telemetry" panel (Runtime area). It polls
//! `GET /v1/nexus/telemetry/recent?topics=..&after=N` on a running `nexus-runtime serve` and prints one line per
//! delivered event (topic, id, kind, value, coalesced count), plus a warning line when it fell behind the bus ring
//! and events were lost (the same "lagged" signal the SSE stream gives).
//!
//! Inputs / trust boundaries:
//! - `--url` (operator input): parsed and checked here. Plain `http` is accepted only for loopback hosts
//!   (127.0.0.1, ::1, localhost); any other host needs `https` (NIST SC-8, CWE-319). Credentials inside the URL are
//!   refused (CWE-522), so the token never lands in shell history through the URL.
//! - `--topics` (operator input): allow-listed by `telemetry_bus::parse_filter` (`[a-z0-9_.:-]{1,64}`, at most 32)
//!   before any request is made (CWE-20).
//! - The management token comes only from the `NEXUS_MANAGEMENT_TOKEN` environment variable, never from a flag,
//!   so it does not show up in the process list (CWE-214). It is sent as `Authorization: Bearer` and never printed.
//! - The server's JSON page (untrusted): decoded into fixed types; topic / id strings are re-checked with
//!   `valid_name` before printing so a hostile server cannot inject terminal escape sequences (CWE-150).
//!
//! Dependencies: reqwest (workspace pin, rustls only) and tokio, both already used by this crate.

use crate::telemetry_bus::{
    parse_filter, valid_name, TelemetryEvent, TelemetryKind, TelemetryStats,
};
use serde::Deserialize;
use std::time::Duration;

/// Smallest and largest poll interval (milliseconds) the CLI accepts.
pub const MIN_INTERVAL_MS: u64 = 100;
pub const MAX_INTERVAL_MS: u64 = 60_000;
/// Largest response body read from the server (a full page of 500 events is well under 200 KiB).
pub const MAX_BODY_BYTES: usize = 1 << 20;

/// One `/recent` page as the server sends it.
#[derive(Debug, Clone, Deserialize)]
pub struct RecentPage {
    pub events: Vec<TelemetryEvent>,
    pub stats: TelemetryStatsWire,
    pub last_seq: u64,
    pub ring_cap: u64,
    #[serde(default)]
    pub oldest_seq: u64,
}

/// Bus counters as sent on the wire (`TelemetryStats` itself is serialize-only).
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
pub struct TelemetryStatsWire {
    pub published: u64,
    pub delivered: u64,
    pub coalesced: u64,
    pub dropped_invalid: u64,
}

impl From<TelemetryStats> for TelemetryStatsWire {
    fn from(s: TelemetryStats) -> Self {
        Self {
            published: s.published,
            delivered: s.delivered,
            coalesced: s.coalesced,
            dropped_invalid: s.dropped_invalid,
        }
    }
}

/// Builds the `/recent` URL.
///
/// * `base` - server base URL such as `http://127.0.0.1:8080`.
/// * `topics` - comma-separated filter, empty for all topics.
/// * `after` - only events with a larger sequence number.
///
/// Errors: a malformed URL, credentials in the URL, plain http to a non-loopback host, or a bad topic filter.
///
/// Security: SC-8 (no clear-text token to remote hosts), CWE-20 (filter allow-list), CWE-522 (no URL credentials).
pub fn recent_url(base: &str, topics: &str, after: u64) -> Result<reqwest::Url, String> {
    recent_url_for(TailSource::Runtime, base, topics, after)
}

/// Which bus to read. The path is fixed per source (never operator text), so `--source` cannot
/// point the token at another route (CWE-20).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TailSource {
    /// The runtime's shared bus: `nexus-runtime serve`, `/v1/nexus/telemetry/recent`.
    #[default]
    Runtime,
    /// The SQLite-NX database bus (fourth mode Domain VII, CAP-1286..1293): `nexus-proxy` with
    /// NEXUS_SQLITE_NX=1, `/v1/nexus/db/telemetry/recent` (same page shape).
    Db,
}

impl TailSource {
    /// Path of the source's `/recent` route.
    pub fn path(self) -> &'static str {
        match self {
            TailSource::Runtime => "/v1/nexus/telemetry/recent",
            TailSource::Db => "/v1/nexus/db/telemetry/recent",
        }
    }

    /// Default base URL: the runtime on 11436, the proxy on 11435.
    pub fn default_url(self) -> &'static str {
        match self {
            TailSource::Runtime => "http://127.0.0.1:11436",
            TailSource::Db => "http://127.0.0.1:11435",
        }
    }

    /// Parses `runtime` or `db`.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "runtime" => Ok(TailSource::Runtime),
            "db" => Ok(TailSource::Db),
            _ => Err("--source must be runtime or db".into()),
        }
    }
}

/// [`recent_url`] for a chosen source; same checks.
pub fn recent_url_for(
    source: TailSource,
    base: &str,
    topics: &str,
    after: u64,
) -> Result<reqwest::Url, String> {
    let mut u = reqwest::Url::parse(base.trim()).map_err(|_| "invalid --url".to_string())?;
    if !u.username().is_empty() || u.password().is_some() {
        // SECURITY: credentials in URLs leak into history and logs (CWE-522); the token comes from the environment.
        return Err("credentials in --url are refused; set NEXUS_MANAGEMENT_TOKEN instead".into());
    }
    let host = u
        .host_str()
        .unwrap_or("")
        .trim_matches(['[', ']'])
        .to_string();
    let loopback = host == "127.0.0.1" || host == "::1" || host == "localhost";
    match u.scheme() {
        "https" => {}
        // SECURITY: the bearer token must not cross a network in clear text (NIST SC-8, CWE-319).
        "http" if loopback => {}
        "http" => {
            return Err(
                "plain http is only allowed to 127.0.0.1, ::1 or localhost; use https".into(),
            )
        }
        _ => return Err("--url must be http(s)".into()),
    }
    let filter = parse_filter(Some(topics)).map_err(|m| m.to_string())?;
    u.set_path(source.path());
    u.set_fragment(None);
    {
        let mut q = u.query_pairs_mut();
        q.clear();
        if !filter.is_empty() {
            q.append_pair("topics", &filter.join(","));
        }
        q.append_pair("after", &after.to_string());
    }
    Ok(u)
}

/// One printable line for an event.
///
/// Security: topic and id are printed only when they pass the bus allow-list; anything else is replaced with `?`
/// so a hostile server cannot write control characters to the terminal (CWE-150). Numbers are printed by Rust's
/// float formatter (no format-string input).
pub fn format_event(e: &TelemetryEvent) -> String {
    let topic = if valid_name(&e.topic) {
        e.topic.as_str()
    } else {
        "?"
    };
    let id = if valid_name(&e.id) {
        e.id.as_str()
    } else {
        "?"
    };
    let kind = match e.kind {
        TelemetryKind::Progress => "progress",
        TelemetryKind::Coverage => "coverage",
        TelemetryKind::Epistemic => "epistemic",
    };
    let value = match e.total {
        Some(t) => format!("{} / {}", e.value, t),
        None => format!("{}", e.value),
    };
    let mut line = format!("{:>8} {} {} {} {}", e.seq, topic, id, kind, value);
    if e.done {
        line.push_str(" done");
    }
    if e.coalesced > 0 {
        line.push_str(&format!(" (+{} coalesced)", e.coalesced));
    }
    line
}

/// Number of events lost between `after` and this page because the bus ring wrapped (0 when none were lost).
pub fn lost_events(after: u64, page: &RecentPage) -> u64 {
    if after == 0 || page.oldest_seq <= after + 1 {
        0
    } else {
        page.oldest_seq - after - 1
    }
}

/// Fetches one page.
///
/// Security: the token goes only in the Authorization header (never the URL); the body is read with a size cap
/// (CWE-400); server error bodies are not echoed, only the status code (CWE-209).
pub async fn fetch_page(
    client: &reqwest::Client,
    url: reqwest::Url,
    token: Option<&str>,
) -> Result<RecentPage, String> {
    let mut req = client.get(url);
    if let Some(t) = token {
        req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let resp = req
        .send()
        .await
        .map_err(|_| "the runtime could not be reached".to_string())?;
    let status = resp.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(format!(
            "refused ({status}); set NEXUS_MANAGEMENT_TOKEN to the runtime's management token"
        ));
    }
    if !status.is_success() {
        return Err(format!("the runtime answered {status}"));
    }
    let mut body = Vec::new();
    let mut resp = resp;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| "the response was cut off".to_string())?
    {
        if body.len() + chunk.len() > MAX_BODY_BYTES {
            return Err("the response is larger than 1 MiB".into());
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| "the response is not a telemetry page".to_string())
}

/// Options of `telemetry tail`.
#[derive(Debug, Clone)]
pub struct TailOptions {
    pub url: String,
    pub topics: String,
    pub interval_ms: u64,
    /// Stop after this many polls (None = until interrupted).
    pub polls: Option<u64>,
    /// Print the bus counters after each page that had events.
    pub stats: bool,
}

/// Runs the tail loop, writing lines to `out`. Returns the number of events printed.
///
/// Security: polling interval is clamped (no busy loop against the server, CWE-400); the first page starts at the
/// newest events in the ring, later pages continue from the last sequence number seen.
pub async fn tail(
    opts: &TailOptions,
    token: Option<&str>,
    out: &mut dyn std::io::Write,
) -> Result<u64, String> {
    tail_from(TailSource::Runtime, opts, token, out).await
}

/// [`tail`] reading the chosen source's bus.
pub async fn tail_from(
    source: TailSource,
    opts: &TailOptions,
    token: Option<&str>,
    out: &mut dyn std::io::Write,
) -> Result<u64, String> {
    let interval = Duration::from_millis(opts.interval_ms.clamp(MIN_INTERVAL_MS, MAX_INTERVAL_MS));
    // Validate everything before the first request.
    let first = recent_url_for(source, &opts.url, &opts.topics, 0)?;
    // SECURITY: a runtime on this computer is never asked through a proxy, which would see the bearer token (CWE-200).
    let client = nexus_tls::local::client_for(&first, |b| {
        b.timeout(Duration::from_secs(10))
            // SECURITY: no redirects, so the bearer token is never forwarded to another host (CWE-601).
            .redirect(reqwest::redirect::Policy::none())
    })
    .map_err(|_| "HTTP client could not start".to_string())?;
    let mut after = 0u64;
    let mut printed = 0u64;
    let mut n = 0u64;
    loop {
        let page = fetch_page(
            &client,
            recent_url_for(source, &opts.url, &opts.topics, after)?,
            token,
        )
        .await?;
        let lost = lost_events(after, &page);
        if lost > 0 {
            let _ = writeln!(
                out,
                "lagged: {lost} events left the ring before they were read"
            );
        }
        for e in page.events.iter().filter(|e| e.seq > after) {
            let _ = writeln!(out, "{}", format_event(e));
            printed += 1;
        }
        if opts.stats && !page.events.is_empty() {
            let s = page.stats;
            let _ = writeln!(
                out,
                "stats: published {} delivered {} coalesced {} dropped {}",
                s.published, s.delivered, s.coalesced, s.dropped_invalid
            );
        }
        let _ = out.flush();
        after = after.max(page.last_seq);
        n += 1;
        if opts.polls.is_some_and(|p| n >= p) {
            return Ok(printed);
        }
        tokio::time::sleep(interval).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_rules() {
        let u = recent_url("http://127.0.0.1:8080", "mesh.acl,mesh.noise", 7).unwrap();
        assert_eq!(
            u.as_str(),
            "http://127.0.0.1:8080/v1/nexus/telemetry/recent?topics=mesh.acl%2Cmesh.noise&after=7"
        );
        assert!(recent_url("http://10.0.0.5:8080", "", 0).is_err());
        assert!(recent_url("https://node.example:8443", "", 0).is_ok());
        assert!(recent_url("http://u:p@127.0.0.1:1", "", 0).is_err());
        assert!(recent_url("ftp://127.0.0.1", "", 0).is_err());
        assert!(recent_url("http://127.0.0.1:1", "Bad Topic", 0).is_err());
    }

    #[test]
    fn format_refuses_control_characters() {
        let e = TelemetryEvent {
            seq: 3,
            at_unix_ms: 0,
            topic: "mesh.acl\u{1b}[2J".into(),
            id: "peer-a".into(),
            kind: TelemetryKind::Epistemic,
            value: 1.0,
            total: Some(1.0),
            done: true,
            coalesced: 2,
        };
        let l = format_event(&e);
        assert!(!l.contains('\u{1b}'));
        assert!(l.contains(" ? peer-a epistemic 1 / 1 done (+2 coalesced)"));
    }
}
