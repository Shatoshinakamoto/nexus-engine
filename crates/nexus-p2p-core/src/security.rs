//! security -- the Security page (redesign R3, V10 isolation checks and V7 refused outgoing requests;
//! docs/restructure/desktop-visibility-and-redesign.md sections 2.1 and 5.4).
//!
//! Purpose: show the volunteer that the stack keeps its promises. Two sources, both already in the setup:
//!
//! * **Isolation check.** The setup's isolation probes (`deploy/volunteer/isolation_probe.py`, the compose services
//!   `probe-*` of profile "probe") run on each internal network and try what must stay unreachable (LAN, router,
//!   host, cloud metadata, internet) and what must work. Setup runs them once after start; the app runs the same
//!   ones again on request with `docker compose --profile probe run --rm -T --no-deps <probe>`. [`probes_for`] picks
//!   the probes this setup has, from `.env`, as setup.sh does; [`parse_probe`] reads the JSON lines they print.
//! * **Outgoing requests.** The egress proxy (profile "web") writes one line per request:
//!   `egress kind=K host=H outcome=O bytes_up=N bytes_down=N ms=N`. [`parse_egress`] reads them from
//!   `docker compose logs --timestamps egress`; refused ones have an outcome of `refused:<code>`.
//!
//! Inputs and trust boundaries: `.env` is the operator's configuration, read only for a few keys. Probe and proxy
//! output is text from containers: every field is cut and cleaned of control characters (CWE-117) and every list
//! capped (CWE-400); numbers are parsed, never evaluated. The view renders all of it as text (CWE-79).
//! Security: the probe names come only from the fixed list [`PROBES`] and the arguments are fixed (CWE-78, CWE-88);
//! a probe container has no capabilities, a read-only root and only its own network (compose.yml); the app runs only
//! this setup's project (NIST AC-6). Nothing here changes the stack.
//! Dependencies: serde and serde_json only (already in the crate).

use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// Every probe service the setup can have, in setup.sh's order. SECURITY: the only names ever run (CWE-88).
pub const PROBES: [&str; 5] = [
    "probe-backend",
    "probe-gateway",
    "probe-web",
    "probe-relay",
    "probe-windows",
];
/// Most checks kept from one probe, and most egress lines kept (CWE-400).
const MAX_CHECKS: usize = 128;
const MAX_EGRESS: usize = 2000;

fn clean(s: &str, n: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(n).collect()
}

fn pairs(env: &str) -> BTreeMap<&str, &str> {
    let mut m = BTreeMap::new();
    for line in env
        .lines()
        .filter(|l| l.len() <= 4096 && !l.starts_with('#'))
    {
        if let Some((k, v)) = line.split_once('=') {
            m.insert(k.trim(), v.trim().trim_matches('"'));
        }
    }
    m
}

/// The probes this setup has, as setup.sh chooses them: the backend always; the gateway, web and Windows probes
/// when their must-pass list is set; the relay probe when the node joins a remote gateway.
pub fn probes_for(env: &str) -> Vec<&'static str> {
    let p = pairs(env);
    let set = |k: &str| p.get(k).is_some_and(|v| !v.is_empty());
    let remote = p.get("COMPOSE_FILE").is_some_and(|f| {
        f.split([':', ';'])
            .any(|x| x.trim() == "compose.remote-gateway.yml")
    });
    PROBES
        .iter()
        .copied()
        .filter(|n| match *n {
            "probe-backend" => true,
            "probe-gateway" => set("P2P_PROBE_GATEWAY_PASS"),
            "probe-web" => set("P2P_PROBE_WEB_PASS"),
            "probe-relay" => remote,
            "probe-windows" => set("P2P_PROBE_WINDOWS_PASS"),
            _ => false,
        })
        .collect()
}

/// The arguments after `docker compose -p p2p-volunteer` that run one probe, or None for a name not in [`PROBES`].
/// `--no-deps` starts nothing else; `-T` gives it no terminal; `--rm` removes it afterwards.
pub fn probe_args(name: &str) -> Option<Vec<String>> {
    let name = PROBES.iter().find(|p| **p == name)?;
    Some(
        ["--profile", "probe", "run", "--rm", "-T", "--no-deps", name]
            .iter()
            .map(|a| a.to_string())
            .collect(),
    )
}

/// One connection a probe tried.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ProbeCheck {
    /// tcp, route or dns.
    pub check: String,
    pub target: String,
    /// What it should be: unreachable, reachable, no_answer ...
    pub expect: String,
    pub ok: bool,
    pub detail: String,
}

/// One probe's run.
#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct ProbeResult {
    /// The compose service (probe-backend ...).
    pub probe: String,
    /// The network it sat on, as the probe names it (backend, gw_internal ...).
    pub network: String,
    /// isolated | not_isolated | error (no summary line, or the probe could not run).
    pub verdict: String,
    pub checks: Vec<ProbeCheck>,
    pub failed: usize,
    /// Why it could not run, in plain words; empty otherwise.
    pub error: String,
}

/// Reads one probe's output (one JSON object per line, then a summary). `exit_ok` is whether it exited 0.
/// A probe that printed no summary is an error, never "isolated" (fail closed, NIST SC-7).
pub fn parse_probe(probe: &str, out: &str, exit_ok: bool) -> ProbeResult {
    let mut r = ProbeResult {
        probe: clean(probe, 32),
        ..Default::default()
    };
    let mut summary: Option<Value> = None;
    for line in out.lines().filter(|l| l.trim_start().starts_with('{')) {
        let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        let s = |k: &str, n| {
            v.get(k)
                .and_then(Value::as_str)
                .map(|x| clean(x, n))
                .unwrap_or_default()
        };
        if r.network.is_empty() {
            r.network = s("probe", 32);
        }
        if v.get("summary").and_then(Value::as_bool) == Some(true) {
            summary = Some(v);
            continue;
        }
        if v.get("error").is_some() && v.get("check").is_none() {
            r.error = format!("the probe could not run: {}", s("error", 200));
            continue;
        }
        if r.checks.len() < MAX_CHECKS {
            r.checks.push(ProbeCheck {
                check: s("check", 16),
                target: s("target", 120),
                expect: s("expect", 32),
                ok: v.get("ok").and_then(Value::as_bool) == Some(true),
                detail: s("detail", 120),
            });
        }
    }
    r.failed = r.checks.iter().filter(|c| !c.ok).count();
    r.verdict = match summary {
        Some(sv) => {
            let verdict = sv.get("verdict").and_then(Value::as_str).unwrap_or("");
            // SECURITY: "isolated" needs the summary, a zero exit and no failed check (CWE-636).
            if verdict == "isolated" && exit_ok && r.failed == 0 {
                "isolated".into()
            } else {
                "not_isolated".into()
            }
        }
        None => {
            if r.error.is_empty() {
                r.error = "the probe gave no result; is the stack running?".into();
            }
            "error".into()
        }
    };
    r
}

/// One request through the egress proxy.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct EgressRow {
    /// Docker's timestamp of the line (RFC 3339), or empty.
    pub time: String,
    /// get, head, connect ...
    pub kind: String,
    pub host: String,
    /// ok, or refused:<code>, or another proxy outcome.
    pub outcome: String,
    pub refused: bool,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub ms: u64,
}

/// Reads the egress proxy's lines from `docker compose logs --no-color --timestamps egress` output, newest first.
/// Lines that are not request lines are skipped.
pub fn parse_egress(logs: &str) -> Vec<EgressRow> {
    let mut rows: Vec<EgressRow> = logs
        .lines()
        .filter_map(|line| {
            let at = line.find("egress kind=")?;
            // "egress-1  | 2026-11-17T08:00:00.000Z 2026/11/17 08:00:00 egress kind=..."
            let head = line[..at].rsplit('|').next().unwrap_or("").trim();
            let time = head
                .split_whitespace()
                .next()
                .filter(|t| t.len() >= 19 && t.as_bytes()[4] == b'-')
                .map(|t| clean(t, 40))
                .unwrap_or_default();
            let mut kv = BTreeMap::new();
            for part in line[at + "egress ".len()..].split_whitespace() {
                if let Some((k, v)) = part.split_once('=') {
                    kv.insert(k, v);
                }
            }
            let g = |k: &str, n| kv.get(k).map(|v| clean(v, n)).unwrap_or_default();
            let num = |k: &str| kv.get(k).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let outcome = g("outcome", 64);
            Some(EgressRow {
                time,
                kind: g("kind", 16),
                host: g("host", 255),
                refused: outcome.starts_with("refused"),
                outcome,
                bytes_up: num("bytes_up"),
                bytes_down: num("bytes_down"),
                ms: num("ms"),
            })
        })
        .collect();
    rows.reverse();
    rows.truncate(MAX_EGRESS);
    rows
}

/// What the Security page shows about outgoing requests.
#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct EgressLog {
    /// False when this setup has no web tools (no egress proxy): nothing can leave, so nothing to list.
    pub enabled: bool,
    pub rows: Vec<EgressRow>,
    pub error: String,
}

/// True when this setup runs the egress proxy (profile "web" in COMPOSE_PROFILES).
pub fn egress_enabled(env: &str) -> bool {
    pairs(env)
        .get("COMPOSE_PROFILES")
        .is_some_and(|p| p.split(',').any(|x| x.trim() == "web"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_follow_the_setup() {
        let both =
            "COMPOSE_FILE=compose.yml\nP2P_PROBE_GATEWAY_PASS=gateway:8090\nP2P_PROBE_WEB_PASS=\n";
        assert_eq!(probes_for(both), ["probe-backend", "probe-gateway"]);
        let node = "COMPOSE_FILE=compose.yml:compose.remote-gateway.yml:compose.windows.yml\nP2P_PROBE_WEB_PASS=egress:3128\nP2P_PROBE_WINDOWS_PASS=windows:8006\n";
        assert_eq!(
            probes_for(node),
            ["probe-backend", "probe-web", "probe-relay", "probe-windows"]
        );
        assert_eq!(probes_for(""), ["probe-backend"]);
        assert_eq!(
            probe_args("probe-web").unwrap(),
            [
                "--profile",
                "probe",
                "run",
                "--rm",
                "-T",
                "--no-deps",
                "probe-web"
            ]
        );
        // SECURITY: no other service or argument can be run (CWE-88).
        for bad in [
            "gateway",
            "--rm",
            "probe-web --privileged",
            "",
            "probe-backend;x",
        ] {
            assert!(probe_args(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn probe_output_is_read_and_fails_closed() {
        let out = r#"{"probe": "backend", "check": "tcp", "target": "169.254.169.254:80", "expect": "unreachable", "ok": true, "detail": "ENETUNREACH"}
{"probe": "backend", "check": "tcp", "target": "ollama-guard:11434", "expect": "reachable", "ok": true, "detail": "connected\u001b[2J"}
{"probe": "backend", "summary": true, "checks": 2, "failed": 0, "verdict": "isolated"}"#;
        let r = parse_probe("probe-backend", out, true);
        assert_eq!(r.verdict, "isolated");
        assert_eq!(r.network, "backend");
        assert_eq!(r.checks.len(), 2);
        assert_eq!(r.checks[1].detail, "connected[2J");
        // A non-zero exit or a failed check is never "isolated", whatever the summary says.
        assert_eq!(
            parse_probe("probe-backend", out, false).verdict,
            "not_isolated"
        );
        let bad = out.replace(
            r#""target": "169.254.169.254:80", "expect": "unreachable", "ok": true"#,
            r#""target": "192.0.2.1:445", "expect": "unreachable", "ok": false"#,
        );
        let r = parse_probe("probe-backend", &bad, true);
        assert_eq!((r.verdict.as_str(), r.failed), ("not_isolated", 1));
        // No summary (stack down, Docker error): an error, not a pass.
        let r = parse_probe("probe-gateway", "no such service\n", false);
        assert_eq!(r.verdict, "error");
        assert!(!r.error.is_empty());
        let r = parse_probe(
            "probe-web",
            r#"{"probe": "web", "error": "bad PROBE_MUST_PASS"}"#,
            false,
        );
        assert_eq!(r.verdict, "error");
        assert!(r.error.contains("bad PROBE_MUST_PASS"));
        let many = (0..500)
            .map(|_| r#"{"probe":"b","check":"tcp","target":"x:1","expect":"unreachable","ok":true,"detail":""}"#)
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            parse_probe("probe-backend", &many, true).checks.len(),
            MAX_CHECKS
        );
    }

    #[test]
    fn egress_lines_are_read_newest_first() {
        let logs = "egress-1  | 2026-11-17T08:00:00.100000000Z 2026/11/17 08:00:00 egress kind=connect host=example.org outcome=ok bytes_up=517 bytes_down=4096 ms=120\n\
                    egress-1  | 2026-11-17T08:00:01.000000000Z 2026/11/17 08:00:01 listening on :3128\n\
                    egress-1  | 2026-11-17T08:00:02.000000000Z 2026/11/17 08:00:02 egress kind=get host=10.0.0.1 outcome=refused:private_address bytes_up=0 bytes_down=0 ms=1\n\
                    egress-1  | 2026-11-17T08:00:03.000000000Z 2026/11/17 08:00:03 egress kind=get host=<script>\u{1b} outcome=refused:bad_host bytes_up=x bytes_down=0 ms=0\n";
        let r = parse_egress(logs);
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].host, "<script>");
        assert_eq!(r[0].bytes_up, 0, "a bad number reads as 0");
        assert!(r[1].refused && r[1].outcome == "refused:private_address");
        assert_eq!(r[2].time, "2026-11-17T08:00:00.100000000Z");
        assert_eq!((r[2].bytes_up, r[2].bytes_down, r[2].ms), (517, 4096, 120));
        assert!(!r[2].refused);
        assert!(egress_enabled("COMPOSE_PROFILES=gateway,web,probe\n"));
        assert!(!egress_enabled("COMPOSE_PROFILES=gateway,probe\n"));
    }
}
