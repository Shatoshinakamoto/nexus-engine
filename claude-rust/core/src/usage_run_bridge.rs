//! File: claude-rust/core/src/usage_run_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: two desktop methods from docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md:
//! - `usage.summary {days?}` (NTI-88, follow-up of NTI-20): the `nexus usage` summary for the Develop › Usage panel:
//!   tokens per model and per day from saved `nexus` sessions (`<data>/cli/sessions`), priced from the optional
//!   `<data>/cli/prices.json`.
//! - `code.run {lang, code, allowNet?}` (NTI-89, follow-up of NTI-64): the "Run" button on chat code blocks. It shows
//!   the native approval dialog with the code, and only after "Run" runs it through crate::code_runner in the
//!   sandbox (refused when there is no sandbox), in a fresh empty folder, with no network unless asked.
//! Inputs: window payloads (untrusted); session files and the prices file (local, size-capped); code from a model
//! answer (UNTRUSTED). Outputs: `{ok, ...}` envelopes.
//!
//! Security controls:
//! - Fixed paths only (`<data>/cli/sessions`, `<data>/cli/prices.json`); the window cannot name a path (CWE-22).
//! - `usage.summary` is read-only and returns counts, model names and dates only: no task text, folder or endpoint
//!   (CWE-200).
//! - `code.run`: deny by default: the native dialog (crate::approvals, default Cancel, audited with the request
//!   digest) must answer "Run" (NIST AC-3, CWE-862); the sandbox is always `On` from the window, so no sandbox means
//!   no run (SC-39, CWE-269); network off unless the payload asks and the dialog shows "network ON" (SC-7,
//!   CWE-918); language allow-listed, code capped at 256 KiB before asking, timeout 60 s, output tail 16 KiB
//!   (CWE-20, CWE-400). The window cannot skip the dialog: there is no "yes" field.
//! - Fixed error texts; no paths or file contents in errors (CWE-209).
//!
//! Dependencies: crate::usage, crate::code_runner, crate::agent_cli::SessionStore, crate::approvals.

use super::*;
use crate::agent_cli::{Approver, SessionStore};
use crate::code_runner::{self, Lang, RunRequest};
use crate::describe::ApprovalRequest;

/// The code a window may send (the CLI's own block cap).
const MAX_CODE_BYTES: usize = 256 * 1024;

/// An approver that answers what the native dialog already answered (the dialog runs before code_runner::run).
struct AlreadyAsked;

impl Approver for AlreadyAsked {
    fn ask(&mut self, _question: &str, _detail: &str) -> bool {
        true
    }
}

impl Bridge {
    /// `<data dir>/cli` (the develop folder's parent is the data folder).
    pub(super) fn cli_dir(&self) -> std::path::PathBuf {
        let data = self
            .deps
            .develop_dir
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_default();
        data.join("cli")
    }

    /// `usage.summary {days?}`: days 0..36500 (0 = all), default 30.
    pub(super) async fn usage_summary(&self, p: &Value) -> Result<Value, BridgeError> {
        let days = match field(p, "days") {
            None | Some(Value::Null) => 30,
            Some(v) => match v.as_u64() {
                Some(d) if d <= 36_500 => d,
                _ => return Ok(json!({ "ok": false, "error": "Days must be 0 to 36500.", "code": "E_BAD_REQUEST" })),
            },
        };
        let cli = self.cli_dir();
        blocking(move || {
            // SECURITY: the prices file is read through the capped, link-refusing reader (CWE-59, CWE-400).
            let prices = match crate::fsutil::read_bytes_capped(&cli.join("prices.json"), 64 * 1024) {
                Ok(None) => None,
                Ok(Some(b)) => match crate::usage::parse_prices(&String::from_utf8_lossy(&b)) {
                    Ok(p) => Some(p),
                    Err(_) => {
                        return Ok(json!({ "ok": false, "code": "E_BAD_REQUEST",
                            "error": "The prices file (cli/prices.json in the NEXUS data folder) is not valid." }))
                    }
                },
                Err(_) => {
                    return Ok(json!({ "ok": false, "code": "E_BAD_REQUEST",
                        "error": "The prices file could not be read (too large, a link, or unreadable)." }))
                }
            };
            let store = SessionStore::new(cli.join("sessions"));
            let runs: Vec<_> = store
                .list()
                .into_iter()
                .filter_map(|(m, _, _)| store.load(&m.id).ok().map(|(m, st)| (m, st.report)))
                .collect();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |x| x.as_secs());
            let since = if days == 0 {
                0
            } else {
                now.saturating_sub(days * 86_400)
            };
            // Local models are free unless the prices file names them (the panel says so).
            let summary = crate::usage::summarize(&runs, since, prices.as_ref(), true);
            Ok(json!({ "ok": true, "days": days, "pricesFile": prices.is_some(), "summary": summary }))
        })
        .await
    }

    /// `code.run {lang, code, allowNet?}`: asks with the native dialog, then runs in the sandbox.
    pub(super) async fn code_run(&self, p: &Value) -> Result<Value, BridgeError> {
        let bad = |m: &str| Ok(json!({ "ok": false, "error": m, "code": "E_BAD_REQUEST" }));
        let Some(lang) = field(p, "lang").and_then(Value::as_str).and_then(Lang::parse) else {
            return bad("Only Python, JavaScript and shell blocks can run.");
        };
        let Some(code) = field(p, "code").and_then(Value::as_str).map(str::to_string) else {
            return bad("No code to run.");
        };
        // SECURITY: size and emptiness checked before the person is asked (CWE-400, CWE-20).
        if code.trim().is_empty() || code.len() > MAX_CODE_BYTES || code.contains('\0') {
            return bad("The block is empty, larger than 256 KiB, or holds a NUL byte.");
        }
        let allow_net = match field(p, "allowNet") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return bad("allowNet must be true or false."),
        };
        // SECURITY (PC check 2026-12-13): refuse BEFORE the dialog when this computer cannot sandbox the block (Linux
        // without bubblewrap, a shell block on Windows), so the dialog never promises a sandbox that is then refused
        // (CWE-693).
        if let Err(e) =
            blocking(move || Ok(code_runner::preflight(lang, crate::agent_cli::Sandbox::On, allow_net))).await?
        {
            // SECURITY: a blocked run is logged too (NIST AU-2; PC recheck 2026-12-13 found no Activity entry). The
            // detail is the fixed refusal text and the language, never the code (CWE-532).
            self.audit(NewAuditEntry {
                action: "code.run".into(),
                target: lang.name().to_string(),
                decision: "failed".into(),
                detail: format!(
                    "Refused before asking: {}",
                    crate::develop::tail_text(e.as_bytes(), 300)
                ),
                digest: NO_DIGEST.into(),
            })
            .await;
            return Ok(json!({ "ok": false, "error": format!("Not run: {e}."), "code": "E_UNAVAILABLE" }));
        }
        // SECURITY: the whole block, line by line: code that is cut off would run unseen (CWE-451). A block that does
        // not fit the dialog's pages is refused by crate::approvals, not shortened (CWE-636).
        let lines: Vec<String> = code.lines().map(|l| crate::describe::quote(l, crate::describe::FULL)).collect();
        let mut detail = vec![
            format!("Language: {}", lang.name()),
            format!("Network: {}", if allow_net { "ON" } else { "off" }),
            "Where: a new empty folder in the sandbox, removed afterwards; at most 60 seconds.".to_string(),
            "Code:".to_string(),
        ];
        detail.extend(lines);
        let req = ApprovalRequest {
            action: "code.run".into(),
            target: lang.name().to_string(),
            title: "Run this code block from the chat?".into(),
            detail,
            body: json!({ "lang": lang.name(), "allowNet": allow_net, "bytes": code.len() }),
            allow_label: Some("Run".into()),
        };
        // SECURITY: deny by default; only the person's "Run" in the native dialog continues (CWE-862, NIST AC-3).
        let answer = self.deps.approvals.request(&req).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "The block did not run."));
        }
        let r = blocking(move || {
            let req = RunRequest {
                lang,
                code,
                sandbox: crate::agent_cli::Sandbox::On,
                allow_net,
                timeout_secs: 60,
            };
            Ok(code_runner::run(&req, &mut AlreadyAsked))
        })
        .await?;
        Ok(match r {
            Ok(r) => {
                json!({ "ok": true, "passed": r.passed, "exit": r.exit, "output": r.output, "sandbox": r.sandbox })
            }
            // code_runner's errors are fixed texts (no paths).
            Err(e) => json!({ "ok": false, "error": format!("Not run: {e}."), "code": "E_UNAVAILABLE" }),
        })
    }
}
