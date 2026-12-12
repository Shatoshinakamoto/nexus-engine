//! File: crates/nexus-sitelearn/src/render.rs
//!
//! Purpose: NTI-11 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). The "render JavaScript" option of site learning.
//! Some documentation sites send an empty HTML shell and build the page with JavaScript; the plain fetcher
//! ([`crate::fetch`]) learns nothing from them. For a site learned with this option on, each fetched HTML page is
//! also rendered in a throw-away headless browser and the rendered HTML (with the links the scripts added) is
//! learned instead. This crate sits below the browser broker (CAP-306, in `nexus-proxy`), so it never drives a
//! browser itself: the caller supplies a **renderer hook** ([`PageRenderer`]). [`ExternalRenderer`] here runs the
//! `nexus-render` helper program (shipped with `nexus-proxy`) once per page.
//!
//! Inputs and trust boundaries: the page address has already passed the site's scope, robots.txt and the SSRF guard
//! (`fetch` fetched it). Everything the page renders is untrusted data: it goes through the same HTML extractor and
//! secret scrubber as a fetched page and is stored as reference text, never as instructions (OWASP LLM01).
//! Outputs: [`RenderedPage`] (final address, rendered HTML, counts of refused writes and refused hosts) or a fixed
//! refusal code.
//!
//! Security controls:
//! - CWE-918 / NIST SC-7: the request names the allowed hosts (the site's own host only) and the operator's private
//!   exceptions (one exact `ip:port` per host listed in `insecure_allow_private_hosts`, resolved and checked here
//!   with [`crate::net::resolve_checked`]); the helper's egress proxy enforces them on every connection the page
//!   makes (scripts, images, data requests, redirects).
//! - NIST AC-6: the helper refuses every request but GET/HEAD/OPTIONS from the page (write gate) and every download.
//! - CWE-78 / CWE-426: fixed argument vector (`--render-v1`), no shell; the program is an absolute operator-set path
//!   (`NEXUS_RENDER_BIN`) or this program's sibling, never PATH. The browser path (`NEXUS_CHROMIUM`) must be
//!   absolute too.
//! - CWE-214: the helper's environment is cleared; nothing in this process's environment reaches it.
//! - CWE-400: request at most 64 KiB, answer capped, a wall-clock limit with kill (the helper has its own
//!   watchdog too), rendered HTML capped at the page cap.
//! - CWE-209 / CWE-532: only a sanitised code (`render-[a-z0-9-]`) leaves a failure; the helper's stderr is dropped.
//! - SECURITY-WARNING: `NEXUS_RENDER_NO_SANDBOX=1` asks the helper to start Chromium without its sandbox. The helper
//!   honours it only when it runs as root (throw-away CI containers). INSECURE — DEV ONLY.
//!
//! Dependencies: std, serde_json (already a dependency).

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

/// Absolute path of the `nexus-render` program (else the sibling of the running program).
pub const BIN_ENV: &str = "NEXUS_RENDER_BIN";
/// Absolute path of the Chromium (or chrome-headless-shell) program the helper starts.
pub const CHROMIUM_ENV: &str = "NEXUS_CHROMIUM";
/// SECURITY-WARNING: `1` asks for Chromium without its sandbox (root CI containers only). INSECURE — DEV ONLY.
pub const NO_SANDBOX_ENV: &str = "NEXUS_RENDER_NO_SANDBOX";
/// Largest answer read from the helper: the HTML cap in UTF-8 (4 bytes a character at worst) plus room.
const ANSWER_OVERHEAD: usize = 64 * 1024;
/// Time the helper gets on top of the page budget to start and stop the browser.
const GRACE: Duration = Duration::from_secs(15);

/// One page to render.
#[derive(Debug, Clone, PartialEq)]
pub struct RenderRequest {
    /// The page address (already fetched and checked by the caller).
    pub url: String,
    /// Hosts the page may reach (the site's own host).
    pub allow_hosts: Vec<String>,
    /// Plain `http://` allowed (the site was learned over http with `https_only` off).
    pub plain_http: bool,
    /// Operator-approved private addresses: (host, exact ip:port).
    pub private: Vec<(String, SocketAddr)>,
    /// Whole budget for the page.
    pub timeout: Duration,
    /// Most characters of rendered HTML returned.
    pub max_chars: usize,
}

/// A rendered page.
#[derive(Debug, Clone, PartialEq)]
pub struct RenderedPage {
    /// Address after scripts ran (may differ from the request when the page navigated itself).
    pub final_url: String,
    /// `outerHTML` of the root element after scripts ran (untrusted).
    pub html: String,
    /// Writes (POST/PUT/DELETE...) the page tried and the helper refused.
    pub writes_refused: u64,
    /// Connections to hosts that were not allowed (or not public) that the helper refused.
    pub hosts_refused: u64,
}

/// The hook site learning calls for each page of a site learned with "render JavaScript" on. It blocks (the
/// learner runs it on the blocking pool) and returns a page or a refusal code (`render-...`).
pub type PageRenderer = Arc<dyn Fn(&RenderRequest) -> Result<RenderedPage, String> + Send + Sync>;

/// Keeps a refusal code display-safe: `render-` then `[a-z0-9-]`, at most 64 characters; anything else becomes
/// `render-failed` (CWE-209, CWE-117).
pub fn safe_code(code: &str) -> String {
    let ok = code.len() <= 64
        && code.starts_with("render-")
        && code.len() > "render-".len()
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        code.to_string()
    } else {
        "render-failed".into()
    }
}

/// Runs the `nexus-render` helper program (see the module header).
#[derive(Debug, Clone)]
pub struct ExternalRenderer {
    bin: PathBuf,
    chromium: PathBuf,
    no_sandbox: bool,
}

impl ExternalRenderer {
    /// Finds the program: `env` (the value of [`BIN_ENV`]) when it is an absolute path to a file, else
    /// `nexus-render` (`.exe` on Windows) next to `exe`. Never searches PATH (CWE-426).
    pub fn locate(env: Option<&OsStr>, exe: Option<&Path>) -> Option<PathBuf> {
        if let Some(v) = env.filter(|v| !v.is_empty()) {
            let p = PathBuf::from(v);
            // SECURITY: only an absolute path the operator set; a relative value is ignored, not resolved.
            return (p.is_absolute() && p.is_file()).then_some(p);
        }
        let name = if cfg!(windows) {
            "nexus-render.exe"
        } else {
            "nexus-render"
        };
        let sib = exe?.parent()?.join(name);
        sib.is_file().then_some(sib)
    }

    /// The renderer from this process's environment: the program ([`Self::locate`]) and an absolute browser path
    /// in [`CHROMIUM_ENV`]. `None` when either is missing (the "render JavaScript" option is then unavailable).
    pub fn from_env() -> Option<Self> {
        let env = std::env::var_os(BIN_ENV);
        let exe = std::env::current_exe().ok();
        let bin = Self::locate(env.as_deref(), exe.as_deref())?;
        let chromium = PathBuf::from(std::env::var_os(CHROMIUM_ENV)?);
        if !chromium.is_absolute() || !chromium.is_file() {
            return None;
        }
        let no_sandbox = std::env::var_os(NO_SANDBOX_ENV).is_some_and(|v| v == "1");
        Some(Self::new(bin, chromium, no_sandbox))
    }

    /// A renderer for program `bin` and browser `chromium`.
    pub fn new(bin: PathBuf, chromium: PathBuf, no_sandbox: bool) -> Self {
        Self {
            bin,
            chromium,
            no_sandbox,
        }
    }

    /// This renderer as the learner's hook.
    pub fn hook(self) -> PageRenderer {
        Arc::new(move |req: &RenderRequest| self.render(req))
    }

    /// Renders one page.
    ///
    /// # Errors
    /// A display-safe code: `render-unavailable` (cannot start), `render-timeout`, `render-bad-output`, or the
    /// helper's own refusal (`render-refused`, `render-no-browser`, `render-no-sandbox-refused`, ...).
    ///
    /// # Security
    /// Fixed argv, cleared environment, capped streams, killed on timeout (see the module header).
    pub fn render(&self, req: &RenderRequest) -> Result<RenderedPage, String> {
        let timeout_ms = req.timeout.as_millis().clamp(1_000, 120_000) as u64;
        let request = json!({
            "url": req.url,
            "allow": req.allow_hosts,
            "plain_http": req.plain_http,
            "private": req.private.iter().map(|(h, a)| json!({"host": h, "addr": a.to_string()})).collect::<Vec<_>>(),
            "chromium": self.chromium,
            "no_sandbox": self.no_sandbox,
            "timeout_ms": timeout_ms,
            "max_chars": req.max_chars,
        })
        .to_string();
        let mut cmd = Command::new(&self.bin);
        // SECURITY: fixed argument vector, no shell (CWE-78); nothing from this environment (CWE-214).
        cmd.arg("--render-v1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear();
        let mut child = cmd.spawn().map_err(|_| "render-unavailable".to_string())?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "render-unavailable".to_string())?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "render-unavailable".to_string())?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| "render-unavailable".to_string())?;
        let cap = req
            .max_chars
            .saturating_mul(4)
            .saturating_add(ANSWER_OVERHEAD) as u64;
        // Writer and readers on their own threads so a full pipe can never dead-lock the run.
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(request.as_bytes());
        });
        let out_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            // SECURITY: capped read (CWE-400); one byte over the cap marks the answer as bad.
            let _ = (&mut stdout).take(cap + 1).read_to_end(&mut buf);
            let _ = std::io::copy(&mut stdout, &mut std::io::sink());
            buf
        });
        // SECURITY: the helper's stderr is drained and dropped (it may name the browser; never page text).
        let err_reader = std::thread::spawn(move || {
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        });
        let deadline = Instant::now() + Duration::from_millis(timeout_ms) + GRACE;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        let _ = writer.join();
        let out = out_reader.join().unwrap_or_default();
        let _ = err_reader.join();
        if status.is_none() {
            return Err("render-timeout".into());
        }
        if out.len() as u64 > cap {
            return Err("render-bad-output".into());
        }
        parse_answer(&out, req.max_chars)
    }
}

/// Reads the helper's answer.
///
/// # Security
/// Shape checked field by field (CWE-20); a refusal code is sanitised ([`safe_code`]); the HTML is cut at
/// `max_chars` again, whatever the helper sent.
pub fn parse_answer(out: &[u8], max_chars: usize) -> Result<RenderedPage, String> {
    let v: Value = serde_json::from_slice(out).map_err(|_| "render-bad-output".to_string())?;
    match v.get("ok").and_then(Value::as_bool) {
        Some(true) => {
            let final_url = v
                .get("final_url")
                .and_then(Value::as_str)
                .filter(|u| u.len() <= 8_192);
            let html = v.get("html").and_then(Value::as_str);
            let (Some(final_url), Some(html)) = (final_url, html) else {
                return Err("render-bad-output".into());
            };
            Ok(RenderedPage {
                final_url: final_url.to_string(),
                html: html.chars().take(max_chars).collect(),
                writes_refused: v.get("writes_refused").and_then(Value::as_u64).unwrap_or(0),
                hosts_refused: v.get("hosts_refused").and_then(Value::as_u64).unwrap_or(0),
            })
        }
        Some(false) => Err(safe_code(
            v.get("code").and_then(Value::as_str).unwrap_or(""),
        )),
        None => Err("render-bad-output".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_checked_and_codes_sanitised() {
        let ok = parse_answer(
            br#"{"ok":true,"final_url":"https://a.example/x","html":"<html>abcdef</html>","writes_refused":2,"hosts_refused":1}"#,
            10,
        )
        .unwrap();
        assert_eq!(
            ok.html, "<html>abcd",
            "cut at max_chars whatever the helper sent"
        );
        assert_eq!((ok.writes_refused, ok.hosts_refused), (2, 1));
        assert_eq!(
            parse_answer(br#"{"ok":false,"code":"render-timeout"}"#, 10),
            Err("render-timeout".into())
        );
        assert_eq!(
            parse_answer(br#"{"ok":false,"code":"render-\u001b[31m"}"#, 10),
            Err("render-failed".into())
        );
        assert_eq!(
            parse_answer(br#"{"ok":false,"code":"docconv-x"}"#, 10),
            Err("render-failed".into())
        );
        assert_eq!(
            parse_answer(br#"{"ok":true,"html":"x"}"#, 10),
            Err("render-bad-output".into())
        );
        assert_eq!(
            parse_answer(b"not json", 10),
            Err("render-bad-output".into())
        );
        assert_eq!(safe_code("render-"), "render-failed");
    }

    #[test]
    fn the_program_is_never_looked_up_on_path() {
        assert_eq!(
            ExternalRenderer::locate(Some(OsStr::new("nexus-render")), None),
            None,
            "relative refused"
        );
        assert_eq!(ExternalRenderer::locate(None, None), None);
    }

    #[test]
    fn a_missing_program_is_unavailable() {
        let r = ExternalRenderer::new("/nonexistent/nexus-render".into(), "/bin/sh".into(), false);
        let req = RenderRequest {
            url: "https://a.example/".into(),
            allow_hosts: vec!["a.example".into()],
            plain_http: false,
            private: vec![],
            timeout: Duration::from_secs(2),
            max_chars: 100,
        };
        assert_eq!(r.render(&req), Err("render-unavailable".into()));
    }
}
