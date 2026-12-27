//! File: claude-rust/core/src/browse_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: NTI-78, the native browser agent (NTI-10, `nexus-browse`) in NEXUS Desktop. The person types a task,
//! picks the sites the run may reach, and watches a report of every step, approval and refused write. Bridge
//! methods:
//! - `browse.start {task, hosts[], startUrl?, allowHttp?, private[]?, model?, maxSteps?, maxMinutes?, readMenus?}`:
//!   checks the request, asks in a native dialog that names the task, every site and the model ("Start"), then starts
//!   `nexus-browse --approval-pipe` with a fixed argument list and a cleared environment. `readMenus` (NTI-134, on
//!   unless false) lets the agent read the start site's menu pages itself before its first step; the dialog says so;
//! - `browse.start {requestId, ...}`: the same for a run that an agent asked for (NTI-110, browse_requests_bridge.rs):
//!   the task and the page come from the agent's request, the dialog says so, and the agent gets the answer;
//! - `browse.status`: the current or last run (state, counts, the report when it finished);
//! - `browse.stop`: stops the run (the browser and the program end).
//!
//! While a run goes, every risky action the agent wants (a form that sends data, a sign-in, a purchase, a download,
//! typing a password, a page's own write) arrives from the program as one question on its stdout; the shell shows
//! it in a native dialog ("Allow once") and writes the answer to the program's stdin.
//! Inputs: window payloads (untrusted); `nexus-browse` output lines (page-derived text, untrusted, size-capped).
//! Outputs: run views and reports for the window; approval answers to the program.
//!
//! Security controls:
//! - No bridge method approves anything by itself (CWE-862, NIST AC-3): the run starts only after the person's
//!   "Start" in a native dialog that lists every site, and each risky action needs the person's "Allow once" in a
//!   native dialog; the window can only ask, read the status, and stop (deny is always safe). The program side
//!   binds each yes to a signed single-use card for that one action (crate nexus-proxy browser_agent).
//! - Per-run allow-list picked by the person (NIST AC-3, CWE-918): host names only (no IP literals, no ports),
//!   at most 8; private addresses only for a listed host, shown in the dialog; the broker's egress proxy enforces
//!   the list on every connection. Plain http only when asked for and shown.
//! - Offline Mode (NIST SC-7): when it is on, the start question says this run is a one-time exception for the
//!   listed sites; when it cannot be read, nothing starts (fail closed, CWE-636).
//! - The program runs with a cleared environment and a fixed argument list (CWE-78, CWE-214, CWE-526); it is found
//!   next to the app or in absolute PATH folders only (CWE-426), or at an absolute NEXUS_BROWSE_BIN.
//! - Everything read from the program is capped (one line 1 MiB, 256 questions per run) and checked field by field;
//!   page text in a question is cleaned for the dialog (describe::quote: no control, separator or bidi characters,
//!   CWE-150, CWE-451). A malformed question is refused, never guessed (CWE-20).
//! - One run at a time; a wall-clock limit kills a run that outlives its own budget plus dialog time (CWE-400).
//! - The activity log records each start and each decision with its digest (approvals.request), never typed
//!   values (the agent's report shows passwords as ***; NIST AU-2, CWE-532).
//! - Chromium's sandbox stays on; NEXUS_BROWSE_NO_SANDBOX=1 is honoured only for a process running as root (a
//!   throw-away container): INSECURE — DEV ONLY.
//!
//! Dependencies: crate::approvals (native dialog), tokio (process, pipes), serde_json, url.

use super::*;
use std::path::Path;
use std::sync::OnceLock;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt};

/// Longest task accepted, in characters: what `nexus-browse` and the tool route of the proxy take too (`MAX_TASK_CHARS`
/// in crates/nexus-proxy/src/mcp_nx/browser_agent.rs). claude-ui/tests/browse.test.ts compares them.
const MAX_TASK_CHARS: usize = 4_000;
/// Most sites per run.
const MAX_HOSTS: usize = 8;
/// Most private-address exceptions per run.
const MAX_PRIVATE: usize = 4;
/// Longest line read from the program (the final report is one line).
const MAX_LINE_BYTES: usize = 1 << 20;
/// Most questions answered in one run; more ends the run (a looping program cannot flood the person).
const MAX_QUESTIONS: usize = 256;
/// NTI-156: minutes for one run when the window names none: enough for 15 steps of a 7B model without a graphics card,
/// where one reply takes half a minute to a minute (the program ran for 5 minutes at most before).
const DEFAULT_MINUTES: u16 = 15;
/// Most seconds for one model reply. A model that was not loaded yet, on a computer without a graphics card, can need
/// several minutes for its first one.
const REPLY_SECS: u64 = 600;
/// Longest page-derived text accepted in one question field.
const MAX_FIELD_CHARS: usize = 400;
/// Absolute path of the `nexus-browse` program, when set (tests, unusual installs).
pub(crate) const BIN_ENV: &str = "NEXUS_BROWSE_BIN";
/// Absolute path of the Chromium (or chrome-headless-shell) program.
pub(crate) const CHROMIUM_ENV: &str = "NEXUS_CHROMIUM";
/// INSECURE — DEV ONLY: `1` turns Chromium's sandbox off, honoured only when this process runs as root.
pub(crate) const NO_SANDBOX_ENV: &str = "NEXUS_BROWSE_NO_SANDBOX";

/// Risk kinds the program may ask about, with the verb the dialog uses.
const KINDS: [(&str, &str); 6] = [
    ("form_submit", "send a form"),
    ("login", "sign in"),
    ("purchase", "buy or pay"),
    ("download", "download a file"),
    ("password", "type a password"),
    ("page_write", "let the page send data"),
];

/// A checked `browse.start` request.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct StartPlan {
    pub task: String,
    pub hosts: Vec<String>,
    pub start_url: Option<String>,
    pub allow_http: bool,
    pub private: Vec<(String, std::net::SocketAddr)>,
    pub model: Option<String>,
    pub max_steps: u16,
    /// Most minutes of the run (1 to 60).
    pub max_minutes: u16,
    /// NTI-134: let the agent read the start site's menu pages itself before the first model call (read only),
    /// so it finds pages behind menus. On unless the window turns it off (`readMenus: false`).
    pub read_menus: bool,
}

/// What the window sees of a run.
#[derive(Clone, Debug, Default)]
struct RunView {
    id: String,
    /// `asking` (start dialog open), `running`, `done`, `failed`, `stopped`, `declined`.
    state: &'static str,
    task: String,
    hosts: Vec<String>,
    model: String,
    started_at: f64,
    questions: usize,
    allowed: usize,
    report: Option<Value>,
    error: Option<String>,
    /// NTI-110: the id of the agent's request this run answers; the proxy hands its end to that agent.
    request: Option<String>,
}

impl RunView {
    fn to_value(&self) -> Value {
        json!({
            "id": self.id,
            "state": self.state,
            "task": self.task,
            "hosts": self.hosts,
            "model": self.model,
            "startedAt": self.started_at,
            "approvalsAsked": self.questions,
            "approvalsAllowed": self.allowed,
            "report": self.report,
            "error": self.error,
            "byAgent": self.request.is_some(),
        })
    }
}

struct Slot {
    view: RunView,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

/// The one run slot of this process.
fn slot() -> &'static Mutex<Option<Slot>> {
    static SLOT: OnceLock<Mutex<Option<Slot>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

fn bad(msg: &str) -> Value {
    json!({ "ok": false, "error": msg, "code": "E_BAD_REQUEST" })
}

fn unavailable(msg: &str) -> Value {
    json!({ "ok": false, "error": msg, "code": "E_UNAVAILABLE" })
}

/// A site name: lower-case DNS name, optional leading `*.`, no port, no IP literal (nexus-browse's rule).
///
/// Security: names and suffixes only, so an entry can never open an address range (CWE-918).
pub(crate) fn valid_host(h: &str) -> bool {
    let name = h.strip_prefix("*.").unwrap_or(h);
    !name.is_empty()
        && name.len() <= 253
        && (name.contains('.') || name == "localhost")
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Whether `host` is covered by an allow-list entry (exact, or `*.suffix` for sub-domains and the suffix itself).
fn host_allowed(hosts: &[String], host: &str) -> bool {
    hosts.iter().any(|h| match h.strip_prefix("*.") {
        Some(sfx) => host == sfx || host.ends_with(&format!(".{sfx}")),
        None => host == h,
    })
}

/// A model name the planner accepts (LoopbackPlanner's rule).
fn valid_model(m: &str) -> bool {
    !m.is_empty() && m.len() <= 128 && m.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:/-".contains(&b))
}

/// Checks a `browse.start` payload. Unknown keys, wrong types and out-of-range values are refused whole.
///
/// Security: allow-list validation at the trust boundary (CWE-20, OWASP ASVS V5.1): the task has no control
/// characters other than line breaks and tabs, every site is a plain host name, the start page is on a listed site
/// with an allowed scheme, private addresses only for listed exact hosts.
pub(crate) fn check_start(p: &Value) -> Result<StartPlan, &'static str> {
    const KEYS: [&str; 9] = [
        "task",
        "hosts",
        "startUrl",
        "allowHttp",
        "private",
        "model",
        "maxSteps",
        "maxMinutes",
        "readMenus",
    ];
    let obj = p.as_object().ok_or("Send the task and the sites.")?;
    if obj.keys().any(|k| !KEYS.contains(&k.as_str())) {
        return Err("Unknown field in the request.");
    }
    let task = obj.get("task").and_then(Value::as_str).map(str::trim).unwrap_or("");
    if task.is_empty() || task.chars().count() > MAX_TASK_CHARS {
        return Err("Describe the task in 1 to 4,000 characters.");
    }
    if task.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err("The task contains control characters.");
    }
    let raw_hosts = obj
        .get("hosts")
        .and_then(Value::as_array)
        .ok_or("List the sites the agent may visit.")?;
    if raw_hosts.is_empty() || raw_hosts.len() > MAX_HOSTS {
        return Err("List 1 to 8 sites.");
    }
    let mut hosts: Vec<String> = Vec::new();
    for h in raw_hosts {
        let h = h.as_str().ok_or("Sites must be text.")?.trim().to_ascii_lowercase();
        if !valid_host(&h) {
            return Err("A site must be a host name like example.com or *.example.com (no address, no port).");
        }
        if !hosts.contains(&h) {
            hosts.push(h);
        }
    }
    let allow_http = match obj.get("allowHttp") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("allowHttp must be true or false."),
    };
    let start_url = match obj.get("startUrl") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::String(s)) => {
            let s = s.trim();
            let u = Url::parse(s).map_err(|_| "The start page must be a full address (https://...).")?;
            let scheme_ok = u.scheme() == "https" || (allow_http && u.scheme() == "http");
            let host = u.host_str().unwrap_or("").to_ascii_lowercase();
            if s.len() > 2_048 || !scheme_ok || !u.username().is_empty() || u.password().is_some() {
                return Err("The start page must be an https:// address (http:// only with plain http allowed).");
            }
            if !host_allowed(&hosts, &host) {
                return Err("The start page must be on one of the listed sites.");
            }
            Some(u.to_string())
        }
        Some(_) => return Err("startUrl must be text."),
    };
    let mut private = Vec::new();
    if let Some(v) = obj.get("private") {
        let list = v.as_array().ok_or("private must be a list.")?;
        if list.len() > MAX_PRIVATE {
            return Err("At most 4 private addresses.");
        }
        for e in list {
            let host = e
                .get("host")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let addr = e.get("address").and_then(Value::as_str).unwrap_or("").trim();
            let addr: std::net::SocketAddr = addr
                .parse()
                .map_err(|_| "A private address is an IP address and a port, like 127.0.0.1:8080.")?;
            // SECURITY: a private exception only for an exact site on the list (NIST AC-3, CWE-918).
            if host.starts_with("*.") || !hosts.contains(&host) {
                return Err("A private address must belong to one of the listed sites (exact name).");
            }
            private.push((host, addr));
        }
    }
    let model = match obj.get("model") {
        None | Some(Value::Null) => None,
        Some(Value::String(m)) if m.trim().is_empty() => None,
        Some(Value::String(m)) if valid_model(m.trim()) => Some(m.trim().to_string()),
        Some(_) => return Err("The model name has characters a model name cannot have."),
    };
    let max_steps = match obj.get("maxSteps") {
        None | Some(Value::Null) => 15,
        Some(v) => match v.as_u64() {
            Some(n @ 1..=50) => n as u16,
            _ => return Err("Steps must be a whole number from 1 to 50."),
        },
    };
    let max_minutes = match obj.get("maxMinutes") {
        None | Some(Value::Null) => DEFAULT_MINUTES,
        Some(v) => match v.as_u64() {
            Some(n @ 1..=60) => n as u16,
            _ => return Err("Minutes must be a whole number from 1 to 60."),
        },
    };
    // NTI-134: a plain switch; anything but true or false is refused (CWE-20).
    let read_menus = match obj.get("readMenus") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("Reading the menus first is either on or off."),
    };
    Ok(StartPlan {
        task: task.to_string(),
        hosts,
        start_url,
        allow_http,
        private,
        model,
        max_steps,
        max_minutes,
        read_menus,
    })
}

/// An absolute file named by an environment variable, if set (an unusable setting finds nothing).
fn env_file(name: &str) -> Option<PathBuf> {
    let v = std::env::var_os(name).filter(|v| !v.is_empty())?;
    let p = PathBuf::from(v);
    // SECURITY: only an absolute path to an existing file (CWE-426).
    (p.is_absolute() && p.is_file()).then_some(p)
}

/// The Chromium program: NEXUS_CHROMIUM, else a known name in absolute PATH folders.
fn find_chromium() -> Option<PathBuf> {
    if std::env::var_os(CHROMIUM_ENV).is_some_and(|v| !v.is_empty()) {
        return env_file(CHROMIUM_ENV);
    }
    let path = std::env::var_os("PATH")?;
    for name in ["chromium", "chromium-browser", "google-chrome", "chrome-headless-shell"] {
        if let Some(p) = std::env::split_paths(&path)
            .filter(|d| d.is_absolute())
            .map(|d| d.join(name))
            .find(|p| p.is_file())
        {
            return Some(p);
        }
    }
    None
}

/// True when this process runs as root (only then may Chromium's sandbox be turned off).
fn running_as_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// The argument list for `nexus-browse` (fixed flags; every value checked by [`check_start`]).
pub(crate) fn browse_args(
    plan: &StartPlan,
    endpoint: &str,
    model: &str,
    chromium: &Path,
    no_sandbox: bool,
) -> Vec<String> {
    // SECURITY: every value is joined to its flag with `=`, so a task or model name that starts with `-` is
    // always that flag's value and can never be read as another flag (argument injection, CWE-88).
    let mut a: Vec<String> = vec!["--approval-pipe".into(), format!("--task={}", plan.task)];
    for h in &plan.hosts {
        a.push(format!("--allow={h}"));
        // `*.example.com` stands for the name itself too, here and in the window (host_allowed). The program's own
        // rule covers sub-domains only, so the name is given as well; until 2026-12-26 a start page on it was refused.
        if let Some(name) = h.strip_prefix("*.").filter(|n| !plan.hosts.iter().any(|x| x == n)) {
            a.push(format!("--allow={name}"));
        }
    }
    if let Some(u) = &plan.start_url {
        a.push(format!("--start={u}"));
    }
    if plan.allow_http {
        a.push("--allow-http".into());
    }
    for (h, addr) in &plan.private {
        a.push(format!("--private={h}={addr}"));
    }
    a.extend([
        format!("--endpoint={endpoint}"),
        format!("--model={model}"),
        format!("--chromium={}", chromium.to_string_lossy()),
        format!("--max-steps={}", plan.max_steps),
        format!("--max-seconds={}", u64::from(plan.max_minutes) * 60),
        format!("--model-timeout={REPLY_SECS}"),
    ]);
    if !plan.read_menus {
        // NTI-134: the person turned the agent's own page reading off; the agent then opens no page by itself.
        a.push("--no-scout".into());
    }
    if no_sandbox {
        // SECURITY-WARNING: INSECURE — DEV ONLY (root in a throw-away container; see NO_SANDBOX_ENV).
        a.push("--insecure-no-sandbox".into());
    }
    a
}

/// One question from the program, after the checks in [`parse_question`].
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Question {
    pub n: u64,
    pub kind: &'static str,
    pub verb: &'static str,
    pub url: String,
    pub element: String,
    pub detail: String,
}

/// Parses one `{"type":"approval",...}` line. None for anything malformed (the caller then refuses).
pub(crate) fn parse_question(v: &Value) -> Option<Question> {
    let text = |k: &str| -> Option<String> {
        let s = v.get(k)?.as_str()?;
        (s.chars().count() <= MAX_FIELD_CHARS).then(|| s.to_string())
    };
    let kind = v.get("kind")?.as_str()?;
    let (kind, verb) = KINDS.iter().find(|(k, _)| *k == kind)?;
    Some(Question {
        n: v.get("n")?.as_u64()?,
        kind,
        verb,
        url: text("url")?,
        element: text("element")?,
        detail: text("detail")?,
    })
}

/// The site of a page address, for the dialog title.
pub(super) fn site_of(url: &str) -> String {
    Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "this site".into())
}

/// Reads one line of at most `cap` bytes. Ok(None) at the end; Err for a longer line or bad UTF-8 (CWE-400).
async fn read_line_capped<R: AsyncBufRead + Unpin>(r: &mut R, cap: usize) -> std::io::Result<Option<String>> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let chunk = r.fill_buf().await?;
        if chunk.is_empty() {
            return Ok((!buf.is_empty()).then(|| String::from_utf8_lossy(&buf).into_owned()));
        }
        let (take, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        if buf.len() + take > cap + 1 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "line too long"));
        }
        buf.extend_from_slice(&chunk[..take]);
        r.consume(take);
        if done {
            buf.pop();
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "not UTF-8"));
        }
    }
}

/// Updates the slot's view for run `id` (ignored when another run took the slot).
fn update(id: &str, f: impl FnOnce(&mut RunView)) {
    if let Some(s) = slot().lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        if s.view.id == id {
            f(&mut s.view);
        }
    }
}

impl Bridge {
    /// `browse.start`: check, ask the person, start `nexus-browse`.
    pub(super) async fn browse_start(self: &Arc<Self>, p: &Value) -> Result<Value, BridgeError> {
        if cfg!(windows) {
            return Ok(unavailable(
                "The browser agent runs on Linux and macOS for now (on Windows, use it inside WSL).",
            ));
        }
        // NTI-110: a start for an agent's request. SECURITY: the window sends the request's id only; the task and the
        // page are read from the proxy's list, so the dialog shows what the agent asked for (CWE-345, CWE-451).
        let request = match p.get("requestId") {
            None => None,
            Some(id) => match self.agent_request(id).await {
                Ok(r) => Some(r),
                Err(v) => return Ok(v),
            },
        };
        let checked = match &request {
            None => check_start(p),
            Some(r) => super::browse_requests_bridge::start_payload(r, p).and_then(|v| check_start(&v)),
        };
        let plan = match checked {
            Ok(x) => x,
            Err(m) => return Ok(bad(m)),
        };
        let cfg = self.deps.config.get();
        let model = plan.model.clone().unwrap_or_else(|| cfg.chat.default_model.clone());
        if !valid_model(&model) {
            return Ok(bad("Choose a model: set a default model in Chat, or type one here."));
        }
        let runtime = self.service(ServiceId::Runtime);
        if !runtime.state.is_up() {
            return Ok(unavailable(
                "Start the NEXUS runtime on Home first: the browser agent's model runs there.",
            ));
        }
        let Some(bin) = env_file(BIN_ENV).or_else(|| super::fast_bridge::find_program("nexus-browse", self.bundled_bin())) else {
            return Ok(unavailable(
                "The nexus-browse program was not found next to NEXUS Desktop.",
            ));
        };
        let Some(chromium) = find_chromium() else {
            return Ok(unavailable(
                "No Chromium was found. Install Chromium, or set NEXUS_CHROMIUM to the browser's full path.",
            ));
        };
        // SECURITY: the sites leave this computer, so the start follows Offline Mode (NIST SC-7): on = the
        // question says this run is a one-time exception; unreadable = nothing starts (CWE-636). A run whose every
        // site has a private address stays on this computer or network and needs no exception.
        let leaves = plan.hosts.iter().any(|h| !plan.private.iter().any(|(p, _)| p == h));
        let offline = if leaves {
            match self.offline_state().await {
                OfflineState::Off => false,
                OfflineState::On => true,
                OfflineState::Unreadable => {
                    return Ok(unavailable(
                        "The runtime did not say whether Offline Mode is on, so the browser agent did not start. Restart the Runtime on Home and try again.",
                    ))
                }
            }
        } else {
            false
        };
        // One run at a time: reserve the slot before the dialog (a second start while asking is refused).
        let id = crate::rng::random_hex(8).map_err(|_| BridgeError::new(ErrorCode::Internal, "random"))?;
        {
            let mut s = slot().lock().unwrap_or_else(|e| e.into_inner());
            if s.as_ref().is_some_and(|s| matches!(s.view.state, "asking" | "running")) {
                return Ok(
                    json!({ "ok": false, "error": "A browser agent run is already going. Stop it first.", "code": "E_BUSY" }),
                );
            }
            *s = Some(Slot {
                view: RunView {
                    id: id.clone(),
                    state: "asking",
                    task: plan.task.clone(),
                    hosts: plan.hosts.clone(),
                    model: model.clone(),
                    started_at: (self.deps.now)(),
                    request: request.as_ref().map(|r| r.id.clone()),
                    ..RunView::default()
                },
                stop: None,
            });
        }
        let mut detail = Vec::new();
        if request.is_some() {
            // SECURITY: the person must know that these are not their own words, and where the answer goes (CWE-451,
            // CWE-359).
            detail.push(
                "An agent on this computer asks for this run and wrote the task below. The answer goes back to that agent; the pages and steps do not."
                    .to_string(),
            );
        }
        detail.extend([
            format!("Task: {}", crate::describe::quote(&plan.task, crate::describe::FULL)),
            format!(
                "Sites it may visit: {}",
                crate::describe::quote(&plan.hosts.join(", "), crate::describe::FULL)
            ),
            format!(
                "Start page: {}",
                plan.start_url
                    .as_deref()
                    .map_or("none (the agent opens a listed site)".into(), |u| {
                        crate::describe::quote(u, crate::describe::FULL)
                    })
            ),
        ]);
        for (h, a) in &plan.private {
            detail.push(format!(
                "Private address: {} = {} (a server on this computer or your network)",
                crate::describe::quote(h, 253),
                a
            ));
        }
        if plan.allow_http {
            detail.push("Plain http:// is allowed (pages are not encrypted).".into());
        }
        detail.push(format!(
            "Model: {} on the NEXUS runtime; at most {} steps and {} minutes.",
            crate::describe::quote(&model, 128),
            plan.max_steps,
            plan.max_minutes
        ));
        if plan.read_menus && plan.start_url.is_some() {
            // NTI-134: the person is told before the start that the agent opens pages by itself (NIST AU-2).
            detail.push(
                "Before its first step it reads up to 60 pages of the start page's site by itself, to find pages behind menus. It only reads: nothing is clicked, typed or sent."
                    .into(),
            );
        }
        if offline {
            detail.push("Offline Mode is on: starting this run is a one-time exception for the sites above.".into());
        }
        detail.push(
            "Every form that sends data, sign-in, purchase, download or password asks you again. Other sites stay blocked.".into(),
        );
        let mut body = json!({
            "task": plan.task, "hosts": plan.hosts, "startUrl": plan.start_url, "allowHttp": plan.allow_http,
            "private": plan.private.iter().map(|(h, a)| json!({"host": h, "address": a.to_string()})).collect::<Vec<_>>(),
            "model": model, "maxSteps": plan.max_steps, "maxMinutes": plan.max_minutes, "readMenus": plan.read_menus,
        });
        if let Some(r) = &request {
            body["requestId"] = json!(r.id);
        }
        let title = if request.is_some() {
            "An agent asks for a browser run. Let the browser agent work on these sites?"
        } else {
            "Let the browser agent work on these sites?"
        };
        let req = ApprovalRequest {
            action: "browse.start".into(),
            target: utf16_prefix(&plan.hosts.join(", "), 200),
            title: title.into(),
            detail,
            body,
            allow_label: Some("Start".into()),
        };
        // SECURITY: only the person's "Start" in the native dialog starts a run (CWE-862, NIST AC-3).
        let answer = self.deps.approvals.request(&req).await;
        let answer = match answer {
            Ok(a) => a,
            Err(e) => {
                update(&id, |v| v.state = "declined");
                return Err(e);
            }
        };
        if answer.decision != Decision::Allowed {
            update(&id, |v| v.state = "declined");
            // Cancel is the person's no, and the agent learns it at once; without an answer the request keeps waiting
            // (the same rule as for held tool calls, NTI-86).
            if let (Some(r), Decision::Declined) = (&request, answer.decision) {
                self.tell_agent(&r.id, "declined", Value::Null).await;
            }
            return Ok(declined(answer.decision, "The browser agent did not start."));
        }
        if let Some(r) = &request {
            // SECURITY: one yes is one run: the proxy marks a request as started once, and a request that ran out or
            // was answered meanwhile starts nothing (CWE-294, CWE-367).
            if !self.tell_agent(&r.id, "running", Value::Null).await {
                let gone = "This request ran out or was answered already, so nothing was started.";
                update(&id, |v| {
                    v.state = "failed";
                    v.error = Some(gone.into());
                });
                return Ok(unavailable(gone));
            }
        }
        let no_sandbox = running_as_root() && std::env::var(NO_SANDBOX_ENV).is_ok_and(|v| v == "1");
        let endpoint = format!("http://127.0.0.1:{}", runtime.port);
        let args = browse_args(&plan, &endpoint, &model, &chromium, no_sandbox);
        let mut cmd = tokio::process::Command::new(&bin);
        // SECURITY: fixed argument list, cleared environment, no shell (CWE-78, CWE-214, CWE-526).
        cmd.args(&args)
            .env_clear()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(_) => {
                update(&id, |v| {
                    v.state = "failed";
                    v.error = Some("nexus-browse did not start.".into());
                });
                if let Some(r) = &request {
                    self.tell_agent(&r.id, "failed", Value::Null).await;
                }
                return Ok(unavailable("nexus-browse did not start."));
            }
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let view = {
            let mut s = slot().lock().unwrap_or_else(|e| e.into_inner());
            match s.as_mut().filter(|s| s.view.id == id) {
                Some(s) => {
                    s.view.state = "running";
                    s.stop = Some(tx);
                    s.view.to_value()
                }
                None => Value::Null,
            }
        };
        // The program ends by itself: its minutes, then at most two model replies (the one that had started and the last
        // question, NTI-156). Past that, and ten minutes for questions to the person, it is stopped (CWE-400).
        let limit = Duration::from_secs(u64::from(plan.max_minutes) * 60 + 2 * REPLY_SECS + 10 * 60);
        let me = Arc::clone(self);
        tokio::spawn(async move { me.browse_watch(child, id, rx, limit).await });
        Ok(json!({ "ok": true, "run": view }))
    }

    /// Reads the program's questions and report until it ends, is stopped, or runs out of time.
    async fn browse_watch(
        self: Arc<Self>,
        mut child: tokio::process::Child,
        id: String,
        mut stop: tokio::sync::oneshot::Receiver<()>,
        limit: Duration,
    ) {
        let (Some(stdout), Some(mut stdin)) = (child.stdout.take(), child.stdin.take()) else {
            let _ = child.start_kill();
            update(&id, |v| v.state = "failed");
            return;
        };
        // The program's own error line (fixed, short texts), kept for the window.
        let stderr = child.stderr.take();
        let err_task = tokio::spawn(async move {
            let mut last = String::new();
            if let Some(e) = stderr {
                let mut r = tokio::io::BufReader::new(e);
                while let Ok(Some(l)) = read_line_capped(&mut r, 4096).await {
                    if !l.trim().is_empty() {
                        last = l;
                    }
                }
            }
            crate::describe::quote(last.trim_start_matches("nexus-browse: "), 300)
        });
        let mut out = tokio::io::BufReader::new(stdout);
        let deadline = tokio::time::Instant::now() + limit;
        let mut questions = 0usize;
        let mut ended_by: Option<&'static str> = None;
        loop {
            let line = tokio::select! {
                l = read_line_capped(&mut out, MAX_LINE_BYTES) => l,
                _ = &mut stop => { ended_by = Some("stopped"); break; }
                _ = tokio::time::sleep_until(deadline) => { ended_by = Some("time"); break; }
            };
            let Ok(Some(line)) = line else {
                if line.is_err() {
                    ended_by = Some("bad_output");
                }
                break;
            };
            let Ok(v) = serde_json::from_str::<Value>(&line) else {
                ended_by = Some("bad_output");
                break;
            };
            match v.get("type").and_then(Value::as_str) {
                Some("approval") => {
                    questions += 1;
                    let n = v.get("n").and_then(Value::as_u64).unwrap_or(0);
                    let mut allow = false;
                    if questions > MAX_QUESTIONS {
                        ended_by = Some("too_many_questions");
                        break;
                    }
                    if let Some(q) = parse_question(&v) {
                        let req = ApprovalRequest {
                            action: "browse.approve".into(),
                            target: utf16_prefix(&format!("{} on {}", q.kind, site_of(&q.url)), 200),
                            title: format!("Let the browser agent {} on {}?", q.verb, crate::describe::quote(&site_of(&q.url), 253)),
                            detail: vec![
                                format!("Page: {}", crate::describe::quote(&q.url, crate::describe::FULL)),
                                format!("Element (page text): {}", crate::describe::quote(&q.element, crate::describe::FULL)),
                                format!("Detail (page data): {}", crate::describe::quote(&q.detail, crate::describe::FULL)),
                                "This allows this one action only. Text on the page comes from the site, not from NEXUS. Typed values are not shown.".into(),
                            ],
                            body: json!({ "runId": id, "n": q.n, "kind": q.kind, "url": q.url, "element": q.element, "detail": q.detail }),
                            allow_label: Some("Allow once".into()),
                        };
                        update(&id, |v| v.questions += 1);
                        // SECURITY: only the person's "Allow once" in the native dialog allows the action
                        // (CWE-862). The run can still be stopped while the dialog is open: Stop declines the open
                        // question through the inbox, so the dialog closes (where the platform allows) and the
                        // refusal is recorded, instead of a dropped question staying on screen where a later click
                        // would look like consent (CWE-451, NIST AU-2). `biased` polls the question first, so it is
                        // in the inbox before Stop is looked at.
                        let ask = self.deps.approvals.request(&req);
                        tokio::pin!(ask);
                        let answer = tokio::select! {
                            biased;
                            a = &mut ask => a.ok(),
                            _ = &mut stop => {
                                ended_by = Some("stopped");
                                self.decline_open("browse.approve");
                                ask.await.ok()
                            }
                        };
                        if ended_by.is_some() {
                            break;
                        }
                        allow = answer.is_some_and(|a| a.decision == Decision::Allowed);
                        if allow {
                            update(&id, |v| v.allowed += 1);
                        }
                    }
                    // A malformed question is answered "no" (fail closed, CWE-20).
                    let reply = format!("{}\n", json!({ "n": n, "approve": allow }));
                    if stdin.write_all(reply.as_bytes()).await.is_err() || stdin.flush().await.is_err() {
                        break;
                    }
                }
                Some("report") => {
                    let report = v.get("report").cloned().filter(Value::is_object);
                    update(&id, |v| v.report = report);
                }
                _ => {
                    ended_by = Some("bad_output");
                    break;
                }
            }
        }
        if ended_by.is_some() {
            let _ = child.start_kill();
        }
        let status = tokio::time::timeout(Duration::from_secs(15), child.wait()).await;
        if status.is_err() {
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
        let err = err_task.await.unwrap_or_default();
        let ended = self.browse_finish(&id, ended_by, err);
        // NTI-110: the agent that asked gets the answer. Nothing is lost for the person when the proxy is gone.
        if let Some((request, state, run)) = ended {
            self.tell_agent(&request, state, super::browse_requests_bridge::outcome(&run))
                .await;
        }
    }

    /// Writes the final state of run `id` into the slot. Returns the agent's request, the state and the run's view when
    /// an agent asked for this run.
    fn browse_finish(
        &self,
        id: &str,
        ended_by: Option<&'static str>,
        err: String,
    ) -> Option<(String, &'static str, Value)> {
        // One lock for the final state and the stop handle (update() holds the lock while its closure runs).
        let mut g = slot().lock().unwrap_or_else(|e| e.into_inner());
        let s = g.as_mut().filter(|s| s.view.id == id)?;
        {
            let v = &mut s.view;
            v.state = match ended_by {
                Some("stopped") => "stopped",
                None if v.report.is_some() => "done",
                _ => "failed",
            };
            v.error = match ended_by {
                Some("stopped") => None,
                Some("time") => Some("The run took too long and was stopped.".into()),
                Some("too_many_questions") => Some("The run asked too many questions and was stopped.".into()),
                Some(_) => {
                    Some("nexus-browse sent something this app does not understand; the run was stopped.".into())
                }
                None if v.report.is_none() => Some(if err.is_empty() {
                    "The run ended without a report.".into()
                } else {
                    err
                }),
                None => None,
            };
        }
        s.stop = None;
        let request = s.view.request.clone()?;
        Some((request, s.view.state, s.view.to_value()))
    }

    /// `browse.status`: the current or last run.
    pub(super) async fn browse_status(&self) -> Result<Value, BridgeError> {
        let s = slot().lock().unwrap_or_else(|e| e.into_inner());
        Ok(json!({ "ok": true, "run": s.as_ref().map(|s| s.view.to_value()) }))
    }

    /// Declines every open confirmation of `action` through the inbox (declining never grants anything).
    fn decline_open(&self, action: &str) {
        for p in self.deps.approvals.pending().iter().filter(|p| p.action == action) {
            self.deps.approvals.decline(&p.id);
        }
    }

    /// `browse.stop`: stops the running program, or declines the open "Start" question (always allowed: stopping
    /// and declining are safe).
    pub(super) async fn browse_stop(&self) -> Result<Value, BridgeError> {
        let (tx, asking) = {
            let mut g = slot().lock().unwrap_or_else(|e| e.into_inner());
            match g.as_mut() {
                Some(s) => (s.stop.take(), s.view.state == "asking"),
                None => (None, false),
            }
        };
        match tx {
            Some(tx) => {
                let _ = tx.send(());
                Ok(json!({ "ok": true }))
            }
            None if asking => {
                self.decline_open("browse.start");
                Ok(json!({ "ok": true }))
            }
            None => Ok(json!({ "ok": false, "error": "No browser agent run is going.", "code": "E_UNAVAILABLE" })),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_requests_are_checked_field_by_field() {
        let ok = check_start(&json!({
            "task": "Find the opening hours",
            "hosts": ["Shop.Example", "*.docs.example", "shop.example"],
            "startUrl": "https://www.docs.example/hours",
            "maxSteps": 20
        }))
        .unwrap();
        assert_eq!(ok.hosts, vec!["shop.example", "*.docs.example"]);
        assert_eq!(ok.start_url.as_deref(), Some("https://www.docs.example/hours"));
        assert_eq!((ok.max_steps, ok.max_minutes), (20, DEFAULT_MINUTES));
        assert!(!ok.allow_http && ok.private.is_empty() && ok.model.is_none());
        // NTI-134: reading the menus first is on unless the window says false; only true or false is taken.
        assert!(ok.read_menus);
        let off = check_start(&json!({"task": "x", "hosts": ["a.example"], "readMenus": false})).unwrap();
        assert!(!off.read_menus);
        assert!(check_start(&json!({"task": "x", "hosts": ["a.example"], "readMenus": "no"})).is_err());
        assert!(check_start(&json!({"task": "x", "hosts": ["a.example"], "readMenus": 0})).is_err());
        let bad = |v: Value| check_start(&v).is_err();
        assert!(bad(json!({"task": "x", "hosts": ["a.example"], "extra": 1})));
        assert!(bad(json!({"task": " ", "hosts": ["a.example"]})));
        assert!(!bad(json!({"task": "é".repeat(4_000), "hosts": ["a.example"]})));
        assert!(bad(json!({"task": "é".repeat(4_001), "hosts": ["a.example"]})));
        assert!(bad(json!({"task": "a\u{1b}[2J", "hosts": ["a.example"]})));
        assert!(bad(json!({"task": "x", "hosts": []})));
        assert!(bad(json!({"task": "x", "hosts": ["10.0.0.1"]})));
        assert!(bad(json!({"task": "x", "hosts": ["a.example:8080"]})));
        let nine: Vec<String> = (0..9).map(|i| format!("h{i}.example")).collect();
        assert!(bad(json!({"task": "x", "hosts": nine})));
        assert!(bad(
            json!({"task": "x", "hosts": ["a.example"], "startUrl": "https://evil.example/"})
        ));
        assert!(bad(
            json!({"task": "x", "hosts": ["a.example"], "startUrl": "http://a.example/"})
        ));
        assert!(bad(
            json!({"task": "x", "hosts": ["a.example"], "startUrl": "https://u:p@a.example/"})
        ));
        assert!(bad(
            json!({"task": "x", "hosts": ["a.example"], "startUrl": "javascript:alert(1)"})
        ));
        assert!(bad(
            json!({"task": "x", "hosts": ["a.example"], "private": [{"host": "b.example", "address": "127.0.0.1:80"}]})
        ));
        assert!(bad(
            json!({"task": "x", "hosts": ["*.a.example"], "private": [{"host": "*.a.example", "address": "127.0.0.1:80"}]})
        ));
        assert!(bad(
            json!({"task": "x", "hosts": ["a.example"], "private": [{"host": "a.example", "address": "localhost:80"}]})
        ));
        assert!(bad(
            json!({"task": "x", "hosts": ["a.example"], "model": "m; rm -rf /"})
        ));
        assert!(bad(json!({"task": "x", "hosts": ["a.example"], "maxSteps": 0})));
        assert!(bad(json!({"task": "x", "hosts": ["a.example"], "maxSteps": 51})));
        for minutes in [json!(0), json!(61), json!(2.5), json!("5"), json!(-1)] {
            assert!(bad(json!({"task": "x", "hosts": ["a.example"], "maxMinutes": minutes})));
        }
        assert!(bad(json!({"task": "x", "hosts": ["a.example"], "allowHttp": "yes"})));
        let http = check_start(&json!({
            "task": "x", "hosts": ["shop.test"], "startUrl": "http://shop.test:8080/", "allowHttp": true,
            "private": [{"host": "shop.test", "address": "127.0.0.1:8080"}]
        }))
        .unwrap();
        assert_eq!(
            http.private,
            vec![("shop.test".to_string(), "127.0.0.1:8080".parse().unwrap())]
        );
    }

    #[test]
    fn the_argument_list_is_fixed_and_complete() {
        let plan = check_start(&json!({
            "task": "--deny-all is just text", "hosts": ["shop.test"], "startUrl": "http://shop.test/", "allowHttp": true,
            "private": [{"host": "shop.test", "address": "127.0.0.1:9"}], "maxSteps": 4, "maxMinutes": 30
        }))
        .unwrap();
        let wide = check_start(&json!({"task": "x", "hosts": ["*.a.example", "b.example", "*.b.example"]})).unwrap();
        let w = browse_args(&wide, "http://127.0.0.1:11436", "m-1", Path::new("/opt/chrome"), false);
        let allowed: Vec<&str> = w.iter().filter_map(|x| x.strip_prefix("--allow=")).collect();
        assert_eq!(
            allowed,
            ["*.a.example", "a.example", "b.example", "*.b.example"],
            "a wildcard covers its own name"
        );
        let a = browse_args(&plan, "http://127.0.0.1:11436", "m-1", Path::new("/opt/chrome"), false);
        assert_eq!(a[0], "--approval-pipe");
        // The task is always the value of --task, never read as a flag.
        assert_eq!(a[1], "--task=--deny-all is just text");
        for want in [
            "--allow=shop.test",
            "--start=http://shop.test/",
            "--allow-http",
            "--private=shop.test=127.0.0.1:9",
            "--endpoint=http://127.0.0.1:11436",
            "--model=m-1",
            "--chromium=/opt/chrome",
            "--max-steps=4",
            "--max-seconds=1800",
            "--model-timeout=600",
        ] {
            assert!(a.iter().any(|x| x == want), "{want} in {a:?}");
        }
        assert!(!a.iter().any(|x| x == "--insecure-no-sandbox"));
        assert!(browse_args(&plan, "e", "m", Path::new("/c"), true)
            .iter()
            .any(|x| x == "--insecure-no-sandbox"));
        // NTI-134: `--no-scout` is passed only when the person turned the page reading off.
        assert!(!a.iter().any(|x| x == "--no-scout"));
        let mut quiet = plan.clone();
        quiet.read_menus = false;
        let b = browse_args(&quiet, "e", "m", Path::new("/c"), false);
        assert_eq!(b.iter().filter(|x| *x == "--no-scout").count(), 1, "{b:?}");
    }

    #[test]
    fn questions_are_parsed_strictly() {
        let q = parse_question(&json!({"type": "approval", "n": 2, "kind": "form_submit", "url": "https://a.example/x", "element": "[3] button \"Send\"", "detail": "POST /contact"})).unwrap();
        assert_eq!((q.n, q.kind, q.verb), (2, "form_submit", "send a form"));
        assert!(parse_question(&json!({"n": 1, "kind": "rm_rf", "url": "", "element": "", "detail": ""})).is_none());
        assert!(parse_question(&json!({"n": "1", "kind": "login", "url": "", "element": "", "detail": ""})).is_none());
        assert!(
            parse_question(&json!({"n": 1, "kind": "login", "url": "x".repeat(401), "element": "", "detail": ""}))
                .is_none()
        );
        assert_eq!(site_of("https://Shop.Example:8443/a"), "shop.example");
        assert_eq!(site_of("not a url"), "this site");
    }

    #[tokio::test]
    async fn long_lines_are_refused_not_buffered() {
        let data = format!("{}\nshort\n", "x".repeat(5000));
        let mut r = tokio::io::BufReader::new(data.as_bytes());
        assert!(read_line_capped(&mut r, 4096).await.is_err());
        let mut r = tokio::io::BufReader::new("one\ntwo".as_bytes());
        assert_eq!(read_line_capped(&mut r, 16).await.unwrap().as_deref(), Some("one"));
        assert_eq!(read_line_capped(&mut r, 16).await.unwrap().as_deref(), Some("two"));
        assert_eq!(read_line_capped(&mut r, 16).await.unwrap(), None);
    }
}
