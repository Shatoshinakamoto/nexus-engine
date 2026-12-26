// =============================================================================
// File: crates/nexus-proxy/src/bin/nexus-browse.rs
// Purpose: `nexus-browse` (NTI-10) — run the native browser agent from the terminal:
//            nexus-browse --task "What is the price of the Blue Lamp?" \
//                         --start https://shop.example/ --allow shop.example \
//                         --model qwen2.5-7b-instruct-q4_k_m --chromium /path/to/chrome-headless-shell
//          A local model (an OpenAI-compatible server on loopback, by default the native
//          `nexus-runtime serve`) picks one action per step; the agent runs it in a fresh,
//          throw-away headless browser behind the CAP-306 egress proxy.
// Inputs:  CLI flags (task, start URL, allowed hosts, model endpoint + name, budgets);
//          the person's yes/no answers on the controlling terminal (/dev/tty), or, with
//          --approval-pipe (NTI-78, NEXUS Desktop), from the parent program over stdin.
// Outputs: the run report as JSON on stdout (and, with --report, in a new 0600 file);
//          approval questions and warnings on stderr (on stdout as JSON lines with
//          --approval-pipe); exit codes below.
// Trust boundaries: web pages and the model's replies are untrusted; the person at the
//          terminal is the only one who can approve a risky action.
// Security controls:
//   - NIST AC-3 / CWE-918: only hosts given with --allow are reachable (the broker's proxy
//     enforces it on every connection, also for redirects and sub-resources).
//   - OWASP LLM06 / NIST AC-6: form posts, logins, purchases, downloads, password typing and
//     page-script writes need a "yes" typed on /dev/tty for that one action (a signed
//     single-use card underneath). No terminal, or --deny-all: every such action is refused.
//   - CWE-150 / CWE-451: page text shown in a question has control, zero-width and
//     direction-changing characters removed before it reaches the terminal.
//   - CWE-22 / CWE-732: downloads go only to --download-dir, which must be a real directory
//     closed to other users (0700); files are named by a random id, never by the site.
//   - CWE-532: typed passwords appear as *** in the report; nothing is logged elsewhere.
//   - NTI-77 --memory: the folder must be 0700 and not a link (CWE-59, CWE-732); it holds only hashes of pages and
//     steps (no page text, URLs, typed text or task text); replayed steps pass the same approval checks.
//   - NTI-78 pipe mode: a question names its number; only the exact answer `{"n":N,"approve":true}`
//     for that number allows the action; anything else (no answer, a longer or malformed line,
//     another number, a closed pipe) refuses it (fail closed, NIST AC-3). The pipe belongs to the
//     parent that started this program (NEXUS Desktop), which asks the person in a native dialog.
// Platform: Linux and macOS. The broker talks to Chromium over the DevTools pipe (file descriptors 3 and 4),
//          which it has on Unix only; on Windows the program says so and ends before it does anything else.
// Dependencies: nexus_proxy::mcp_nx::{browser, browser_agent, browser_memory}, clap (workspace), serde_json.
// =============================================================================

use clap::Parser;
use nexus_proxy::mcp_nx::approval::ApprovalCard;
use nexus_proxy::mcp_nx::browser::{
    BrowserConfig, BrowserSession, EgressPolicy, Resolver, SystemResolver,
};
use nexus_proxy::mcp_nx::browser_agent::{
    display_safe, run_task_with_memory, AgentConfig, ApprovalRequest, Approver, Budgets,
    CardApprover, DenyAll, LoopbackPlanner, RiskKind, MAX_TASK_CHARS,
};
use nexus_proxy::mcp_nx::browser_memory::RouteMemory;
use nexus_proxy::mcp_nx::browser_pick;
use nexus_proxy::mcp_nx::McpNxError;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "nexus-browse",
    about = "Run the native NEXUS browser agent on allowed sites with a local model (risky actions need your yes)",
    after_help = "Runs on Linux and macOS. On Windows, run it inside WSL.",
    version
)]
struct Cli {
    /// What to do, in plain words (at most 4,000 characters).
    #[arg(long, required_unless_present = "pick_pipe", default_value = "")]
    task: String,
    /// First page to open (must be on an allowed host).
    #[arg(long)]
    start: Option<String>,
    /// Host the browser may reach: `example.com` or `*.example.com`. Repeatable; at least one.
    #[arg(long = "allow", required = true)]
    allow: Vec<String>,
    /// Also allow plain `http://` (default: HTTPS only).
    #[arg(long)]
    allow_http: bool,
    /// Operator-approved private address for one allowed host: `HOST=IP:PORT` (e.g. a dev server on
    /// loopback). Repeatable. The host must also be given with --allow.
    #[arg(long = "private")]
    private: Vec<String>,
    /// Model server (plain http on loopback only).
    #[arg(long, default_value = "http://127.0.0.1:11436")]
    endpoint: String,
    /// Model name on that server.
    #[arg(long, required_unless_present = "pick_pipe", default_value = "")]
    model: String,
    /// Chromium or chrome-headless-shell binary (absolute path). Also read from NEXUS_CHROMIUM.
    #[arg(long, env = "NEXUS_CHROMIUM")]
    chromium: PathBuf,
    /// Most steps (model calls), 1-50.
    #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u16).range(1..=50))]
    max_steps: u16,
    /// Most seconds for the whole run, 10-3600.
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(10..=3600))]
    max_seconds: u64,
    /// Most seconds for one model reply, 5-1800.
    #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u64).range(5..=1800))]
    model_timeout: u64,
    /// Folder for approved downloads (created 0700 if missing; must not be open to other users).
    /// Without it every download is refused.
    #[arg(long)]
    download_dir: Option<PathBuf>,
    /// Also write the JSON report to this new file (0600; an existing file is never overwritten).
    #[arg(long)]
    report: Option<PathBuf>,
    /// Refuse every risky action without asking (for unattended runs).
    #[arg(long)]
    deny_all: bool,
    /// Ask approvals over stdin/stdout instead of the terminal (NEXUS Desktop starts this program and
    /// shows each question in a native dialog). Each question is one JSON line on stdout; the answer is one JSON
    /// line on stdin; the report is the last stdout line, as `{"type":"report","report":{...}}`.
    #[arg(long, conflicts_with = "deny_all")]
    approval_pipe: bool,
    /// Show the --start page as a picture and tell what lies where a person points (NEXUS Desktop starts this).
    /// Commands and answers are JSON lines on stdin and stdout. No model, no task, no clicks, no typing.
    #[arg(long, requires = "start", conflicts_with_all = ["task", "model", "approval_pipe", "deny_all", "download_dir", "report", "memory"])]
    pick_pipe: bool,
    /// Turn off Chromium's sandbox. INSECURE — DEV ONLY: needed only when running as root in a
    /// throw-away container, where Chromium will not start with its sandbox.
    #[arg(long)]
    insecure_no_sandbox: bool,
    /// Route memory folder (created 0700; must not be a link or open to other users). Pages and steps are
    /// kept as hashes in a screen atlas; a task run before walks its known route without model calls, and the
    /// model answers on the page it answered on last time. Typed text, form submits and risky clicks are never
    /// replayed.
    #[arg(long)]
    memory: Option<PathBuf>,
    /// With --memory: forget this task's remembered answer page first (for example after a wrong answer).
    #[arg(long, requires = "memory")]
    forget_route: bool,
}

/// Exit codes: 0 done, 1 run error, 2 bad arguments, 3 stopped by a budget, 4 model or browser error.
const EXIT_RUN: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_BUDGET: u8 = 3;
const EXIT_BACKEND: u8 = 4;

fn main() -> ExitCode {
    // SECURITY (NTI-92): install the workspace aws-lc-rs TLS provider before any HTTPS/TLS client exists, so every
    // connection offers the hybrid X25519MLKEM768 group first (FIPS 203); reqwest has no ring fallback any more.
    nexus_tls::install_default_provider();
    // On a system where the agent cannot run, that is the answer also when flags are missing or wrong:
    // nobody should correct flags for it. `--help` and `--version` still work.
    let cli = match (Cli::try_parse(), platform_problem(cfg!(unix))) {
        (Ok(cli), _) => cli,
        (Err(e), Some(why)) if e.use_stderr() => {
            eprintln!("nexus-browse: {why}");
            return ExitCode::from(EXIT_BACKEND);
        }
        (Err(e), _) => e.exit(),
    };
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err((code, msg)) => {
            // SECURITY: fixed, short messages; no page content or secrets (CWE-209).
            eprintln!("nexus-browse: {msg}");
            ExitCode::from(code)
        }
    }
}

fn usage(msg: &str) -> (u8, String) {
    (EXIT_USAGE, msg.to_string())
}

/// Why the browser agent cannot run on this system; `None` where it can.
/// `unix`: `cfg!(unix)`, a parameter so that both answers are tested on every system.
fn platform_problem(unix: bool) -> Option<&'static str> {
    (!unix).then_some(
        "the browser agent does not run on Windows yet: it controls Chromium over a pipe that NEXUS has on Linux and macOS only. Run nexus-browse inside WSL, with a Chromium installed there",
    )
}

/// The message for a browser that did not start: the broker's reason and what to check.
/// `root`: this process is root and Chromium's sandbox is on, which Chromium refuses.
///
/// # Security
/// The broker's reasons are fixed texts (no page content, no output of the browser; CWE-209).
fn start_problem(reason: &McpNxError, root: bool) -> String {
    let check = if root {
        "Chromium does not start as root with its sandbox on: run nexus-browse as your normal user"
    } else {
        "check that --chromium is a Chromium, Chrome or chrome-headless-shell program that starts on this computer"
    };
    format!("the browser did not start ({reason}); {check}")
}

/// True when this process runs as root.
fn is_root() -> bool {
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

/// Checks one `--allow` entry: lower-case DNS name, optional leading `*.`, no ports, no IP literals.
///
/// # Security
/// Allow-list entries are exact names or suffixes only (CWE-918); IP literals are refused so an entry cannot
/// open a private range.
fn valid_host(h: &str) -> bool {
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

/// Builds the egress policy from the flags.
fn policy(cli: &Cli) -> Result<EgressPolicy, (u8, String)> {
    let mut allow = Vec::new();
    for a in &cli.allow {
        let a = a.trim().to_ascii_lowercase();
        if !valid_host(&a) {
            return Err(usage(
                "--allow takes a host name like example.com or *.example.com",
            ));
        }
        allow.push(a);
    }
    let mut private = Vec::new();
    for p in &cli.private {
        let (host, addr) = p
            .split_once('=')
            .ok_or_else(|| usage("--private takes HOST=IP:PORT"))?;
        let host = host.trim().to_ascii_lowercase();
        let addr: SocketAddr = addr
            .trim()
            .parse()
            .map_err(|_| usage("--private takes HOST=IP:PORT"))?;
        // SECURITY: a private exception only for a host the person also allowed (NIST AC-3).
        if host.starts_with("*.") || !allow.contains(&host) {
            return Err(usage(
                "--private host must also be given (exactly) with --allow",
            ));
        }
        private.push((host, addr));
    }
    Ok(EgressPolicy {
        allow_domains: allow,
        allow_plain_http: cli.allow_http,
        private_exceptions: private,
    })
}

/// System DNS, except that a host given with `--private` resolves to exactly its approved address (so a dev
/// server name needs no DNS entry, and `localhost` does not also resolve to an address that was not approved).
///
/// # Security
/// Only the operator's own `--private` entries are pinned; every other name goes to system DNS and the broker's
/// private-address refusal still applies to it (CWE-918, DNS rebinding).
struct PinnedResolver(BTreeMap<String, IpAddr>);

impl Resolver for PinnedResolver {
    fn resolve(&self, host: &str, port: u16) -> Vec<IpAddr> {
        match self.0.get(host) {
            Some(ip) => vec![*ip],
            None => SystemResolver.resolve(host, port),
        }
    }
}

/// Creates (0700) or checks the download folder.
///
/// # Security
/// Refuses a symlink or a folder other users can open (CWE-59, CWE-732), so a downloaded file cannot land
/// somewhere the person did not choose or be read by another account.
fn download_dir(p: &Path) -> Result<PathBuf, (u8, String)> {
    match std::fs::symlink_metadata(p) {
        Err(_) => {
            #[allow(unused_mut)]
            let mut b = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(p)
                .map_err(|_| usage("cannot create --download-dir"))?;
        }
        Ok(m) => {
            if !m.is_dir() || m.file_type().is_symlink() {
                return Err(usage("--download-dir must be a folder (not a link)"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if m.permissions().mode() & 0o077 != 0 {
                    return Err(usage(
                        "--download-dir must be closed to other users (chmod 700)",
                    ));
                }
            }
        }
    }
    std::fs::canonicalize(p).map_err(|_| usage("cannot open --download-dir"))
}

/// Asks the person at the controlling terminal; `None` (refuse) unless they type yes.
///
/// # Security
/// Reads /dev/tty, not stdin, so a piped script or file cannot answer for the person (OWASP LLM06). The answer
/// line is read with a size cap (CWE-400). Page-supplied text is made display-safe first (CWE-150, CWE-451).
fn ask_tty(card: &ApprovalCard, req: &ApprovalRequest) -> Option<ApprovalCard> {
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .ok()?;
    let _ = writeln!(
        tty,
        "\nApproval needed: {} on {}\n  element (page text): {}\n  detail (page data):  {}\n  card:    {} (one use, expires in 5 minutes)\nAllow this one action? Type yes to allow; anything else refuses: ",
        req.kind.as_str(),
        display_safe(&req.url, 300),
        display_safe(&req.element, 200),
        display_safe(&req.detail, 300),
        &card.id[..card.id.len().min(8)],
    );
    let mut line = String::new();
    let mut r = std::io::BufReader::new(tty).take(64);
    r.read_line(&mut line).ok()?;
    matches!(line.trim().to_ascii_lowercase().as_str(), "yes" | "y").then(|| card.clone())
}

/// NTI-78: asks the parent program over the pipes; `None` (refuse) unless it answers yes for this question.
///
/// # Security
/// The question carries display-safe page text only (CWE-150, CWE-451) and the first 8 characters of the card id
/// (the card itself never leaves this process). The answer is read with a 256-byte cap (CWE-400) and must name
/// this question's number; any other line, or a closed pipe, refuses (fail closed, NIST AC-3).
fn ask_pipe(n: &mut u64, card: &ApprovalCard, req: &ApprovalRequest) -> Option<ApprovalCard> {
    *n += 1;
    let q = serde_json::json!({
        "type": "approval",
        "n": *n,
        "kind": req.kind.as_str(),
        "url": display_safe(&req.url, 300),
        "element": display_safe(&req.element, 200),
        "detail": display_safe(&req.detail, 300),
        "card": &card.id[..card.id.len().min(8)],
    });
    {
        let mut out = std::io::stdout().lock();
        writeln!(out, "{q}").ok()?;
        out.flush().ok()?;
    }
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .take(256)
        .read_line(&mut line)
        .ok()?;
    let v: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    (v["n"].as_u64() == Some(*n) && v["approve"] == serde_json::Value::Bool(true))
        .then(|| card.clone())
}

fn run(cli: Cli) -> Result<u8, (u8, String)> {
    // First of all, so that nobody corrects flags or makes folders for a program that cannot run here.
    if let Some(why) = platform_problem(cfg!(unix)) {
        return Err((EXIT_BACKEND, why.to_string()));
    }
    if !cli.pick_pipe && (cli.task.trim().is_empty() || cli.task.chars().count() > MAX_TASK_CHARS) {
        return Err(usage("--task must be 1 to 4,000 characters"));
    }
    if !cli.chromium.is_absolute() {
        return Err(usage("--chromium must be an absolute path"));
    }
    let pol = policy(&cli)?;
    let dl = cli.download_dir.as_deref().map(download_dir).transpose()?;
    // NTI-77: the route memory is opened before the browser starts, so a bad folder is a usage error.
    let mut memory = match &cli.memory {
        Some(dir) => Some(RouteMemory::open(dir).map_err(|_| {
            usage("--memory must be a folder closed to other users (chmod 700), not a link, holding a route memory")
        })?),
        None => None,
    };
    if cli.forget_route {
        if let Some(m) = memory.as_mut() {
            let had = m
                .forget(&cli.task, cli.start.as_deref())
                .map_err(|_| (EXIT_RUN, "cannot update --memory".to_string()))?;
            eprintln!(
                "nexus-browse: {}",
                if had {
                    "forgot this task's route"
                } else {
                    "no route was remembered for this task"
                }
            );
        }
    }
    if cli.insecure_no_sandbox {
        // SECURITY-WARNING: INSECURE — DEV ONLY. Chromium's sandbox is the main wall between a hostile page
        // and this account; turn it off only as root in a throw-away container.
        eprintln!("nexus-browse: WARNING: Chromium sandbox is OFF (--insecure-no-sandbox). Dev containers only.");
    }
    let cfg = BrowserConfig {
        chromium: cli.chromium.clone(),
        no_sandbox: cli.insecure_no_sandbox,
        timeout: Duration::from_secs(30),
    };
    let mut planner = match cli.pick_pipe {
        true => None,
        false => Some(
            LoopbackPlanner::new(&cli.endpoint, &cli.model, cli.model_timeout).map_err(|_| {
                usage("--endpoint must be http:// on loopback and --model a plain model name")
            })?,
        ),
    };
    let local: Vec<String> = pol
        .private_exceptions
        .iter()
        .filter(|(_, a)| a.ip().is_loopback())
        .map(|(h, _)| h.clone())
        .collect();
    let pins: BTreeMap<String, IpAddr> = pol
        .private_exceptions
        .iter()
        .map(|(h, a)| (h.clone(), a.ip()))
        .collect();
    let mut session =
        BrowserSession::launch(cfg, pol, Arc::new(PinnedResolver(pins))).map_err(|e| {
            (
                EXIT_BACKEND,
                start_problem(&e, is_root() && !cli.insecure_no_sandbox),
            )
        })?;
    let Some(planner) = planner.as_mut() else {
        // SHP-7: only looks; see browser_pick.rs for what a command can do.
        let start = cli.start.as_deref().unwrap_or("");
        return browser_pick::serve(
            &mut session,
            start,
            &local,
            std::io::stdin().lock(),
            std::io::stdout().lock(),
        )
        .map(|()| 0)
        .map_err(|_| (EXIT_BACKEND, "the browser ended".to_string()));
    };
    let agent = AgentConfig {
        budgets: Budgets {
            max_steps: usize::from(cli.max_steps),
            max_seconds: cli.max_seconds,
            ..Budgets::default()
        },
        // SECURITY: nothing is pre-approved from the command line; each risky action is asked about.
        auto_allow: BTreeSet::<RiskKind>::new(),
        download_dir: dl,
        // NTI-132: the loop guards stay on in the command (the switch exists for A/B measurements).
        loop_guards_off: false,
    };
    let tty_ok = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_ok();
    let mut card_approver;
    let mut pipe_approver;
    let mut deny = DenyAll;
    let approver: &mut dyn Approver = if cli.approval_pipe {
        let mut n = 0u64;
        pipe_approver =
            CardApprover::new(move |c: &ApprovalCard, r: &ApprovalRequest| ask_pipe(&mut n, c, r))
                .map_err(|_| (EXIT_RUN, "random source unavailable".to_string()))?;
        &mut pipe_approver
    } else if cli.deny_all || !tty_ok {
        if !cli.deny_all {
            eprintln!("nexus-browse: no terminal to ask on; every risky action will be refused.");
        }
        &mut deny
    } else {
        card_approver = CardApprover::new(ask_tty)
            .map_err(|_| (EXIT_RUN, "random source unavailable".to_string()))?;
        &mut card_approver
    };
    let report = run_task_with_memory(
        &mut session,
        planner,
        approver,
        &cli.task,
        cli.start.as_deref(),
        &agent,
        memory.as_mut(),
    )
    .map_err(|_| {
        (
            EXIT_RUN,
            "the run failed (start URL refused or browser lost)".to_string(),
        )
    })?;
    let json = serde_json::to_vec_pretty(&report).map_err(|_| (EXIT_RUN, "report".to_string()))?;
    if let Some(p) = &cli.report {
        write_new_private(p, &json)
            .map_err(|_| (EXIT_RUN, "cannot write --report (exists?)".to_string()))?;
    }
    let mut out = std::io::stdout().lock();
    if cli.approval_pipe {
        // One line, so the parent reads it like the questions.
        let line = serde_json::json!({"type": "report", "report": report}).to_string();
        let _ = out.write_all(line.as_bytes());
    } else {
        let _ = out.write_all(&json);
    }
    let _ = out.write_all(b"\n");
    Ok(match report.stop.as_str() {
        "done" => 0,
        "model_error" | "browser_error" => EXIT_BACKEND,
        _ => EXIT_BUDGET,
    })
}

/// Writes a new file readable only by its owner; never follows or replaces an existing path (CWE-59, CWE-732).
fn write_new_private(p: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(p)?;
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Windows answer, checked on every system: it names Windows and WSL and does not blame --chromium.
    #[test]
    fn windows_is_named_as_the_reason() {
        assert_eq!(platform_problem(true), None);
        let why = platform_problem(false).unwrap();
        assert!(
            why.contains("Windows") && why.contains("WSL") && !why.contains("--chromium"),
            "{why}"
        );
    }

    #[test]
    fn a_failed_start_says_why() {
        let e = McpNxError::Io("the browser ended".into());
        let plain = start_problem(&e, false);
        assert!(plain.contains("the browser ended") && plain.contains("--chromium"));
        // As root the usual reason is Chromium's own refusal; turning the sandbox off is not suggested here.
        let root = start_problem(&e, true);
        assert!(root.contains("normal user") && !root.contains("insecure"));
    }
}
