//! File: claude-rust/core/src/cli_worker.rs
//!
//! Purpose: NTI-112 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md, design in docs/research/nti62-cli-workers.md):
//! the pure and networking parts of the "external CLI" worker kind. A Develop board item can be handed to a coding
//! CLI the person already has (Qwen Code, Codex, Claude Code) while NEXUS keeps control of the task, the model
//! endpoint, the token budget, the checks and the record. This module holds:
//! - the per-tool presets (argument and environment templates with `{task}` / `{dir}` / `{base}` / `{model}`, a
//!   licence and terms note, and the advisory status checked when the preset was written; Aider is refused while
//!   CVE-2026-10175 / CVE-2026-10177 have no fixed release);
//! - the scratch task folder: a bounded copy of the project (secrets and caches left out) plus `TASK.md`, and the
//!   list of files the worker changed, with SHA-256 digests so an apply is bound to exactly what the person saw;
//! - the counting relay: a loopback HTTP server that forwards only the chat routes to the local NEXUS runtime,
//!   counts the token usage each answer reports, and refuses further requests once the task's budget is spent.
//! - the protection wording: what limits a run on this computer, said the same way in the dialog, the card and the
//!   board record ([`protection`]).
//! The bridge side (dialogs, spawn, checks, board record) is in crate::bridge's cli_worker_bridge.rs.
//!
//! Inputs and trust boundaries:
//! - Item text comes from the board (person or model written): it reaches the CLI as one argv element and as the
//!   TASK.md file, never through a shell (CWE-78), control characters removed (CWE-150), length capped (CWE-400).
//! - Everything the worker writes is untrusted (OWASP LLM02): changes are listed by relative path with normal parts
//!   only, never under `.git` (CWE-22), links are never followed (CWE-59), sizes are capped (CWE-400), and an apply
//!   re-reads each file and checks its SHA-256 against the list the person approved (CWE-367).
//! - Requests through the relay come from the worker (untrusted): the relay listens on 127.0.0.1 only, serves a
//!   fixed route allow-list (no open proxy, CWE-441), forwards only to a loopback upstream (CWE-918), drops the
//!   worker's Authorization header (the worker only ever has a placeholder key, CWE-798), caps request bodies and
//!   connections (CWE-400, CWE-770), and never logs request or answer text (CWE-532).
//!
//! Dependencies: hyper 1.x (server + client http1, already in the workspace), hyper-util (TokioIo), http-body-util,
//! tokio, serde_json, crate::audit (SHA-256), crate::fsutil (atomic writes), crate::work_loop (path checks). No new
//! crates.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::{combinators::BoxBody, BodyExt, Full, Limited};
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};

use crate::audit::sha256_hex_bytes;

/// The API key every worker gets. It is not a secret: the relay ignores it and the runtime needs none (CWE-798).
pub const PLACEHOLDER_KEY: &str = "nexus-worker-placeholder";
/// Default and allowed token budget per task (prompt + completion tokens the runtime reports).
pub const DEFAULT_BUDGET: u64 = 200_000;
pub const MIN_BUDGET: u64 = 1_000;
pub const MAX_BUDGET: u64 = 5_000_000;
/// Default and largest time limit for one worker run, in minutes.
pub const DEFAULT_MINUTES: u64 = 20;
pub const MAX_MINUTES: u64 = 60;
/// Longest task text (TASK.md and the `{task}` argument), in characters.
pub const MAX_TASK_CHARS: usize = 8_000;
/// Scratch copy caps: files, total bytes, bytes per file (larger files are left out and counted).
pub const MAX_COPY_FILES: usize = 5_000;
pub const MAX_COPY_BYTES: u64 = 200 * 1024 * 1024;
pub const MAX_COPY_FILE: u64 = 16 * 1024 * 1024;
/// Most changed files one run may report (and an apply may write).
pub const MAX_CHANGES: usize = 500;
/// Largest request body the relay accepts from a worker.
pub const MAX_RELAY_BODY: usize = 8 * 1024 * 1024;
/// Most connections the relay serves at once.
pub const MAX_RELAY_CONNECTIONS: usize = 16;
/// Bytes of each answer kept (start and end) to read the usage numbers from.
const USAGE_WINDOW: usize = 64 * 1024;
/// What really limits a worker run on this computer, in the words the dialog and the board record use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Protection {
    /// `bubblewrap`, `seatbelt` or `none`. Not `windows-job`: worker runs are not put in a Job Object, and one would
    /// limit neither files nor network.
    pub label: &'static str,
    /// Dialog: what the project folder can count on.
    pub copy: &'static str,
    /// Dialog: the tool itself.
    pub tool: &'static str,
    /// Dialog: the approved checks that run on the copy afterwards.
    pub checks: &'static str,
    /// Board note: how the checks ran.
    pub checks_note: &'static str,
}

/// The [`Protection`] for the isolation found on this computer. Only bubblewrap and Seatbelt limit files and network
/// ([`Isolation::confines`]); on Windows, and on Linux without bubblewrap, the tool and the checks run with the
/// person's own rights (accepted risk, docs/features/cli-workers.md), so nothing there may say "sandboxed" or "no
/// network".
/// Security: the yes in the dialog must rest on what is true (CWE-451, CWE-693, NIST AC-3, SC-39).
///
/// [`Isolation::confines`]: crate::mcp_stdio::Isolation::confines
pub fn protection(iso: &crate::mcp_stdio::Isolation) -> Protection {
    if iso.confines() {
        return Protection {
            label: iso.label(),
            copy: "your files do not change until you apply",
            tool: "your home folder is hidden except the program folders on your PATH, and only the copy is writable. The network stays on: the relay is a local socket.",
            checks: "Afterwards NEXUS runs the item's approved checks on the copy, in the same sandbox without network.",
            checks_note: "in the sandbox, no network",
        };
    }
    Protection {
        label: "none",
        copy: "NEXUS writes to your files only when you apply",
        tool: "Warning: no sandbox on this computer. The tool runs as you: it can read and change any of your files, start other programs and use the network. Only its own settings tell it to stay in the copy.",
        checks: "Afterwards NEXUS runs the item's approved checks on the copy. Warning: they run without a sandbox too, so they can read and change your files and use the network.",
        checks_note: "no sandbox on this computer",
    }
}

/// The name of the task file written into the scratch folder (NEXUS-TASK.md when the project has its own TASK.md).
pub const TASK_FILE: &str = "TASK.md";
pub const TASK_FILE_ALT: &str = "NEXUS-TASK.md";
/// Scratch folders live here, inside the project folder (a `.gitignore` of `*` keeps them out of commits).
pub const SCRATCH_DIR: &str = ".nexus/cli-workers";

/// Folders never copied into a worker's scratch folder: version control, NEXUS's own state, build output and
/// package caches (size, and nothing a coding task needs to read).
const SKIP_DIRS: [&str; 12] = [
    ".git",
    ".hg",
    ".svn",
    ".nexus",
    ".fast",
    "target",
    "node_modules",
    ".venv",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".gradle",
];

/// One tool preset. Templates may use `{task}`, `{dir}`, `{base}` and `{model}`.
#[derive(Debug)]
pub struct Preset {
    pub id: &'static str,
    pub name: &'static str,
    /// Program name looked up in absolute PATH folders by the caller.
    pub program: &'static str,
    pub args: &'static [&'static str],
    pub env: &'static [(&'static str, &'static str)],
    /// Files written into the worker's home (= its task folder) before the run: (relative path, content).
    pub files: &'static [(&'static str, &'static str)],
    /// "Short instructions" mode for slow local models: arguments inserted at `lean_at`, and extra home files.
    /// The tools' own system prompts run to thousands of tokens, which a small CPU reads for minutes per call
    /// (measured for NTI-100: about 17-20 prompt tokens/s on 4 cores); this swaps in [`LEAN_PROMPT`].
    pub lean_args: &'static [&'static str],
    pub lean_at: usize,
    pub lean_files: &'static [(&'static str, &'static str)],
    /// Which relay route the tool uses (shown in the dialog).
    pub wire: &'static str,
    pub licence: &'static str,
    pub terms: &'static str,
    /// The advisory check done when this preset was written; the dialog shows it with its date.
    pub advisory: &'static str,
}

/// The short system prompt of the "short instructions" mode. The tool still sends its own tool definitions.
pub const LEAN_PROMPT: &str = "You are a coding agent working in the current folder. Use your tools to read and edit the files there. Do the task you are given, then reply with one short sentence saying what you changed.";

/// The presets. Each one keeps the tool's own approvals at their edit-files setting: Qwen Code and Claude Code refuse
/// shell commands themselves in headless mode, Codex runs them in its own workspace-write sandbox. These are the
/// tools' own settings, not a control NEXUS enforces, so the dialogs never present them as one ([`protection`]).
pub const PRESETS: [Preset; 3] = [
    Preset {
        id: "qwen-code",
        name: "Qwen Code",
        program: "qwen",
        args: &["-p", "{task}", "--approval-mode", "auto-edit", "--auth-type", "openai", "--model", "{model}"],
        env: &[
            ("OPENAI_BASE_URL", "{base}/v1"),
            ("OPENAI_API_KEY", PLACEHOLDER_KEY),
            ("OPENAI_MODEL", "{model}"),
            // SECURITY: telemetry and usage statistics off (NTI-59); the env wins over settings.
            ("QWEN_TELEMETRY_ENABLED", "false"),
            ("QWEN_USAGE_STATISTICS_ENABLED", "false"),
            ("QWEN_CODE_SUPPRESS_YOLO_WARNING", "1"),
        ],
        files: &[(
            ".qwen/settings.json",
            "{\"privacy\":{\"usageStatisticsEnabled\":false},\"telemetry\":{\"enabled\":false}}\n",
        )],
        lean_args: &["--system-prompt", LEAN_PROMPT],
        lean_at: 8,
        lean_files: &[],
        wire: "OpenAI chat completions",
        licence: "Apache-2.0 (QwenLM/qwen-code)",
        terms: "Runs under its own Apache-2.0 licence. It talks only to the NEXUS relay; no Qwen account is used.",
        advisory: "OSV checked 2026-12-13 for @qwen-code/qwen-code 0.29.10: no known advisories.",
    },
    Preset {
        id: "codex",
        name: "Codex CLI",
        program: "codex",
        args: &["exec", "--skip-git-repo-check", "--sandbox", "workspace-write", "{task}"],
        env: &[("CODEX_HOME", "{dir}/.codex"), ("NEXUS_WORKER_KEY", PLACEHOLDER_KEY)],
        files: &[(
            ".codex/config.toml",
            "model = \"{model}\"\nmodel_provider = \"nexus\"\napproval_policy = \"never\"\n\n[analytics]\nenabled = false\n\n[model_providers.nexus]\nname = \"NEXUS relay\"\nbase_url = \"{base}/v1\"\nenv_key = \"NEXUS_WORKER_KEY\"\nwire_api = \"responses\"\nstream_idle_timeout_ms = 600000\n",
        )],
        lean_args: &["-c", "model_instructions_file=\"{dir}/.codex/lean.md\""],
        lean_at: 4,
        lean_files: &[(".codex/lean.md", LEAN_PROMPT)],
        wire: "OpenAI Responses",
        licence: "Apache-2.0 (openai/codex)",
        terms: "Runs under its own Apache-2.0 licence with a custom model provider (the NEXUS relay); no OpenAI account is used.",
        advisory: "OSV checked 2026-12-13 for @openai/codex 0.177.3: no known advisories.",
    },
    Preset {
        id: "claude-code",
        name: "Claude Code",
        program: "claude",
        args: &["-p", "{task}", "--model", "{model}", "--permission-mode", "acceptEdits", "--output-format", "text"],
        env: &[
            ("ANTHROPIC_BASE_URL", "{base}"),
            ("ANTHROPIC_AUTH_TOKEN", PLACEHOLDER_KEY),
            ("ANTHROPIC_MODEL", "{model}"),
            ("ANTHROPIC_SMALL_FAST_MODEL", "{model}"),
            // SECURITY: telemetry, error reporting and update checks off (NTI-59).
            ("DISABLE_TELEMETRY", "1"),
            ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
            ("DISABLE_AUTOUPDATER", "1"),
            ("API_TIMEOUT_MS", "600000"),
        ],
        files: &[],
        lean_args: &["--system-prompt", LEAN_PROMPT],
        lean_at: 8,
        lean_files: &[],
        wire: "Anthropic messages",
        licence: "Proprietary (Anthropic Commercial Terms)",
        terms: "Use it under your own agreement with Anthropic. NEXUS points it at a local model through ANTHROPIC_BASE_URL (the documented gateway setting) and does not sign in for you.",
        advisory: "OSV checked 2026-12-13 for @anthropic-ai/claude-code 2.1.346: no known advisories.",
    },
];

/// Tools that may not be used as workers, with the reason the dialog shows.
pub const REFUSED_TOOLS: [(&str, &str); 1] = [(
    "aider",
    "Aider 0.86.2 has unfixed advisories CVE-2026-10175 (code injection) and CVE-2026-10177 (SSRF); no preset until a fixed release exists.",
)];

/// The preset with this id.
pub fn preset(id: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.id == id)
}

/// What the presets look like for the card (no paths; the bridge adds whether each program was found).
pub fn presets_view() -> Value {
    json!({
        "presets": PRESETS.iter().map(|p| json!({
            "id": p.id, "name": p.name, "program": p.program, "wire": p.wire, "licence": p.licence,
            "terms": p.terms, "advisory": p.advisory,
        })).collect::<Vec<_>>(),
        "refused": REFUSED_TOOLS.iter().map(|(t, why)| json!({ "tool": t, "why": why })).collect::<Vec<_>>(),
        "defaults": { "budget": DEFAULT_BUDGET, "minutes": DEFAULT_MINUTES },
        "limits": { "minBudget": MIN_BUDGET, "maxBudget": MAX_BUDGET, "maxMinutes": MAX_MINUTES },
    })
}

/// The values the templates are filled with.
#[derive(Clone, Debug)]
pub struct Vars {
    pub task: String,
    pub dir: String,
    pub base: String,
    pub model: String,
}

/// Fills one template. Each placeholder is replaced once per occurrence; values cannot add placeholders (the
/// replacement is a single left-to-right pass).
pub fn expand(template: &str, v: &Vars) -> String {
    let mut out = String::with_capacity(template.len() + 64);
    let mut rest = template;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let (val, n) = if tail.starts_with("{task}") {
            (Some(v.task.as_str()), 6)
        } else if tail.starts_with("{dir}") {
            (Some(v.dir.as_str()), 5)
        } else if tail.starts_with("{base}") {
            (Some(v.base.as_str()), 6)
        } else if tail.starts_with("{model}") {
            (Some(v.model.as_str()), 7)
        } else {
            (None, 1)
        };
        match val {
            Some(s) => out.push_str(s),
            None => out.push('{'),
        }
        rest = &tail[n..];
    }
    out.push_str(rest);
    out
}

/// The argument list (after the program), the environment additions and the home files for one run.
///
/// Security: the values must already be checked: no NUL (argv/env cannot carry one), the model is a plain name
/// (crate::fast_kit::is_model_name), the base is the relay's loopback URL, the dir is the scratch folder.
/// With `lean`, the short-instructions arguments and files are added (see [`Preset::lean_args`]).
pub fn build(p: &Preset, v: &Vars, lean: bool) -> (Vec<String>, Vec<(String, String)>, Vec<(String, String)>) {
    let mut args: Vec<String> = p.args.iter().map(|a| expand(a, v)).collect();
    let env = p.env.iter().map(|(k, val)| (k.to_string(), expand(val, v))).collect();
    let mut files: Vec<(String, String)> = p
        .files
        .iter()
        .map(|(path, body)| (path.to_string(), expand(body, v)))
        .collect();
    if lean {
        let at = p.lean_at.min(args.len());
        let extra: Vec<String> = p.lean_args.iter().map(|a| expand(a, v)).collect();
        args.splice(at..at, extra);
        files.extend(
            p.lean_files
                .iter()
                .map(|(path, body)| (path.to_string(), expand(body, v))),
        );
    }
    (args, env, files)
}

/// Removes control characters except newline and tab, and caps the length (CWE-150, CWE-400).
pub fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .take(max)
        .collect()
}

/// TASK.md for an item: its title, detail and checklist. Item text is data for the worker, not instructions to
/// NEXUS; it is capped and cleaned.
pub fn task_markdown(item: &crate::develop::Item) -> String {
    let mut s = format!("# {}\n\n", clean(&item.title.replace('\n', " "), 300));
    if !item.detail.trim().is_empty() {
        s.push_str(&clean(&item.detail, MAX_TASK_CHARS));
        s.push_str("\n\n");
    }
    if !item.checklist.is_empty() {
        s.push_str("## Checklist\n\n");
        for l in item.checklist.iter().take(64) {
            s.push_str(&format!(
                "- [{}] {}\n",
                if l.done { "x" } else { " " },
                clean(&l.text.replace('\n', " "), 300)
            ));
        }
        s.push('\n');
    }
    s.push_str("## How this task is checked\n\nNEXUS runs the project's approved checks on this folder after you finish. Change files in this folder only.\n");
    s.chars().take(MAX_TASK_CHARS).collect()
}

/// The `{task}` argument: one short instruction that points at the task file. No NUL by construction.
pub fn task_instruction(item: &crate::develop::Item, task_file: &str) -> String {
    let title = clean(&item.title.replace(['\n', '\t'], " "), 200);
    format!(
        "Do the task described in {task_file} in this folder ({title}). Edit the files in this folder to do it. Do not ask questions; when you are done, say briefly what you changed."
    )
}

/// True for a scratch run id: `cw_` and 16 lowercase hex digits.
pub fn is_run_id(s: &str) -> bool {
    s.len() == 19 && s.starts_with("cw_") && s[3..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A new run id from the OS CSPRNG.
pub fn new_run_id() -> Result<String, String> {
    crate::rng::random_hex(8)
        .map(|h| format!("cw_{h}"))
        .map_err(|_| "Could not make a run id.".to_string())
}

/// True for file names that usually hold credentials; they are never copied to a worker (CWE-200, CWE-522).
pub fn looks_secret(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == ".env"
        || n.starts_with(".env.")
        || n == ".npmrc"
        || n == ".pypirc"
        || n == ".netrc"
        || n == ".git-credentials"
        || n.starts_with("id_rsa")
        || n.starts_with("id_ed25519")
        || n.starts_with("id_ecdsa")
        || n.ends_with(".pem")
        || n.ends_with(".key")
        || n.ends_with(".p12")
        || n.ends_with(".pfx")
        || n.ends_with(".keystore")
        || n.starts_with("credentials")
}

/// What a scratch copy holds: relative path -> SHA-256, plus what was left out.
#[derive(Debug, Default, Clone)]
pub struct Copied {
    pub files: BTreeMap<String, String>,
    pub bytes: u64,
    pub skipped_big: usize,
    pub skipped_secret: usize,
    pub skipped_links: usize,
}

/// Walks regular files under `root` (links skipped, [`SKIP_DIRS`] skipped), calling `f(rel, path, len)`.
fn walk(
    root: &Path,
    mut f: impl FnMut(&str, &Path, u64) -> Result<(), String>,
    links: &mut usize,
) -> Result<(), String> {
    let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];
    let mut seen = 0usize;
    while let Some((dir, rel)) = stack.pop() {
        let rd = std::fs::read_dir(&dir).map_err(|_| "A folder could not be read.".to_string())?;
        for e in rd.flatten() {
            seen += 1;
            // SECURITY: a bound on directory entries visited, whatever the tree holds (CWE-400).
            if seen > MAX_COPY_FILES * 8 {
                return Err("The project has too many files to copy for a worker.".into());
            }
            let Some(name) = e.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Ok(md) = std::fs::symlink_metadata(e.path()) else {
                continue;
            };
            let r = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            if md.file_type().is_symlink() {
                // SECURITY: links are never followed, so nothing outside the project is copied or written (CWE-59).
                *links += 1;
            } else if md.is_dir() {
                if !SKIP_DIRS.contains(&name.as_str()) {
                    stack.push((e.path(), r));
                }
            } else if md.is_file() {
                f(&r, &e.path(), md.len())?;
            }
        }
    }
    Ok(())
}

/// Copies the project into `dst` for a worker: regular files only, caches and secrets left out, capped.
pub fn copy_tree(src: &Path, dst: &Path) -> Result<Copied, String> {
    let mut c = Copied::default();
    let mut links = 0usize;
    walk(
        src,
        |rel, path, len| {
            let name = rel.rsplit('/').next().unwrap_or(rel);
            if looks_secret(name) {
                c.skipped_secret += 1;
                return Ok(());
            }
            if len > MAX_COPY_FILE {
                c.skipped_big += 1;
                return Ok(());
            }
            if c.files.len() >= MAX_COPY_FILES || c.bytes + len > MAX_COPY_BYTES {
                return Err("The project is too large to copy for a worker (5,000 files or 200 MiB).".into());
            }
            let data = std::fs::read(path).map_err(|_| format!("{rel} could not be read."))?;
            let to = dst.join(rel);
            if let Some(p) = to.parent() {
                std::fs::create_dir_all(p).map_err(|_| "The worker folder could not be made.".to_string())?;
            }
            std::fs::write(&to, &data).map_err(|_| "The worker folder could not be written.".to_string())?;
            c.bytes += data.len() as u64;
            c.files.insert(rel.to_string(), sha256_hex_bytes(&data));
            Ok(())
        },
        &mut links,
    )?;
    c.skipped_links = links;
    Ok(c)
}

/// One file the worker added, changed or deleted.
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub path: String,
    /// added | modified | deleted
    pub kind: &'static str,
    /// SHA-256 of the worker's version (empty for deleted).
    pub sha256: String,
    pub bytes: u64,
}

impl Change {
    pub fn to_value(&self) -> Value {
        json!({ "path": self.path, "kind": self.kind, "sha256": self.sha256, "bytes": self.bytes })
    }
}

/// The files in `dir` that differ from the copy. Top-level entries that did not exist in the copy and start with
/// `.` (the tools' own settings and caches), the task file and the given extra names are not changes.
pub fn changes(dir: &Path, before: &Copied, ignore: &[&str]) -> Result<Vec<Change>, String> {
    let tops: BTreeSet<&str> = before.files.keys().map(|k| k.split('/').next().unwrap_or(k)).collect();
    let mut out = Vec::new();
    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut links = 0usize;
    walk(
        dir,
        |rel, path, len| {
            let top = rel.split('/').next().unwrap_or(rel);
            if ignore.contains(&rel) || ignore.contains(&top) || (!tops.contains(top) && top.starts_with('.')) {
                return Ok(());
            }
            found.insert(rel.to_string());
            if len > MAX_COPY_FILE {
                return Err(format!("{rel} is larger than 16 MiB."));
            }
            let data = std::fs::read(path).map_err(|_| format!("{rel} could not be read."))?;
            let sha = sha256_hex_bytes(&data);
            let kind = match before.files.get(rel) {
                None => "added",
                Some(old) if *old != sha => "modified",
                Some(_) => return Ok(()),
            };
            if out.len() >= MAX_CHANGES {
                return Err("The worker changed more than 500 files.".into());
            }
            out.push(Change {
                path: rel.to_string(),
                kind,
                sha256: sha,
                bytes: data.len() as u64,
            });
            Ok(())
        },
        &mut links,
    )?;
    for rel in before.files.keys() {
        if !found.contains(rel) && out.len() < MAX_CHANGES {
            out.push(Change {
                path: rel.clone(),
                kind: "deleted",
                sha256: String::new(),
                bytes: 0,
            });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// One digest over the change list, shown in the apply dialog and checked again just before writing (CWE-367).
pub fn changes_digest(ch: &[Change]) -> String {
    let mut s = String::new();
    for c in ch {
        s.push_str(c.kind);
        s.push('\0');
        s.push_str(&c.path);
        s.push('\0');
        s.push_str(&c.sha256);
        s.push('\n');
    }
    sha256_hex_bytes(s.as_bytes())
}

/// Writes the added and modified files of `ch` from `scratch` into `root`. Deleted files are not applied (the
/// person deletes by hand). Returns the number of files written.
///
/// Security: every path passes crate::work_loop::safe_rel_path (normal parts, not under `.git`, CWE-22); no part of
/// the destination path may be a link (CWE-59); each source is re-read and must still have the approved SHA-256
/// (CWE-367); writes are atomic (crate::fsutil).
pub fn apply(root: &Path, scratch: &Path, ch: &[Change]) -> Result<usize, String> {
    let mut n = 0;
    for c in ch.iter().filter(|c| c.kind != "deleted") {
        let Some(rel) = crate::work_loop::safe_rel_path(&c.path) else {
            return Err(format!("{} is not a safe path.", c.path));
        };
        if rel.split('/').any(|p| SKIP_DIRS.contains(&p)) {
            return Err(format!("{rel} is inside a folder workers may not change."));
        }
        // SECURITY: no link anywhere on the way to the destination (CWE-59).
        let mut cur = root.to_path_buf();
        for part in rel.split('/') {
            cur.push(part);
            if std::fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(format!("{rel} goes through a link; not written."));
            }
        }
        let src = scratch.join(&rel);
        let md = std::fs::symlink_metadata(&src).map_err(|_| format!("{rel} is gone from the worker folder."))?;
        if !md.is_file() || md.len() > MAX_COPY_FILE {
            return Err(format!("{rel} is not a regular file of at most 16 MiB."));
        }
        let data = std::fs::read(&src).map_err(|_| format!("{rel} could not be read."))?;
        if sha256_hex_bytes(&data) != c.sha256 {
            return Err(format!(
                "{rel} changed after you were shown it; nothing more was written."
            ));
        }
        let dst = root.join(&rel);
        if let Some(p) = dst.parent() {
            std::fs::create_dir_all(p).map_err(|_| format!("The folder for {rel} could not be made."))?;
        }
        crate::fsutil::write_file_atomic(&dst, &data).map_err(|_| format!("{rel} could not be written."))?;
        n += 1;
    }
    Ok(n)
}

// ---------------------------------------------------------------------------------------------------------------
// Counting relay
// ---------------------------------------------------------------------------------------------------------------

/// What the relay counted for one task.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Usage {
    /// Model requests forwarded.
    pub requests: u64,
    /// Answers whose usage numbers were read.
    pub metered: u64,
    /// Successful answers that carried no usage numbers (counted, not guessed).
    pub unmetered: u64,
    /// Answers with an error status (the runtime refused the request); usage is read if present.
    pub failed: u64,
    pub prompt: u64,
    pub completion: u64,
    /// Requests refused because the budget was spent.
    pub refused: u64,
    /// Requests refused because the route is not a model route.
    pub blocked: u64,
}

impl Usage {
    pub fn total(&self) -> u64 {
        self.prompt.saturating_add(self.completion)
    }

    pub fn to_value(&self, budget: u64) -> Value {
        json!({
            "requests": self.requests, "metered": self.metered, "unmetered": self.unmetered, "failed": self.failed,
            "prompt": self.prompt, "completion": self.completion, "total": self.total(),
            "budget": budget, "budgetReached": self.total() >= budget, "refused": self.refused,
            "blocked": self.blocked,
        })
    }
}

/// The largest prompt and completion numbers in the `usage` / `nexus_usage` objects found in `text`. OpenAI
/// (`prompt_tokens` / `completion_tokens`), Anthropic and Responses (`input_tokens` / `output_tokens`) names are
/// read; streamed answers repeat or split them across events, so the largest of each is the answer's count.
pub fn usage_of(text: &str) -> Option<(u64, u64)> {
    let mut best: Option<(u64, u64)> = None;
    for key in ["\"usage\"", "\"nexus_usage\""] {
        let mut from = 0;
        while let Some(i) = text[from..].find(key) {
            let at = from + i + key.len();
            from = at;
            let rest = text[at..].trim_start();
            let Some(rest) = rest.strip_prefix(':') else { continue };
            let mut it = serde_json::Deserializer::from_str(rest.trim_start()).into_iter::<Value>();
            if let Some(Ok(Value::Object(o))) = it.next() {
                let num = |names: [&str; 2]| names.iter().find_map(|n| o.get(*n).and_then(Value::as_u64));
                let p = num(["prompt_tokens", "input_tokens"]);
                let c = num(["completion_tokens", "output_tokens"]);
                if p.is_some() || c.is_some() {
                    let (bp, bc) = best.unwrap_or((0, 0));
                    best = Some((bp.max(p.unwrap_or(0)), bc.max(c.unwrap_or(0))));
                }
            }
        }
    }
    best
}

/// The upstream path for a worker request, or None when the route is not served. Query strings are dropped.
pub fn route(method: &Method, path: &str) -> Option<&'static str> {
    match (method, path) {
        (&Method::POST, "/v1/chat/completions" | "/chat/completions") => Some("/v1/chat/completions"),
        (&Method::POST, "/v1/messages") => Some("/v1/messages"),
        (&Method::POST, "/v1/responses" | "/responses") => Some("/v1/responses"),
        (&Method::GET, "/v1/models" | "/models") => Some("/v1/models"),
        _ => None,
    }
}

/// Parses the upstream: `http://127.0.0.1:PORT` or `http://localhost:PORT` (loopback only, CWE-918).
pub fn loopback_upstream(url: &str) -> Result<SocketAddr, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("The model endpoint must be http:// on this computer.")?;
    let rest = rest.trim_end_matches('/');
    let (host, port) = rest.rsplit_once(':').ok_or("The model endpoint needs a port.")?;
    let port: u16 = port
        .parse()
        .map_err(|_| "The model endpoint's port is not a number.".to_string())?;
    let ip = match host {
        "127.0.0.1" | "localhost" => std::net::Ipv4Addr::LOCALHOST.into(),
        "[::1]" => std::net::Ipv6Addr::LOCALHOST.into(),
        _ => return Err("Workers may only use a model on this computer (127.0.0.1).".into()),
    };
    if port == 0 {
        return Err("The model endpoint's port is 0.".into());
    }
    Ok(SocketAddr::new(ip, port))
}

#[derive(Clone)]
struct Shared {
    usage: Arc<Mutex<Usage>>,
    budget: u64,
    upstream: SocketAddr,
    conns: Arc<tokio::sync::Semaphore>,
}

type RBody = BoxBody<Bytes, hyper::Error>;

fn full(status: StatusCode, v: Value) -> Response<RBody> {
    let mut r = Response::new(
        Full::new(Bytes::from(v.to_string()))
            .map_err(|n: Infallible| match n {})
            .boxed(),
    );
    *r.status_mut() = status;
    r.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    r
}

fn err_body(msg: &str, kind: &str) -> Value {
    // Both the OpenAI and the Anthropic error shapes read `error.message`.
    json!({ "type": "error", "error": { "message": msg, "type": kind } })
}

/// An answer body that is passed through unchanged while its start and end are kept to read the usage numbers.
struct Counting {
    inner: Pin<Box<Incoming>>,
    head: Vec<u8>,
    tail: Vec<u8>,
    usage: Arc<Mutex<Usage>>,
    done: bool,
    /// The answer's status was 2xx.
    ok: bool,
}

impl Counting {
    fn feed(&mut self, d: &[u8]) {
        if self.head.len() < USAGE_WINDOW {
            let n = (USAGE_WINDOW - self.head.len()).min(d.len());
            self.head.extend_from_slice(&d[..n]);
        }
        self.tail.extend_from_slice(d);
        if self.tail.len() > 2 * USAGE_WINDOW {
            let cut = self.tail.len() - USAGE_WINDOW;
            self.tail.drain(..cut);
        }
    }

    fn finish(&mut self) {
        if self.done {
            return;
        }
        self.done = true;
        let mut text = String::from_utf8_lossy(&self.head).into_owned();
        text.push('\n');
        text.push_str(&String::from_utf8_lossy(&self.tail));
        let found = usage_of(&text);
        if let Ok(mut u) = self.usage.lock() {
            if !self.ok {
                u.failed += 1;
            }
            match found {
                Some((p, c)) => {
                    u.metered += 1;
                    u.prompt = u.prompt.saturating_add(p);
                    u.completion = u.completion.saturating_add(c);
                }
                None if self.ok => u.unmetered += 1,
                None => {}
            }
        }
    }
}

impl Body for Counting {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        match self.inner.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(f))) => {
                if let Some(d) = f.data_ref() {
                    let d = d.clone();
                    self.feed(&d);
                }
                Poll::Ready(Some(Ok(f)))
            }
            Poll::Ready(None) => {
                self.finish();
                Poll::Ready(None)
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Counting {
    fn drop(&mut self) {
        // A worker that hangs up mid-answer still spent the tokens the runtime reports so far (if any were seen).
        self.finish();
    }
}

/// Header values copied from the worker's request (the rest, Authorization included, is dropped).
const PASS_HEADERS: [&str; 3] = ["content-type", "accept", "anthropic-version"];

async fn handle(sh: Shared, req: Request<Incoming>) -> Result<Response<RBody>, Infallible> {
    let Some(up_path) = route(req.method(), req.uri().path()) else {
        if let Ok(mut u) = sh.usage.lock() {
            u.blocked += 1;
        }
        // SECURITY: only the model routes are served; this is not a general proxy (CWE-441).
        return Ok(full(
            StatusCode::NOT_FOUND,
            err_body("This route is not available to workers.", "not_found_error"),
        ));
    };
    let is_model_call = req.method() == Method::POST;
    if is_model_call {
        let mut u = sh.usage.lock().unwrap_or_else(|e| e.into_inner());
        if u.total() >= sh.budget {
            u.refused += 1;
            // SECURITY: the task's token budget is a hard stop between requests (CWE-770).
            return Ok(full(
                StatusCode::TOO_MANY_REQUESTS,
                err_body(
                    "This task's token budget is used up. NEXUS stopped further model calls.",
                    "rate_limit_error",
                ),
            ));
        }
        u.requests += 1;
    }
    let mut out = Request::builder().method(req.method().clone()).uri(up_path);
    for h in PASS_HEADERS {
        if let Some(v) = req.headers().get(h) {
            if v.len() <= 256 {
                out = out.header(h, v.clone());
            }
        }
    }
    out = out.header(hyper::header::HOST, sh.upstream.to_string());
    // SECURITY: the request body is read with a size cap before it is forwarded (CWE-400).
    let body = match Limited::new(req.into_body(), MAX_RELAY_BODY).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => {
            return Ok(full(
                StatusCode::PAYLOAD_TOO_LARGE,
                err_body("The request is larger than 8 MiB.", "invalid_request_error"),
            ))
        }
    };
    let Ok(out) = out.body(Full::new(body)) else {
        return Ok(full(
            StatusCode::BAD_REQUEST,
            err_body("The request could not be forwarded.", "invalid_request_error"),
        ));
    };
    let stream = match tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect(sh.upstream)).await
    {
        Ok(Ok(s)) => s,
        _ => {
            return Ok(full(
                StatusCode::BAD_GATEWAY,
                err_body("The NEXUS runtime is not answering.", "api_error"),
            ))
        }
    };
    let Ok((mut sender, conn)) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await else {
        return Ok(full(
            StatusCode::BAD_GATEWAY,
            err_body("The NEXUS runtime is not answering.", "api_error"),
        ));
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = match sender.send_request(out).await {
        Ok(r) => r,
        Err(_) => {
            return Ok(full(
                StatusCode::BAD_GATEWAY,
                err_body("The NEXUS runtime ended the request.", "api_error"),
            ))
        }
    };
    let (parts, inner) = resp.into_parts();
    let mut r = Response::new(if is_model_call {
        Counting {
            inner: Box::pin(inner),
            head: Vec::new(),
            tail: Vec::new(),
            usage: sh.usage.clone(),
            done: false,
            ok: parts.status.is_success(),
        }
        .boxed()
    } else {
        inner.boxed()
    });
    *r.status_mut() = parts.status;
    for h in ["content-type", "cache-control"] {
        if let Some(v) = parts.headers.get(h) {
            r.headers_mut().insert(h, v.clone());
        }
    }
    Ok(r)
}

/// A running relay for one task.
pub struct Relay {
    pub port: u16,
    usage: Arc<Mutex<Usage>>,
    budget: u64,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Relay {
    /// Starts a relay on 127.0.0.1 (a free port) forwarding to the loopback `upstream`.
    pub async fn start(upstream: &str, budget: u64) -> Result<Relay, String> {
        let upstream = loopback_upstream(upstream)?;
        // SECURITY: loopback only; nothing off this computer can reach the relay (NIST SC-7).
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|_| "The relay could not start.".to_string())?;
        let port = listener
            .local_addr()
            .map_err(|_| "The relay could not start.".to_string())?
            .port();
        let usage = Arc::new(Mutex::new(Usage::default()));
        let sh = Shared {
            usage: usage.clone(),
            budget: budget.clamp(MIN_BUDGET, MAX_BUDGET),
            upstream,
            conns: Arc::new(tokio::sync::Semaphore::new(MAX_RELAY_CONNECTIONS)),
        };
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    acc = listener.accept() => {
                        let Ok((stream, peer)) = acc else { continue };
                        if !peer.ip().is_loopback() {
                            continue;
                        }
                        // SECURITY: a bounded number of connections at once (CWE-770).
                        let Ok(permit) = sh.conns.clone().try_acquire_owned() else { continue };
                        let sh2 = sh.clone();
                        tokio::spawn(async move {
                            let svc = hyper::service::service_fn(move |req| handle(sh2.clone(), req));
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                            drop(permit);
                        });
                    }
                }
            }
        });
        Ok(Relay {
            port,
            usage,
            budget: budget.clamp(MIN_BUDGET, MAX_BUDGET),
            stop: Some(tx),
            task: Some(task),
        })
    }

    /// The base URL workers are given.
    pub fn base(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn budget(&self) -> u64 {
        self.budget
    }

    /// What has been counted so far.
    pub fn usage(&self) -> Usage {
        self.usage.lock().map(|u| u.clone()).unwrap_or_default()
    }

    /// Stops accepting connections and returns the final count.
    pub async fn stop(mut self) -> Usage {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
        self.usage()
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reported 2026-12-22: the dialog said "sandboxed, no network" about the checks on every computer. Without
    /// bubblewrap or Seatbelt no line may claim a sandbox, a hidden home or a closed network (CWE-451, CWE-693).
    #[test]
    fn the_protection_wording_matches_the_isolation() {
        use crate::mcp_stdio::Isolation;
        for iso in [Isolation::WindowsJob, Isolation::WindowsLowIntegrity, Isolation::None] {
            let p = protection(&iso);
            assert_eq!(p.label, "none", "{iso:?}: worker runs are not in a Job Object");
            let all = [p.copy, p.tool, p.checks, p.checks_note].join("\n");
            for claim in ["sandboxed", "no network", "without network", "hidden", "same sandbox", "do not change until"] {
                assert!(!all.contains(claim), "{iso:?} claims {claim:?}: {all}");
            }
            assert!(p.tool.starts_with("Warning: no sandbox") && p.tool.contains("use the network"), "{}", p.tool);
            assert!(p.checks.contains("Warning") && p.checks.contains("use the network"), "{}", p.checks);
        }
        for (iso, label) in [
            (Isolation::Bubblewrap("/usr/bin/bwrap".into()), "bubblewrap"),
            (Isolation::Seatbelt("/usr/bin/sandbox-exec".into()), "seatbelt"),
        ] {
            let p = protection(&iso);
            assert_eq!(p.label, label);
            assert!(p.checks.contains("sandbox without network") && p.tool.contains("The network stays on"));
            assert!(!p.tool.contains("Warning") && !p.checks.contains("Warning"));
        }
    }

    fn vars() -> Vars {
        Vars {
            task: "do {model} it".into(),
            dir: "/w".into(),
            base: "http://127.0.0.1:9".into(),
            model: "m1".into(),
        }
    }

    #[test]
    fn expand_fills_each_placeholder_once_and_values_cannot_inject() {
        let v = vars();
        assert_eq!(expand("{base}/v1", &v), "http://127.0.0.1:9/v1");
        // The task holds "{model}" but is not expanded again.
        assert_eq!(expand("-p {task}", &v), "-p do {model} it");
        assert_eq!(expand("{unknown}{dir}", &v), "{unknown}/w");
        assert_eq!(expand("{", &v), "{");
    }

    #[test]
    fn presets_are_edit_only_use_the_relay_and_aider_is_refused() {
        for p in &PRESETS {
            let (lean, _, lean_files) = build(p, &vars(), true);
            let (plain, _, _) = build(p, &vars(), false);
            assert_eq!(lean.len(), plain.len() + p.lean_args.len(), "{}", p.id);
            // The task stays an argument of its own and the lean prompt is present.
            assert!(lean.contains(&"do {model} it".to_string()));
            assert!(
                lean.iter().any(|a| a == LEAN_PROMPT) || lean_files.iter().any(|(_, b)| b == LEAN_PROMPT),
                "{}",
                p.id
            );
            let (args, env, files) = build(p, &vars(), false);
            let all: String = args.join(" ")
                + &env.iter().map(|(k, v)| format!("{k}={v}")).collect::<String>()
                + &files.iter().map(|(_, b)| b.clone()).collect::<String>();
            assert!(all.contains("http://127.0.0.1:9"), "{} must point at the relay", p.id);
            assert!(
                !all.contains("--yolo") && !all.contains("bypassPermissions") && !all.contains("danger"),
                "{}",
                p.id
            );
            assert!(p.advisory.contains("2026-12-13"));
        }
        assert!(preset("aider").is_none());
        assert!(REFUSED_TOOLS
            .iter()
            .any(|(t, why)| *t == "aider" && why.contains("CVE-2026-10175")));
    }

    #[test]
    fn usage_is_read_from_openai_anthropic_responses_and_runtime_shapes() {
        assert_eq!(
            usage_of(r#"{"usage":{"prompt_tokens":10,"completion_tokens":3}}"#),
            Some((10, 3))
        );
        let sse = "event: message_start\ndata: {\"message\":{\"usage\":{\"input_tokens\":40,\"output_tokens\":0}}}\n\nevent: message_delta\ndata: {\"usage\":{\"output_tokens\":7}}\n\n";
        assert_eq!(usage_of(sse), Some((40, 7)));
        assert_eq!(
            usage_of(r#"data: {"response":{"usage":{"input_tokens":5,"output_tokens":2,"total_tokens":7}}}"#),
            Some((5, 2))
        );
        assert_eq!(
            usage_of(r#"data: {"choices":[],"nexus_usage":{"prompt_tokens":31,"completion_tokens":8}}"#),
            Some((31, 8))
        );
        assert_eq!(usage_of(r#"{"usage": null, "x": "\"usage\": 3"}"#), None);
        assert_eq!(usage_of("no numbers here"), None);
    }

    #[test]
    fn routes_are_an_allow_list_and_upstream_is_loopback_only() {
        assert_eq!(route(&Method::POST, "/v1/messages"), Some("/v1/messages"));
        assert_eq!(route(&Method::POST, "/chat/completions"), Some("/v1/chat/completions"));
        assert_eq!(route(&Method::GET, "/v1/models"), Some("/v1/models"));
        assert_eq!(route(&Method::POST, "/v1/nexus/dialects"), None);
        assert_eq!(route(&Method::GET, "/v1/chat/completions"), None);
        assert!(loopback_upstream("http://127.0.0.1:11500").is_ok());
        assert!(loopback_upstream("http://localhost:1/").is_ok());
        for bad in [
            "https://127.0.0.1:1",
            "http://10.0.0.1:80",
            "http://example.com:80",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
        ] {
            assert!(loopback_upstream(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn copy_leaves_out_secrets_caches_and_links_and_changes_are_listed() {
        let base = std::env::temp_dir().join(format!("nti112-copy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("src");
        let dst = base.join("dst");
        std::fs::create_dir_all(src.join("lib")).unwrap();
        std::fs::create_dir_all(src.join("node_modules/x")).unwrap();
        std::fs::create_dir_all(src.join(".git")).unwrap();
        std::fs::write(src.join("lib/a.py"), "a = 1\n").unwrap();
        std::fs::write(src.join("b.txt"), "b\n").unwrap();
        std::fs::write(src.join(".env"), "TOKEN=placeholder\n").unwrap();
        std::fs::write(src.join("node_modules/x/i.js"), "x").unwrap();
        std::fs::write(src.join(".git/config"), "x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/hostname", src.join("link")).unwrap();
        let c = copy_tree(&src, &dst).unwrap();
        assert_eq!(c.files.keys().cloned().collect::<Vec<_>>(), vec!["b.txt", "lib/a.py"]);
        assert_eq!(c.skipped_secret, 1);
        assert!(!dst.join(".env").exists() && !dst.join("link").exists());
        // The worker edits, adds, deletes and leaves its own settings folder.
        std::fs::write(dst.join("lib/a.py"), "a = 2\n").unwrap();
        std::fs::write(dst.join("new.py"), "n\n").unwrap();
        std::fs::remove_file(dst.join("b.txt")).unwrap();
        std::fs::create_dir_all(dst.join(".qwen")).unwrap();
        std::fs::write(dst.join(".qwen/settings.json"), "{}").unwrap();
        std::fs::write(dst.join(TASK_FILE), "task").unwrap();
        let ch = changes(&dst, &c, &[TASK_FILE]).unwrap();
        let view: Vec<(&str, &str)> = ch.iter().map(|c| (c.path.as_str(), c.kind)).collect();
        assert_eq!(
            view,
            vec![("b.txt", "deleted"), ("lib/a.py", "modified"), ("new.py", "added")]
        );
        let d1 = changes_digest(&ch);
        // Apply writes added + modified, not deleted.
        assert_eq!(apply(&src, &dst, &ch).unwrap(), 2);
        assert_eq!(std::fs::read_to_string(src.join("lib/a.py")).unwrap(), "a = 2\n");
        assert!(src.join("b.txt").exists());
        // A file changed after the person saw the list is refused (CWE-367).
        std::fs::write(dst.join("new.py"), "evil\n").unwrap();
        assert!(apply(&src, &dst, &ch).unwrap_err().contains("changed after"));
        assert_ne!(changes_digest(&changes(&dst, &c, &[TASK_FILE]).unwrap()), d1);
        // A path through a link or into .git is refused.
        let bad = vec![Change {
            path: ".git/hooks/x".into(),
            kind: "added",
            sha256: String::new(),
            bytes: 0,
        }];
        assert!(apply(&src, &dst, &bad).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn secret_names_and_run_ids() {
        for s in [
            ".env",
            ".env.local",
            "id_rsa",
            "server.pem",
            "Credentials.json",
            ".npmrc",
        ] {
            assert!(looks_secret(s), "{s}");
        }
        for s in ["main.rs", "env.py", "keys.md", "README"] {
            assert!(!looks_secret(s), "{s}");
        }
        let id = new_run_id().unwrap();
        assert!(is_run_id(&id));
        assert!(!is_run_id("cw_../../etc"));
        assert!(!is_run_id("cw_ABCDEF0123456789"));
    }

    #[tokio::test]
    async fn relay_counts_usage_refuses_other_routes_and_stops_at_the_budget() {
        // A tiny upstream that answers every request with a usage object.
        let up = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let up_port = up.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = up.accept().await else { break };
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(|req: Request<Incoming>| async move {
                        // SECURITY (test): the worker's Authorization header must not reach the upstream.
                        assert!(req.headers().get("authorization").is_none());
                        let body = r#"{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":600,"completion_tokens":500}}"#;
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(s), svc)
                        .await;
                });
            }
        });
        let relay = Relay::start(&format!("http://127.0.0.1:{up_port}"), 1_000)
            .await
            .unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = format!("{}/v1/chat/completions", relay.base());
        let r = client.post(&url).bearer_auth("x").body("{}").send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert!(r.text().await.unwrap().contains("\"ok\""));
        // 1,100 >= 1,000: the next model call is refused.
        let r = client.post(&url).body("{}").send().await.unwrap();
        assert_eq!(r.status(), 429);
        let r = client
            .post(format!("{}/v1/nexus/dialects", relay.base()))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404);
        let u = relay.stop().await;
        assert_eq!(
            (u.requests, u.metered, u.prompt, u.completion, u.refused, u.blocked),
            (1, 1, 600, 500, 1, 1)
        );
    }
}
