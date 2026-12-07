//! File: claude-rust/core/src/bin/nexus.rs
//!
//! Purpose: CLI-2 (docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md): the `nexus` terminal coding agent. It runs
//! claude_rust_core::agent_cli on one task in one project folder against a local model endpoint (the native NEXUS
//! runtime, or Ollama models through the NEXUS proxy; any OpenAI-compatible `/v1/chat/completions`).
//!
//! Inputs and trust boundaries: flags from the person; the endpoint key only from the NEXUS_API_KEY environment
//! variable (never a flag: shell history and process lists, CWE-214); model output is untrusted and handled by
//! agent_cli (paths kept inside the folder, commands only with the person's yes on the terminal, no shell).
//! The endpoint must be https, or http on this computer (work_loop::HttpModel, CWE-319).
//!
//! Exit codes: 0 the model said DONE, 1 it stopped without DONE (step limit), 2 usage or setup error.
//!
//! Dependencies: claude_rust_core only.

use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use claude_rust_core::agent_cli::{self, AgentSpec, Mode, Sandbox, TerminalApprover};
use claude_rust_core::develop::{self, DevelopStore};
use claude_rust_core::work_loop::HttpModel;

/// The desktop app's bundle id: its data folder holds the Develop board (same rule as nexus-develop).
const BUNDLE: &str = "dev.nexusengine.nexus-desktop";

fn default_data_dir() -> Option<PathBuf> {
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let base = if cfg!(windows) {
        env("APPDATA")
    } else if cfg!(target_os = "macos") {
        env("HOME").map(|h| h.join("Library").join("Application Support"))
    } else {
        env("XDG_DATA_HOME").filter(|p| p.is_absolute()).or_else(|| env("HOME").map(|h| h.join(".local").join("share")))
    }?;
    base.is_absolute().then(|| base.join(BUNDLE))
}

fn usage() -> &'static str {
    "nexus: a coding agent in the terminal on your local models\n\
     \n\
     usage:\n  nexus --endpoint URL --model NAME [options] \"TASK\"\n\
     \n\
     options:\n\
     \x20 --endpoint URL          OpenAI-compatible server: https, or http on this computer (e.g. http://127.0.0.1:PORT)\n\
     \x20 --model NAME            model name the server knows\n\
     \x20 --mode ask|auto-edit|plan   ask: every change and command asks (default); auto-edit: changes applied, commands ask;\n\
     \x20                         plan: read-only, plan items only\n\
     \x20 --root DIR              project folder (default: the current folder)\n\
     \x20 --project ID            Develop board project for TODO items (as the model actor)\n\
     \x20 --max-steps N           1..60 (default 30)\n\
     \x20 --max-tokens N          answer length per step, 64..8192 (default 2048)\n\
     \x20 --command-timeout S     seconds per command, 1..3600 (default 300)\n\
     \x20 --check 'JSON'          your own check, argv as a JSON array (no shell): run when the model says DONE; if it\n\
     \x20                         fails, the output goes back to the model instead of ending\n\
     \x20 --sandbox auto|on|off   isolate commands and the check (default auto: Linux bubblewrap, macOS Seatbelt,\n\
     \x20                         Windows job; on: refuse commands without a sandbox; off: no isolation)\n\
     \x20 --allow-net             let sandboxed commands use the network (default: no network)\n\
     \x20 --show-answers          print each model answer (control characters removed)\n\
     \x20 --warm                  keep the model's KV between steps (nexus-runtime only; same answers, less prefill)\n\
     \x20 --nexus-data-dir=PATH   NEXUS Desktop data folder (absolute; default: this user's)\n\
     \x20 -h, --help              this text\n\
     \n\
     environment: NEXUS_API_KEY  bearer key for the endpoint, if it needs one\n"
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", usage());
        return if args.is_empty() { ExitCode::from(2) } else { ExitCode::SUCCESS };
    }
    let fail = |m: &str| {
        eprintln!("nexus: {m}");
        ExitCode::from(2)
    };
    // Flags with a value; the one argument left over is the task.
    let valued = ["--sandbox", "--check", "--endpoint", "--model", "--mode", "--root", "--project", "--max-steps", "--max-tokens", "--command-timeout"];
    let mut opts: std::collections::HashMap<&str, String> = Default::default();
    let mut task: Option<String> = None;
    let (mut warm, mut show, mut net, mut data_dir) = (false, false, false, None::<PathBuf>);
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(k) = valued.iter().find(|k| **k == a) {
            let Some(v) = args.get(i + 1) else { return fail(&format!("{a} needs a value")) };
            opts.insert(k, v.clone());
            i += 2;
            continue;
        }
        if a == "--warm" {
            warm = true;
        } else if a == "--show-answers" {
            show = true;
        } else if a == "--allow-net" {
            net = true;
        } else if let Some(p) = a.strip_prefix("--nexus-data-dir=") {
            data_dir = Some(PathBuf::from(p));
        } else if a.starts_with("--") {
            return fail(&format!("unknown option {a} (see --help)"));
        } else if task.is_some() {
            return fail("give the task as one quoted argument");
        } else {
            task = Some(a.to_string());
        }
        i += 1;
    }
    let (Some(endpoint), Some(model), Some(task)) = (opts.get("--endpoint"), opts.get("--model"), task) else {
        return fail("needs --endpoint, --model and a task (see --help)");
    };
    let Some(mode) = Mode::parse(opts.get("--mode").map_or("ask", String::as_str)) else {
        return fail("--mode is ask, auto-edit or plan");
    };
    let num = |k: &str, def: u64, lo: u64, hi: u64| -> Option<u64> {
        opts.get(k).map_or(Some(def), |v| v.parse::<u64>().ok()).filter(|n| (lo..=hi).contains(n))
    };
    let (Some(max_steps), Some(max_tokens), Some(timeout)) =
        (num("--max-steps", 30, 1, 60), num("--max-tokens", 2048, 64, 8192), num("--command-timeout", 300, 1, 3600))
    else {
        return fail("--max-steps is 1..60, --max-tokens 64..8192, --command-timeout 1..3600");
    };
    let root = match opts.get("--root") {
        Some(r) => PathBuf::from(r),
        None => match std::env::current_dir() {
            Ok(d) => d,
            Err(_) => return fail("cannot tell the current folder; pass --root"),
        },
    };
    let project_id = opts.get("--project").cloned();
    if project_id.as_deref().is_some_and(|p| !develop::is_id(p)) {
        return fail("--project needs a board project id");
    }
    // The board is opened only when a project is named (TODO items); its folder must be absolute.
    let store = match (&project_id, data_dir.or_else(default_data_dir)) {
        (Some(_), Some(d)) if d.is_absolute() => Some(DevelopStore::new(d.join("develop"))),
        (Some(_), _) => return fail("cannot tell where the NEXUS Desktop data folder is; pass --nexus-data-dir=PATH"),
        (None, _) => None,
    };
    // SECURITY: the key only from the environment (CWE-214); never printed.
    let key = std::env::var("NEXUS_API_KEY").ok().filter(|k| !k.is_empty());
    let mut m = match HttpModel::new(endpoint, model, key, max_tokens as u32) {
        Ok(m) => m,
        Err(e) => return fail(&e),
    };
    m.warm = warm;
    // --check takes a JSON array (argv, no shell), e.g. '["python3","-m","pytest","-q"]'.
    let check: Vec<String> = match opts.get("--check") {
        None => Vec::new(),
        Some(j) => match serde_json::from_str::<Vec<String>>(j) {
            Ok(v) if !v.is_empty() && v.len() <= 64 => v,
            _ => return fail("--check takes a JSON array such as '[\"python3\",\"-m\",\"pytest\"]'"),
        },
    };
    let Some(sandbox) = Sandbox::parse(opts.get("--sandbox").map_or("auto", String::as_str)) else {
        return fail("--sandbox is auto, on or off");
    };
    let spec = AgentSpec {
        task,
        root,
        mode,
        max_steps: max_steps as usize,
        project_id,
        command_timeout_secs: timeout,
        check,
        show_answers: show,
        sandbox,
        allow_net: net,
    };
    match agent_cli::run(&spec, &mut m, &mut TerminalApprover, store.as_ref(), &mut io::stderr()) {
        Ok(rep) => {
            println!("{}", rep.to_json());
            if rep.finished {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => fail(&e),
    }
}
