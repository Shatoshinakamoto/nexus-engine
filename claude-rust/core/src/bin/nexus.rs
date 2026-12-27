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

use claude_rust_core::agent_cli::{self, AgentSpec, AgentState, Mode, Sandbox, SessionMeta, SessionStore, TerminalApprover};
use claude_rust_core::agent_worktrees::AgentWorktrees;
use claude_rust_core::coord::CoordStore;
use claude_rust_core::develop::{self, DevelopStore};
use claude_rust_core::roster;
use claude_rust_core::checkpoints::TurnGuard;
use claude_rust_core::guards_cli;
use claude_rust_core::task_budget::with_budget;
use claude_rust_core::trees_cli;
use claude_rust_core::turn_journal::{self, Entry, Origin, State, TurnStore};
use claude_rust_core::usage_limit;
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
     \x20 nexus --resume ID [options] [\"MORE INSTRUCTIONS\"]   continue a saved session\n\
     \x20 nexus sessions [list | show ID | compact ID | rm ID]\n\
     \x20 nexus sessions prompts ID | rewind ID [--before N] [--files] | fork ID [--agent NAME --excerpt FILE]\n\
    \x20                                          go back to before a prompt, or try another way in a new worktree\n\
    \x20 nexus sessions held [--json] | resend ID [options] | drop ID   turns that were on their way when a program died;\n\
     \x20                         nothing is sent again until you say so\n\
     \x20 nexus sessions switch ID --endpoint URL --model NAME [--key-env VAR] [options]   go on with another model after\n\
     \x20                         \"usage limit reached\": it gets the saved context; to stay, use resend later\n\
     \x20 nexus fast ARGS...       run fast-anything (pinned fork, third_party/fast-anything) with ARGS; see\n\
     \x20                         docs/features/fast-anything.md. As its agent: --agent \"nexus --endpoint URL --model NAME\n\
     \x20                         --mode auto-edit -\" (task on standard input; commands are then always refused)\n\
     \x20 nexus agents [DIVISION] [--roster FILE]   list the imported agent roster (one JSON line per agent)\n\
     \x20 nexus a2a list|add|card|send|get|tasks|cancel|approve|reject ...   hand tasks to allow-listed A2A 1.0 agents (opt-in; nexus a2a --help)\n\
     \x20 nexus team list | show SLUG [--format md|json] | deploy SLUG --project ID  [--from DIR] [--roster FILE]\n\
     \x20                         runbook team templates from The Agency's playbook (third_party/agency-agents)\n\
     \x20 nexus pack [FOLDER] [-o FILE] [--format md|xml] [--include GLOB] [--exclude GLOB] [--signatures]\n\
     \x20       [--max-tokens N]   pack a project folder into one model-ready file, secrets kept out (nexus pack --help)\n\
     \x20 nexus get TARGET [--quant NAME] [--list] [--yes]   search and download a model into the NEXUS library (nexus get --help)\n\
     \x20 nexus check FILE... [--json]   check .nxs, JSON, YAML and NEXUS settings files (nexus check --help)\n\
     \x20 nexus explain [BASE..HEAD | --diff FILE] [--folder DIR] [--json] [-o FILE]   explain outline of a diff:\n\
     \x20                         checked / reached / assumed / unexplained per changed symbol (nexus explain --help)\n\
     \x20 nexus lean check --challenge FILE --solution FILE | nexus lean mcp   check Lean 4 proofs with the Lean kernel;\n\
     \x20                         receipts kept as evidence (nexus lean --help)\n\
     \x20 nexus usage [--days N] [--prices FILE] [--local-free]   tokens (and cost, when priced) of saved runs per\n\
     \x20                         model and per day\n\
     \x20 nexus schedule add|list|log|pause|resume|rm|run-due|loop   saved tasks on an interval; nobody is asked,\n\
     \x20                         every question is answered no and listed (nexus schedule --help)\n\
     \x20 nexus rail run [options] -- COMMAND ARGS... | rail list | rail show [ID]   run a test command unchanged and see\n\
     \x20                         its tests live, here and in the desktop's Test rail panel (nexus rail --help)\n\
     \x20 nexus teleport pack|send|accept|unpack|confirm|status|where   move a git checkout to another of your machines\n\
     \x20                         (nexus teleport --help)\n\
     \x20 nexus checkpoint list|take|show|diff|restore|auto   save and bring back the files of a git checkout, by hand or\n\
     \x20                         around every agent turn (nexus checkpoint --help)\n\
     \x20 nexus worktree new|list|finish|remove   a checkout of its own for an agent; run one there with --worktree ID\n\
     \x20                         (nexus worktree --help)\n\
     \x20 nexus memory list|show|save|delete|search|use|preview|proposals|accept|reject|propose   notes about this\n\
     \x20                         repository, for you and, once you switch it on, for agents (nexus memory --help)\n\
     \x20 nexus notes add|list|edit|remove|prompt|withdraw|clear   review notes on lines of files, as one numbered\n\
     \x20                         prompt for an agent (nexus notes --help)\n\
     \x20 nexus traces index|search|file|show|days|export|sources|delete   find your agent sessions again: a masked\n\
     \x20                         index on this computer (nexus traces --help)\n\
     \x20 nexus run-code [FILE|-] [--block N] [--lang L] [--allow-net]   run one chat code block (python, js, sh) in\n\
     \x20                         the sandbox after your yes (nexus run-code --help)\n\
     \x20 nexus image|music|voice|video \"PROMPT\" [--out FILE] [--endpoint URL] [--size WxH] [--steps N] [--seconds S]\n\
     \x20       [--seed N] [--voice NAME] [--consent ID]   make one file on the native runtime (default\n\
     \x20       http://127.0.0.1:11436); its AI-generated mark and signature are verified; FILE.provenance.json is written\n\
     \n\
     options:\n\
     \x20 --endpoint URL          OpenAI-compatible server: https, or http on this computer (e.g. http://127.0.0.1:PORT)\n\
     \x20 --model NAME            model name the server knows\n\
     \x20 --auto                  pick the model for this computer from the endpoint's list (fits free memory, coder first,\n\
     \x20                         measured once and cached); --auto-refresh measures again\n\
     \x20 --mode ask|auto-edit|plan   ask: every change and command asks (default); auto-edit: changes applied, commands ask;\n\
     \x20                         plan: read-only, plan items only\n\
     \x20 --root DIR              project folder (default: the current folder)\n\
     \x20 --project ID            Develop board project for TODO items (as the model actor)\n\
     \x20 --max-steps N           1..60 (default 30)\n\
     \x20 --max-tokens N          answer length per step, 64..8192 (default 2048)\n\
     \x20 --command-timeout S     seconds per command, 1..3600 (default 300)\n\
     \x20 --check 'JSON'          your own check, argv as a JSON array (no shell): run when the model says DONE; if it\n\
     \x20                         fails, the output goes back to the model instead of ending\n\
     \x20 --challenge FILE        a challenge (JSON: frozen files + independent checkers); on DONE the frozen files must\n\
     \x20                         be unchanged and EVERY checker must pass; each verdict is in the report\n\
     \x20 --challenge-sha256 HEX  refuse to start unless the challenge file hashes to HEX\n\
     \x20 --sandbox auto|on|off   isolate commands and the check (default auto: Linux bubblewrap, macOS Seatbelt;\n\
     \x20                         without one, as on Windows, commands run with your rights and the question says so;\n\
     \x20                         on: refuse commands without a sandbox, so all of them on Windows; off: no isolation)\n\
     \x20 --allow-net             let sandboxed commands use the network (default: no network in the sandbox)\n\
     \x20 --show-answers          print each model answer (control characters removed)\n\
     \x20 --live                  stream answers and type into them: text = add context, !text = interrupt now,\n\
     \x20                         >text = after this answer (mid-prompt injection; nexus-runtime or the NEXUS proxy)\n\
     \x20 --tools URL             MCP tools through a NEXUS proxy (https, or http on this computer): the task is routed to\n\
     \x20                         the fitting tools; the model calls them with TOOL lines and you approve every call\n\
     \x20 --media URL             pictures, clips and music through the media queue of a NEXUS runtime started with\n\
     \x20                         NEXUS_MEDIA_STUDIO=1 (https, or http on this computer); you approve every call\n\
     \x20 --warm                  keep the model's KV between steps (nexus-runtime only; same answers, less prefill)\n\
     \x20 --resume ID             continue session ID (task, folder, endpoint, model, mode and check come from it unless given)\n\
     \x20 --no-save               do not save this run as a session\n\
     \x20 --budget ID             pay every model call of this run, and of everything it starts, from this budget\n\
     \x20                         (nexus-develop budget --help); when it is used up the run stops and can be resumed\n\
     \x20 --budget-turns N        make a new budget for this run: at most N model calls\n\
     \x20 --budget-tokens N       the same for tokens (reported by the server, else estimated)\n\
     \x20 --budget-seconds N      the same for seconds of model time\n\
     \x20 --plan-files            keep .nexus-plan/plan.md, progress.md and findings.md in the folder and show them every\n\
     \x20                         step, so the run picks up after compaction or --resume (the model may edit plan.md\n\
     \x20                         and findings.md without asking; NEXUS writes progress.md)\n\
     \x20 --agent SLUG            work as an imported specialist (persona text in front of the system prompt only; it\n\
     \x20                         cannot change tools, approvals or the sandbox); list them with: nexus agents [DIVISION]\n\
     \x20 --roster FILE           roster JSON for --agent / agents (default <data dir>/roles/roster.json, made by\n\
     \x20                         nexus-catdb roles import --out)\n\
     \x20 TASK \"-\"                read the task from standard input (at most 256 KiB of UTF-8 text)\n\
     \x20 --nexus-data-dir=PATH   NEXUS Desktop data folder (absolute; default: this user's)\n\
     \x20 -h, --help              this text\n\
     \n\
     \x20 --key-env VAR           with `sessions switch`: the environment variable with the key of the new endpoint;\n\
     \x20                         NEXUS_API_KEY is never sent to another endpoint than the session's own\n\
     environment: NEXUS_API_KEY  bearer key for the endpoint, if it needs one\n\
     \x20            NEXUS_TOOLS_KEY  bearer key for the --tools proxy, if it needs one\n\
     \x20            NEXUS_MANAGEMENT_TOKEN  the runtime's management token for image/music/voice/video and --media, if it\n\
     \x20                             has one\n\
     \x20            NEXUS_FAST_ANYTHING_BIN  absolute path of the fast-anything program for `nexus fast`\n"
}

fn sessions_cmd(store: &SessionStore, turns: &TurnStore, rest: &[String], develop_dir: Option<&std::path::Path>) -> ExitCode {
    let fail = |m: &str| {
        eprintln!("nexus: {m}");
        ExitCode::from(2)
    };
    match rest.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] | ["list"] => {
            for (m, done, steps) in store.list() {
                let task: String = m.task.chars().take(70).collect::<String>().replace(['\n', '\r'], " ");
                println!("{}  {:>3} steps  {}  {}  {task}", m.id, steps, if done { "done " } else { "open " }, m.mode);
            }
            ExitCode::SUCCESS
        }
        ["show", id] => match store.load(id) {
            Ok((m, st)) => {
                println!("{}", serde_json::json!({"id": m.id, "task": m.task, "root": m.root, "mode": m.mode, "endpoint": m.endpoint,
                    "model": m.model, "check": m.check, "created": m.created, "updated": m.updated, "summary": st.summary,
                    "stepsKept": st.steps.len(), "report": st.report.to_json()}));
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        },
        // SHP-11: the journal goes first, so a session that a program works on is not removed under it.
        ["rm", id] => match turns.remove(id).and_then(|()| store.remove(id)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(&e),
        },
        // SHP-11: what a program left open when it died.
        ["held"] | ["held", "--json"] => {
            turns.prune();
            let held = turns.held();
            if rest.len() == 2 {
                println!("{}", serde_json::json!({"held": held.iter().map(|e| e.to_json()).collect::<Vec<_>>()}));
            } else if held.is_empty() {
                println!("nothing is held for review");
            } else {
                for e in &held {
                    println!("{}  {}  {:<18}  from {}: {}", e.id, e.key, held_state(e), e.origin, e.describe());
                    for f in &e.what.files {
                        println!("    file: {f}");
                    }
                }
                println!("send again: nexus sessions resend ID   leave it: nexus sessions drop ID");
                if held.iter().any(|e| e.limit.is_some()) {
                    println!("{SWITCH_HINT}");
                }
            }
            ExitCode::SUCCESS
        }
        ["drop", id] => match turns.drop_held(id) {
            Ok(n) => {
                println!("dropped {n}; nothing was sent");
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        },
        ["compact", id] => {
            let (m, mut st) = match store.load(id) {
                Ok(x) => x,
                Err(e) => return fail(&e),
            };
            let key = std::env::var("NEXUS_API_KEY").ok().filter(|k| !k.is_empty());
            let mut model = match HttpModel::new(&m.endpoint, &m.model, key, 1024) {
                Ok(x) => x,
                Err(e) => return fail(&e),
            };
            // SHP-14: a compaction is a model call too: paid from the session's budget, if it has one.
            let paid = guards_cli::budget_for_nexus(None, [None; 3], &m.budget, develop_dir, None, std::path::Path::new(&m.root))
                .and_then(|p| with_budget(&mut model, p.as_ref(), "compact", 1024, |x| agent_cli::compact(x, &mut st, 2)));
            let made = match paid {
                Ok((_, Some(why))) | Err(why) => return fail(&why),
                Ok((made, None)) => made,
            };
            if made {
                if let Err(e) = store.save(&m, &st) {
                    return fail(&e);
                }
                println!("compacted; summary:\n{}", st.summary);
            } else {
                println!("nothing to compact");
            }
            ExitCode::SUCCESS
        }
        _ => fail("sessions takes list, show ID, prompts ID, rewind ID, fork ID, compact ID, rm ID, held, resend ID, switch ID or drop ID"),
    }
}

/// How a held entry is called.
fn held_state(e: &Entry) -> &'static str {
    if e.uncertain() { "dispatch uncertain" } else { "not sent" }
}

/// SHP-11 `nexus sessions resend ID [run options]`: the person's yes to send a held turn again. For a background thread
/// its messages become unread again. For a `nexus` session this returns the arguments of the run that goes on with it.
fn resend_args(turns: &TurnStore, data_dir: &std::path::Path, rest: &[String]) -> Result<Option<Vec<String>>, String> {
    let id = rest.first().ok_or("resend needs an id from `nexus sessions held`")?;
    let found = turns.find(id)?;
    let key = found[0].key.clone();
    if !agent_cli::is_session_id(&key) {
        if rest.len() > 1 {
            return Err("a thread's turn takes no options".into());
        }
        let n = turns.resend_to_thread(&CoordStore::new(data_dir.join("develop")), &key)?;
        println!("{n} message(s) of {key} are unread again; the thread answers when its runner or chat is running");
        return Ok(None);
    }
    let mut args = vec!["--resume".to_string(), key];
    args.extend(rest[1..].iter().cloned());
    Ok(Some(args))
}

/// SHP-15: how to go on elsewhere, for the places that show a held usage limit.
const SWITCH_HINT: &str = "switch and share the context with another model: nexus sessions switch ID --endpoint URL --model NAME [--key-env VAR]";

/// SHP-15 `nexus sessions switch ID --endpoint URL --model NAME [--key-env VAR] [run options]`: the person's yes to go on
/// with another model after the provider's usage limit. Returns the arguments of that run and the `--key-env` name.
///
/// SECURITY: only for a session whose held turns were all refused unanswered. A turn that may have gone out is decided
/// on its own first, so switching can never do something twice (CWE-694). An agent cannot switch: a program that a
/// budgeted run started is refused (NIST AC-6).
fn switch_args(turns: &TurnStore, rest: &[String]) -> Result<(Vec<String>, Option<String>), String> {
    if claude_rust_core::task_budget::is_child() {
        return Err("only the person can switch the model of a run".into());
    }
    let id = rest.first().ok_or("switch needs an id from `nexus sessions held`")?;
    let found = turns.find(id)?;
    let key = found[0].key.clone();
    if !agent_cli::is_session_id(&key) {
        return Err(format!("{key} is a background thread: start its runner with the other --endpoint and --model, then: nexus sessions resend {key}"));
    }
    if turns.find(&key)?.iter().any(|e| e.limit.is_none()) {
        return Err(format!("this session does not wait for a usage limit; decide with: nexus sessions resend {key}   or: nexus sessions drop {key}"));
    }
    let (mut args, mut key_env) = (vec!["--resume".to_string(), key], None);
    let mut it = rest[1..].iter();
    while let Some(a) = it.next() {
        if a == "--key-env" {
            key_env = Some(it.next().ok_or("--key-env needs a value")?.clone());
        } else {
            args.push(a.clone());
        }
    }
    if !["--endpoint", "--model"].iter().all(|k| args.iter().any(|a| a == k)) {
        return Err("switch needs --endpoint and --model: where to go on".into());
    }
    Ok((args, key_env))
}

/// CLI-5 `nexus image|music|voice|video "PROMPT" [options]`: one file from a prompt on the native runtime, with its
/// provenance mark verified. Prints one JSON line; exit 0 made, 1 refused by the runtime, 2 usage.
fn media_cmd(kind: claude_rust_core::agent_media::MediaKind, rest: &[String]) -> ExitCode {
    use claude_rust_core::agent_media::{make, parse_size, MediaOptions};
    let fail = |m: &str| {
        eprintln!("nexus: {m}");
        ExitCode::from(2)
    };
    let mut o = MediaOptions::default();
    let (mut endpoint, mut out, mut prompt) = ("http://127.0.0.1:11436".to_string(), None::<PathBuf>, None::<String>);
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i].as_str();
        let val = rest.get(i + 1).cloned();
        let needs = ["--endpoint", "--out", "--size", "--steps", "--seconds", "--seed", "--voice", "--consent"];
        if needs.contains(&a) {
            let Some(v) = val else { return fail(&format!("{a} needs a value")) };
            let bad = |what: &str| fail(&format!("{a}: {what}"));
            match a {
                "--endpoint" => endpoint = v,
                "--out" => out = Some(PathBuf::from(v)),
                "--size" => match parse_size(&v) {
                    Some(s) => o.size = Some(s),
                    None => return bad("WxH, multiples of 64, 64..768"),
                },
                "--steps" => match v.parse() {
                    Ok(n) => o.steps = Some(n),
                    Err(_) => return bad("a whole number"),
                },
                "--seconds" => match v.parse() {
                    Ok(n) => o.seconds = Some(n),
                    Err(_) => return bad("a number"),
                },
                "--seed" => match v.parse() {
                    Ok(n) => o.seed = Some(n),
                    Err(_) => return bad("a whole number"),
                },
                "--voice" => o.voice = Some(v),
                _ => o.consent_id = Some(v),
            }
            i += 2;
            continue;
        }
        if a.starts_with("--") {
            return fail(&format!("unknown option {a} (see --help)"));
        }
        if prompt.is_some() {
            return fail("give the prompt as one quoted argument");
        }
        prompt = Some(a.to_string());
        i += 1;
    }
    let Some(prompt) = prompt else { return fail("give a prompt") };
    let token = std::env::var("NEXUS_MANAGEMENT_TOKEN").ok().filter(|t| !t.is_empty());
    match make(&endpoint, token.as_deref(), kind, &prompt, &o, out.as_deref()) {
        Ok(r) => {
            if r.signature != "valid" {
                eprintln!("nexus: note: the provenance signature is {} (expected valid)", r.signature);
            }
            println!("{}", r.to_json());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("nexus: {e}");
            ExitCode::from(1)
        }
    }
}

/// NTI-40: `nexus fast ARGS...` - runs the fast-anything program with ARGS and returns its exit code.
///
/// Security: ARGS are passed as an argument vector (no shell, CWE-78); the program path is absolute and comes from
/// NEXUS_FAST_ANYTHING_BIN, the folder of this program, or an absolute PATH entry (CWE-426). Standard input, output
/// and error are inherited so fast-anything's own prompts and reports reach the person unchanged; the environment is
/// inherited too, which is how NEXUS_API_KEY reaches a `nexus` agent that fast-anything starts.
fn fast_cmd(rest: &[String]) -> ExitCode {
    use claude_rust_core::agent_fast;
    let bin = match agent_fast::locate(std::env::var_os(agent_fast::BIN_ENV), std::env::current_exe().ok(), std::env::var_os("PATH")) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("nexus: {e}");
            return ExitCode::from(2);
        }
    };
    match std::process::Command::new(&bin).args(rest).status() {
        Ok(st) => ExitCode::from(agent_fast::exit_code(st.code())),
        Err(_) => {
            // SECURITY: no OS error detail or path echo beyond what the person configured (CWE-209).
            eprintln!("nexus: could not start fast-anything");
            ExitCode::from(2)
        }
    }
}

/// NTI-108: help text for `nexus explain`.
fn explain_usage() -> &'static str {
    "nexus explain: explain outline of a diff, where to look first\n\
     \n\
     usage: nexus explain [RANGE] [options]\n\
     \x20 RANGE                   BASE..HEAD, or BASE (= BASE..HEAD): the commits in that range. Without RANGE and\n\
     \x20                         without --diff: the uncommitted changes in the folder (git diff HEAD)\n\
     \x20 --diff FILE             explain a patch file instead (`-` = standard input); git is never run. The new\n\
     \x20                         side is read from --folder (make it with: git diff --unified=0 BASE HEAD)\n\
     \x20 --message FILE          with --diff: the commit message(s) of the change (counts as an explanation)\n\
     \x20 --folder DIR            the project folder (default: the current folder)\n\
     \x20 --json                  print the outline as JSON instead of Markdown\n\
     \x20 --prove --test \"CMD\"    prove the marks (a mutation check), RANGE ending at HEAD only: each\n\
     \x20                         checked and reached Rust function (and --sample N others, default 5) gets\n\
     \x20                         panic! first in its body, CMD runs (split on spaces, no shell), the file is\n\
     \x20                         restored. RUNS YOUR TESTS once per function; needs no uncommitted edits and a\n\
     \x20                         passing CMD first\n\
     \x20 --prove-path PREFIX     with --prove: only functions under this relative path (repeatable): the code CMD\n\
     \x20                         really builds and runs (e.g. crates/my-crate)\n\
     \x20 --test-timeout S        with --prove: seconds per test run (10..7200, default 900)\n\
     \x20 -o, --out FILE          write to a NEW file (never overwritten; owner-only)\n\
     \x20 -h, --help              this help\n\
     \n\
     Marks: checked = a test names it; reached = a checked symbol uses it; assumed = only explained (doc comment,\n\
     commit message, docs); unexplained = neither, review these first. Files come after the code they use.\n\
     git runs only in a plain repository: if .git/config sets a key that can start a program (fsmonitor, textconv,\n\
     filters, includes, ...), nexus explain refuses and you make the patch yourself and use --diff.\n\
     Exit: 0 ok, 1 write failed, 2 usage error or refused.\n"
}

/// NTI-108: `nexus explain [RANGE | --diff FILE] [options]` - prints the explain outline of a diff
/// (claude_rust_core::explain_diff over nexus_codescan::explain).
///
/// Security: git runs only after the repository config passed the allow-list (explain_diff::check_repo_config,
/// CWE-94) and only with fixed hardened arguments; `--diff` never runs anything. The range is checked by
/// `valid_rev` (CWE-88). `-o` creates a new owner-only file (create_new, CWE-59/CWE-367/CWE-276). The patch is
/// read capped (CWE-400). Errors name no absolute path or OS error (CWE-209).
fn explain_cmd(rest: &[String]) -> ExitCode {
    use claude_rust_core::explain_diff::{self, Source};
    let fail = |m: &str| {
        eprintln!("nexus explain: {m}");
        ExitCode::from(2)
    };
    let (mut range, mut diff, mut message, mut folder, mut out) = (None, None, None, None, None);
    let mut json = false;
    // NTI-108 "prove the marks": opt-in mutation check (claude_rust_core::explain_prove).
    let (mut prove, mut test_cmd, mut prove_paths) = (false, None::<String>, Vec::<String>::new());
    let (mut sample, mut test_timeout) = (5usize, 900u64);
    // NTI-135 (owner review NTI-PC-53): summaries for people and the change itself.
    let (mut summarize, mut model, mut endpoint, mut no_changes) =
        (false, None::<String>, "http://127.0.0.1:11436".to_string(), false);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| it.next().cloned().ok_or_else(|| format!("{name} needs a value"));
        match a.as_str() {
            "-h" | "--help" => {
                print!("{}", explain_usage());
                return ExitCode::SUCCESS;
            }
            "--diff" => match value(a) {
                Ok(v) => diff = Some(v),
                Err(e) => return fail(&e),
            },
            "--message" => match value(a) {
                Ok(v) => message = Some(PathBuf::from(v)),
                Err(e) => return fail(&e),
            },
            "--folder" => match value(a) {
                Ok(v) => folder = Some(PathBuf::from(v)),
                Err(e) => return fail(&e),
            },
            "-o" | "--out" => match value(a) {
                Ok(v) => out = Some(PathBuf::from(v)),
                Err(e) => return fail(&e),
            },
            "--json" => json = true,
            "--prove" => prove = true,
            "--summarize" => summarize = true,
            "--no-changes" => no_changes = true,
            "--model" => match value(a) {
                Ok(v) => model = Some(v),
                Err(e) => return fail(&e),
            },
            "--endpoint" => match value(a) {
                Ok(v) => endpoint = v,
                Err(e) => return fail(&e),
            },
            "--test" => match value(a) {
                Ok(v) => test_cmd = Some(v),
                Err(e) => return fail(&e),
            },
            "--prove-path" => match value(a) {
                Ok(v) => prove_paths.push(v),
                Err(e) => return fail(&e),
            },
            "--sample" => match value(a).map(|v| v.parse::<usize>()) {
                Ok(Ok(n)) if n <= claude_rust_core::explain_prove::MAX_SAMPLE => sample = n,
                _ => return fail("--sample takes a number from 0 to 100"),
            },
            "--test-timeout" => match value(a).map(|v| v.parse::<u64>()) {
                Ok(Ok(n)) if (10..=claude_rust_core::explain_prove::MAX_RUN_SECS).contains(&n) => test_timeout = n,
                _ => return fail("--test-timeout takes seconds from 10 to 7200"),
            },
            s if s.starts_with('-') => {
                return fail(&format!("unknown option {}; see nexus explain --help", shown_arg(s)))
            }
            s => {
                if range.is_some() {
                    return fail("give at most one RANGE");
                }
                range = Some(s.to_string());
            }
        }
    }
    let root = folder.unwrap_or_else(|| PathBuf::from("."));
    if !root.is_dir() {
        return fail("--folder must be a folder");
    }
    let source = match (diff, range) {
        (Some(_), Some(_)) => return fail("give either RANGE or --diff, not both"),
        (Some(d), None) => {
            let mut raw = Vec::new();
            // SECURITY: read one byte past the cap so a too-large patch is refused, not loaded (CWE-400).
            let cap = explain_diff_cap();
            let read = if d == "-" {
                io::Read::read_to_end(&mut io::Read::take(io::stdin().lock(), cap + 1), &mut raw)
            } else {
                std::fs::File::open(&d).and_then(|f| io::Read::read_to_end(&mut io::Read::take(f, cap + 1), &mut raw))
            };
            if read.is_err() {
                return fail("the patch file cannot be read");
            }
            if raw.len() as u64 > cap {
                return fail("the patch is larger than 64 MiB");
            }
            let message = match message {
                Some(m) => match claude_rust_core::fsutil::read_text_capped(&m, 1 << 20) {
                    Ok(Some(s)) => s,
                    _ => return fail("the message file cannot be read (at most 1 MiB of text)"),
                },
                None => String::new(),
            };
            Source::Patch {
                diff: String::from_utf8_lossy(&raw).into_owned(),
                root,
                message,
            }
        }
        (None, r) => {
            if message.is_some() {
                return fail("--message goes with --diff (a range reads its own commit messages)");
            }
            match r {
                Some(r) => match explain_diff::parse_range(&r) {
                    Ok((base, head)) => Source::Range { root, base, head },
                    Err(e) => return fail(&e),
                },
                None => Source::WorkingTree { root },
            }
        }
    };
    // NTI-108: --prove needs a commit range ending at the checked-out commit (the files on disk are mutated) and a
    // test command the person typed; refused before anything runs otherwise.
    let prove_head = match (&source, prove, &test_cmd) {
        (_, false, None) if prove_paths.is_empty() => None,
        (_, false, _) => return fail("--test and --prove-path go with --prove"),
        (_, true, None) => return fail("--prove needs --test \"CMD\" (your test command, e.g. cargo test -p my-crate)"),
        (Source::Range { head, .. }, true, Some(_)) => Some(head.clone()),
        (_, true, Some(_)) => {
            return fail("--prove needs a commit RANGE ending at HEAD (the files on disk are mutated)")
        }
    };
    // NTI-135: the model client is built (and the endpoint checked: https, or loopback http) before git runs.
    let mut summarizer = match (summarize, &model) {
        (false, None) => None,
        (false, Some(_)) => return fail("--model goes with --summarize"),
        (true, None) => return fail("--summarize needs --model M (a model your endpoint serves)"),
        (true, Some(m)) => {
            // SECURITY: the key only from the environment (CWE-214); never printed.
            let key = std::env::var("NEXUS_API_KEY").ok().filter(|k| !k.is_empty());
            match claude_rust_core::work_loop::HttpModel::new(&endpoint, m, key, 1200) {
                Ok(c) => Some(c),
                Err(e) => return fail(&e),
            }
        }
    };
    let (outline, notes) = match explain_diff::run(&source) {
        Ok(x) => x,
        Err(e) => return fail(&e),
    };
    let summary = match (&mut summarizer, &model) {
        (Some(c), Some(m)) => {
            use claude_rust_core::work_loop::Model;
            eprintln!("nexus explain: summarizing with {m} (one model call per changed file)");
            let mut chat = |sys: &str, user: &str| c.chat(sys, user);
            Some(claude_rust_core::explain_summary::summarize(
                &outline,
                &notes.view,
                &format!("model {m}"),
                &mut chat,
            ))
        }
        _ => None,
    };
    let proof = match (prove_head, &test_cmd) {
        (Some(head), Some(cmd)) => {
            use claude_rust_core::explain_prove::{prove, split_command, ProveOptions};
            eprintln!("nexus explain: proving the marks: your test command runs once per mutant, this takes a while");
            let opts = ProveOptions {
                argv: split_command(cmd),
                sample,
                limit: std::time::Duration::from_secs(test_timeout),
                only: prove_paths,
                env: None,
            };
            let root = match &source {
                Source::Range { root, .. } => root.clone(),
                _ => unreachable!("prove_head is only set for a range"),
            };
            match prove(&root, &head, &outline, &opts) {
                Ok(r) => Some(r),
                Err(e) => return fail(&format!("prove: {e}")),
            }
        }
        _ => None,
    };
    let mut text = if json {
        let v = serde_json::to_value(&outline).map(|mut v| {
            if let Some(p) = &proof {
                v["prove"] = serde_json::to_value(p).unwrap_or_default();
            }
            if let Some(sm) = &summary {
                v["summary"] = serde_json::to_value(sm).unwrap_or_default();
            }
            // NTI-135: the change itself per file (hunks with context).
            v["changes"] = serde_json::to_value(&notes.view).unwrap_or_default();
            v
        });
        match v.and_then(|v| serde_json::to_string_pretty(&v)) {
            Ok(s) => s + "\n",
            Err(_) => return fail("the outline could not be written as JSON"),
        }
    } else {
        // For people: the summary first (when asked for), then the outline, then the change itself.
        let mut t = String::new();
        if let Some(sm) = &summary {
            t.push_str(claude_rust_core::explain_summary::summary_markdown(sm).trim_start());
            t.push('\n');
        }
        t.push_str(&outline.to_markdown());
        if let Some(p) = &proof {
            t.push_str(&prove_markdown(p));
        }
        if !no_changes && !notes.view.files.is_empty() {
            t.push_str("\n## The change itself\n\n");
            for f in &notes.view.files {
                t.push_str(&nexus_codescan::explain_view::file_markdown(f));
                t.push('\n');
            }
            if notes.view.files_cut > 0 {
                t.push_str(&format!("{} more file(s) not shown (view limit).\n", notes.view.files_cut));
            }
        }
        t
    };
    if notes.untracked_hint && !json {
        text.push_str(
            "\nNote: new files git does not track yet are not in this outline (`git add -N FILE` adds them).\n",
        );
    }
    let written = match &out {
        Some(path) => {
            let mut o = std::fs::OpenOptions::new();
            // SECURITY: create_new never overwrites, truncates or follows an existing name (CWE-59, CWE-367).
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                // SECURITY: owner-only file (CWE-276).
                o.mode(0o600);
            }
            match o.open(path) {
                Ok(mut f) => io::Write::write_all(&mut f, text.as_bytes()).and_then(|_| f.sync_all()),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    return fail("the output file already exists; pick a new name (it is never overwritten)");
                }
                Err(e) => Err(e),
            }
        }
        None => io::Write::write_all(&mut io::stdout().lock(), text.as_bytes()),
    };
    if written.is_err() {
        eprintln!("nexus explain: the outline could not be written");
        return ExitCode::from(1);
    }
    if let Some(sm) = &summary {
        eprintln!(
            "nexus explain: summaries for {} file(s) in {} call(s), {} failed ({} file(s) saved by a half-diff retry, {} \
             follow-up call(s)); {} sentence(s) left out ({} claimed no change)",
            sm.files.len(),
            sm.calls,
            sm.failed_calls,
            sm.retried,
            sm.follow_ups,
            sm.dropped,
            sm.no_change_dropped
        );
    }
    eprintln!(
        "nexus explain: {} changed symbols: {} checked, {} reached, {} assumed, {} unexplained",
        outline.symbols.len(),
        outline.count(nexus_codescan::explain::Mark::Checked),
        outline.count(nexus_codescan::explain::Mark::Reached),
        outline.count(nexus_codescan::explain::Mark::Assumed),
        outline.count(nexus_codescan::explain::Mark::Unexplained)
    );
    ExitCode::SUCCESS
}

/// NTI-108: the "Prove the marks" section of the Markdown outline: caught/run per mark and the functions whose
/// mutant survived (the marks to distrust). Names come from the outline and are escaped by the library's `md`.
fn prove_markdown(p: &claude_rust_core::explain_prove::ProveReport) -> String {
    use nexus_codescan::explain::md;
    let mut t = String::from("\n## Prove the marks (mutation check)\n\n| Mark | Caught / run |\n|---|---|\n");
    for c in &p.by_mark {
        t.push_str(&format!("| {} | {} / {} |\n", c.mark.as_str(), c.caught, c.run));
    }
    if let Some(pct) = p.checked_and_reached_caught_pct {
        t.push_str(&format!("\nChecked and reached caught: {pct}%.\n"));
    }
    let left: Vec<_> = p.mutants.iter().filter(|m| m.result != "caught").collect();
    if !left.is_empty() {
        t.push_str("\nNot caught (a panic in these did not fail your tests):\n\n");
        for m in left {
            t.push_str(&format!("- `{}` ({}): {}\n", md(&m.handle), m.mark.as_str(), m.result));
        }
    }
    t
}

/// The patch size cap of `nexus explain --diff` (the library's limit).
fn explain_diff_cap() -> u64 {
    nexus_codescan::explain::MAX_DIFF as u64
}

/// An unknown option shown back to the person, cut to safe characters (CWE-150).
fn shown_arg(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '='))
        .take(40)
        .collect()
}

/// NTI-5: help text for `nexus pack`.
fn pack_usage() -> &'static str {
    "nexus pack: pack one project folder into one model-ready Markdown or XML file\n\
     \n\
     usage: nexus pack [FOLDER] [options]      FOLDER defaults to the current folder\n\
     \n\
     options:\n\
     \x20 -o, --out FILE          write to FILE (a new file; an existing one is never overwritten). Default: stdout\n\
     \x20 --format md|xml         output style (default md; a repomix.config.json output.style is honoured)\n\
     \x20 --include GLOB          only pack files matching GLOB (repeatable; gitignore glob syntax)\n\
     \x20 --exclude GLOB          never pack files or folders matching GLOB (repeatable; wins over .gitignore)\n\
     \x20 --signatures            shrink code files (rs, py, js/ts, go) to declarations and doc comments\n\
     \x20 --max-tokens N          fit about N tokens (1..100000000): lock files, fixtures and vendored code go first,\n\
     \x20                         then docs and tests, biggest first; every dropped file is listed\n\
     \x20 --max-file-kb N         skip files over N KiB (1..4096, default 256)\n\
     \x20 --no-gitignore          do not read .gitignore files\n\
     \x20 --no-config             do not read repomix.config.json\n\
     \x20 --tokenizer MODEL       exact token counts from the NEXUS runtime's own tokenizer for MODEL;\n\
     \x20                         the budget then uses them too. Without it, counts are estimates\n\
     \x20 --endpoint URL          the runtime for --tokenizer (default http://127.0.0.1:11436; https, or http on\n\
     \x20                         this computer only)\n\
     \x20 -h, --help              this text\n\
     \n\
     Never packed: .git, links, binary files, secret-looking files (.env*, keys, certificates, .npmrc, .netrc ...).\n\
     Packed text is redacted (tokens, key=value secrets, e-mail addresses, home-folder user names, private IPs,\n\
     private-key blocks). Without --tokenizer, token counts are estimates (4 characters per token).\n\
     environment: NEXUS_API_KEY  bearer key for --endpoint, if the runtime needs one\n\
     Exit: 0 ok, 1 write failed, 2 usage or token count failed.\n"
}

/// NTI-5: `nexus pack [FOLDER] [options]` - writes one model-ready file of a project folder (claude_rust_core::pack).
///
/// Security: reads only under FOLDER, never follows links, never reads secret-looking files, redacts the text it
/// packs (CWE-200, CWE-59; see the pack module header). `-o` creates a new file only (`create_new`, never truncates
/// or follows an existing name, CWE-59/CWE-367) with owner-only permissions on Unix. Numbers are range-checked
/// (CWE-20). Errors name no absolute path (CWE-209). NTI-73: `--tokenizer` asks the runtime for exact counts; the
/// endpoint must be https or loopback http (CWE-319), the key comes only from NEXUS_API_KEY (never a flag, so it
/// stays out of process lists; CWE-214), and a failed count fails the pack instead of falling back silently.
fn pack_cmd(rest: &[String]) -> ExitCode {
    use claude_rust_core::pack::{self, PackFormat, PackOptions};
    let fail = |m: &str| {
        eprintln!("nexus pack: {m}");
        ExitCode::from(2)
    };
    let mut folder: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut format: Option<PackFormat> = None;
    let (mut include, mut exclude) = (Vec::new(), Vec::new());
    let (mut signatures, mut no_gitignore, mut no_config) = (false, false, false);
    let mut max_tokens: Option<u64> = None;
    let mut max_file_kb: Option<u64> = None;
    let mut tokenizer: Option<String> = None;
    let mut endpoint = "http://127.0.0.1:11436".to_string();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| it.next().cloned().ok_or_else(|| format!("{name} needs a value"));
        match a.as_str() {
            "-h" | "--help" => {
                print!("{}", pack_usage());
                return ExitCode::SUCCESS;
            }
            "-o" | "--out" => match value(a) {
                Ok(v) => out = Some(PathBuf::from(v)),
                Err(e) => return fail(&e),
            },
            "--format" => match value(a).map(|v| PackFormat::parse(&v)) {
                Ok(Some(f)) => format = Some(f),
                Ok(None) => return fail("--format is md or xml"),
                Err(e) => return fail(&e),
            },
            "--include" => match value(a) {
                Ok(v) => include.push(v),
                Err(e) => return fail(&e),
            },
            "--exclude" => match value(a) {
                Ok(v) => exclude.push(v),
                Err(e) => return fail(&e),
            },
            "--max-tokens" => match value(a).map(|v| v.parse::<u64>()) {
                // SECURITY: range-checked number (CWE-20).
                Ok(Ok(n)) if (1..=100_000_000).contains(&n) => max_tokens = Some(n),
                Ok(_) => return fail("--max-tokens is a number from 1 to 100000000"),
                Err(e) => return fail(&e),
            },
            "--max-file-kb" => match value(a).map(|v| v.parse::<u64>()) {
                Ok(Ok(n)) if (1..=pack::MAX_FILE_BYTES_LIMIT / 1024).contains(&n) => max_file_kb = Some(n),
                Ok(_) => return fail("--max-file-kb is a number from 1 to 4096"),
                Err(e) => return fail(&e),
            },
            "--tokenizer" => match value(a) {
                Ok(v) => tokenizer = Some(v),
                Err(e) => return fail(&e),
            },
            "--endpoint" => match value(a) {
                Ok(v) => endpoint = v,
                Err(e) => return fail(&e),
            },
            "--signatures" => signatures = true,
            "--no-gitignore" => no_gitignore = true,
            "--no-config" => no_config = true,
            s if s.starts_with('-') => return fail(&format!("unknown option {s:?} (see nexus pack --help)")),
            s => {
                if folder.is_some() {
                    return fail("give at most one FOLDER");
                }
                folder = Some(PathBuf::from(s));
            }
        }
    }
    let mut opts = PackOptions::new(folder.unwrap_or_else(|| PathBuf::from(".")));
    // The repository's repomix.config.json is read first; the person's flags then win over it.
    if !no_config {
        if let Err(e) = opts.apply_repomix_config() {
            return fail(&e);
        }
    }
    opts.include.extend(include);
    opts.exclude.extend(exclude);
    if let Some(f) = format {
        opts.format = f;
    }
    if signatures {
        opts.signatures = true;
    }
    if no_gitignore {
        opts.use_gitignore = false;
    }
    opts.max_tokens = max_tokens.or(opts.max_tokens);
    if let Some(kb) = max_file_kb {
        opts.max_file_bytes = kb * 1024;
    }
    if let Some(model) = &tokenizer {
        // SECURITY: the key only from the environment, never echoed (CWE-214, CWE-532).
        let key = std::env::var("NEXUS_API_KEY").ok().filter(|k| !k.is_empty());
        match pack::runtime_counter(&endpoint, model, key) {
            Ok(c) => opts.counter = Some(c),
            Err(e) => return fail(&e),
        }
    }
    let packed = match pack::collect(&opts) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let text = pack::render(&packed, opts.format);
    let written = match &out {
        Some(path) => {
            let mut o = std::fs::OpenOptions::new();
            // SECURITY: create_new never overwrites, truncates or follows an existing name (CWE-59, CWE-367).
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                // SECURITY: owner-only file; the pack holds a whole project's text (CWE-276).
                o.mode(0o600);
            }
            match o.open(path) {
                Ok(mut f) => io::Write::write_all(&mut f, text.as_bytes()).and_then(|_| f.sync_all()),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    return fail("the output file already exists; pick a new name (it is never overwritten)");
                }
                Err(e) => Err(e),
            }
        }
        None => io::Write::write_all(&mut io::stdout().lock(), text.as_bytes()),
    };
    if written.is_err() {
        // SECURITY: no OS error text or path (CWE-209).
        eprintln!("nexus pack: the pack could not be written");
        return ExitCode::from(1);
    }
    let redacted: usize = packed.files.iter().map(|f| f.redactions).sum();
    let tokens = match &packed.tokenizer {
        Some(m) => format!("{} tokens (tokenizer of {m})", packed.total_tokens),
        None => format!("about {} tokens", packed.total_tokens),
    };
    eprintln!(
        "nexus pack: {} files, {}, {} left out, {} redactions, sha256 {}",
        packed.files.len(),
        tokens,
        packed.left_out.len(),
        redacted,
        packed.sha256
    );
    ExitCode::SUCCESS
}

/// NTI-64: `nexus run-code [FILE|-] [options]`: run one code block from a chat answer in the sandbox after a yes.
///
/// Security: model code is never run without the person's yes (the terminal question, or `--yes` typed by the
/// person after reading the block; standard input used for the code means no terminal question, so `--yes` is then
/// required). The sandbox is on by default (no sandbox = no run, unless `--sandbox off`), no network unless
/// `--allow-net` (NIST SC-7). Input capped at 1 MiB (CWE-400); output has control characters removed (CWE-150).
fn run_code_cmd(rest: &[String]) -> ExitCode {
    use claude_rust_core::agent_cli::Approver;
    use claude_rust_core::code_runner::{self, Lang, RunRequest};
    let fail = |m: &str| {
        eprintln!("nexus run-code: {m}");
        ExitCode::from(2)
    };
    let usage = "nexus run-code: run one code block from a chat answer in the sandbox, after your yes\n\
                 \n\
                 usage: nexus run-code [FILE | -] [options]   FILE: a saved chat answer (Markdown) or a source file\n\
                 \n\
                 options:\n\
                 \x20 --block N            which runnable block (1 = first; default: the only one, else asks for N)\n\
                 \x20 --lang python|js|sh  the language (default: the block's fence tag, or the file extension)\n\
                 \x20 --sandbox on|auto|off  on (default): refuse without a sandbox; off: no isolation\n\
                 \x20 --allow-net          let the code use the network (default: none)\n\
                 \x20 --timeout S          seconds, 1..3600 (default 60)\n\
                 \x20 --yes                run without the terminal question (you read the block; needed with -)\n\
                 \n\
                 The block runs in a fresh empty folder that is removed afterwards. Exit: the block's result (0 passed,\n\
                 1 failed), 2 not run.\n";
    let (mut file, mut block, mut lang, mut net, mut yes) = (None::<String>, None::<usize>, None::<Lang>, false, false);
    let (mut sandbox, mut timeout) = (Sandbox::On, 60u64);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut value = |n: &str| it.next().cloned().ok_or_else(|| format!("{n} needs a value"));
        match a.as_str() {
            "-h" | "--help" => {
                print!("{usage}");
                return ExitCode::SUCCESS;
            }
            "--allow-net" => net = true,
            "--yes" => yes = true,
            "--block" => match value(a).map(|v| v.parse::<usize>()) {
                Ok(Ok(n)) if n >= 1 => block = Some(n),
                _ => return fail("--block is a number from 1"),
            },
            "--lang" => match value(a).map(|v| Lang::parse(&v)) {
                Ok(Some(l)) => lang = Some(l),
                _ => return fail("--lang is python, js or sh"),
            },
            "--sandbox" => match value(a).map(|v| Sandbox::parse(&v)) {
                Ok(Some(s)) => sandbox = s,
                _ => return fail("--sandbox is on, auto or off"),
            },
            "--timeout" => match value(a).map(|v| v.parse::<u64>()) {
                Ok(Ok(n)) if (1..=3600).contains(&n) => timeout = n,
                _ => return fail("--timeout is 1..3600 seconds"),
            },
            x if x.starts_with("--") => return fail(&format!("unknown option {x} (see --help)")),
            x if file.is_none() => file = Some(x.to_string()),
            _ => return fail("give one FILE (or -)"),
        }
    }
    let Some(file) = file else { return fail("give a FILE, or - for standard input (see --help)") };
    let text = if file == "-" {
        if !yes {
            return fail("with code on standard input there is no terminal to ask; read the block and add --yes");
        }
        let mut b = Vec::new();
        if io::Read::read_to_end(&mut io::Read::take(io::stdin().lock(), 1 << 20), &mut b).is_err() {
            return fail("standard input could not be read");
        }
        String::from_utf8_lossy(&b).into_owned()
    } else {
        match claude_rust_core::fsutil::read_text_capped(std::path::Path::new(&file), 1 << 20) {
            Ok(Some(t)) => t,
            Ok(None) => return fail("the file does not exist"),
            Err(_) => return fail("the file could not be read (larger than 1 MiB, a link, or unreadable)"),
        }
    };
    let found = code_runner::blocks(&text);
    let (lang, code) = if found.is_empty() {
        // A bare source file: the language from --lang or the extension.
        let ext = std::path::Path::new(&file).extension().map(|e| e.to_string_lossy().into_owned()).unwrap_or_default();
        match lang.or_else(|| Lang::parse(&ext)) {
            Some(l) => (l, text),
            None => return fail("no fenced code block found and no --lang given"),
        }
    } else {
        let runnable: Vec<(Lang, String)> = found.into_iter().filter_map(|(t, c)| lang.or_else(|| Lang::parse(&t)).map(|l| (l, c))).collect();
        match (block, runnable.len()) {
            (_, 0) => return fail("no python, js or sh block found (or give --lang)"),
            (None, 1) => runnable.into_iter().next().unwrap_or((Lang::Shell, String::new())),
            (None, n) => return fail(&format!("{n} runnable blocks found; pick one with --block 1..{n}")),
            (Some(i), n) if i <= n => runnable.into_iter().nth(i - 1).unwrap_or((Lang::Shell, String::new())),
            (Some(_), n) => return fail(&format!("there are only {n} runnable blocks")),
        }
    };
    struct Yes;
    impl Approver for Yes {
        fn ask(&mut self, q: &str, d: &str) -> bool {
            eprintln!("{d}\n{q} yes (--yes)");
            true
        }
    }
    let req = RunRequest { lang, code, sandbox, allow_net: net, timeout_secs: timeout };
    let res = if yes { code_runner::run(&req, &mut Yes) } else { code_runner::run(&req, &mut TerminalApprover) };
    match res {
        Ok(r) => {
            print!("{}", r.output);
            eprintln!("nexus run-code: exit {} ({}; sandbox: {})", r.exit.map_or("none".into(), |c| c.to_string()), if r.passed { "passed" } else { "failed" }, r.sandbox);
            if r.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => fail(&e),
    }
}

/// NTI-57: loads the roster from `--roster FILE` or `<data dir>/roles/roster.json` (crate::roster::load: no links,
/// size-capped, JSON only).
fn load_roster(path: Option<&String>, data_dir: Option<&std::path::Path>) -> Result<roster::Roster, String> {
    let p = match (path, data_dir) {
        (Some(p), _) => PathBuf::from(p),
        (None, Some(d)) => roster::default_path(d),
        (None, None) => return Err("cannot tell where the roster is; pass --roster FILE".into()),
    };
    roster::load(&p).map_err(|e| format!("{e} (make one with: nexus-catdb roles import --from third_party/agency-agents --out {})", p.display()))
}

/// NTI-57: `nexus agents [DIVISION] [--roster FILE]`: one JSON line per agent (slug, division, name, description),
/// fields cleaned of control characters (CWE-150).
fn agents_cmd(args: &[String], data_dir: Option<&std::path::Path>) -> ExitCode {
    let mut roster_path = None;
    let mut division = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--roster" => {
                roster_path = args.get(i + 1).cloned();
                i += 1;
            }
            a if a.starts_with("--nexus-data-dir=") => {}
            a if a.starts_with('-') => {
                eprintln!("nexus agents: unknown option {a}");
                return ExitCode::from(2);
            }
            a => division = Some(a.to_string()),
        }
        i += 1;
    }
    let r = match load_roster(roster_path.as_ref(), data_dir) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("nexus agents: {e}");
            return ExitCode::from(2);
        }
    };
    for p in r.profiles.iter().filter(|p| division.as_deref().is_none_or(|d| d == p.division)) {
        println!("{}", serde_json::json!({"slug": p.slug, "division": p.division, "name": roster::clean(&p.name, 200), "description": roster::clean(&p.description, 400)}));
    }
    ExitCode::SUCCESS
}

/// NTI-55: `nexus team list [--from DIR]`, `nexus team show SLUG [--format md|json] [--from DIR] [--roster FILE]`,
/// `nexus team deploy SLUG --project ID [--from DIR] [--roster FILE]`. `--from` defaults to ./third_party/agency-agents.
/// Deploy adds one board item per stage as the MODEL actor (every board rule applies; no checks are created), each
/// depending on the one before (crate::runbook::board_items).
fn team_cmd(args: &[String], data_dir: Option<&std::path::Path>) -> ExitCode {
    use claude_rust_core::runbook;
    let fail = |m: &str| {
        eprintln!("nexus team: {m}");
        ExitCode::from(2)
    };
    let mut pos: Vec<&str> = Vec::new();
    let mut opt: std::collections::HashMap<&str, String> = Default::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if ["--from", "--roster", "--format", "--project"].contains(&a) {
            let Some(v) = args.get(i + 1) else { return fail(&format!("{a} needs a value")) };
            opt.insert(a, v.clone());
            i += 2;
            continue;
        }
        if a.starts_with("--nexus-data-dir=") {
        } else if a.starts_with('-') {
            return fail(&format!("unknown option {a}"));
        } else {
            pos.push(a);
        }
        i += 1;
    }
    let from = PathBuf::from(opt.get("--from").cloned().unwrap_or_else(|| "third_party/agency-agents".into()));
    // The roster is optional for list/show (names stay unresolved without it).
    let roster = load_roster(opt.get("--roster"), data_dir).ok();
    match pos.as_slice() {
        ["list"] => match runbook::load(&from) {
            Ok(rbs) => {
                for r in rbs {
                    println!("{}", serde_json::json!({"slug": r.slug, "title": roster::clean(&r.title, 200), "mode": roster::clean(&r.mode, 60),
                        "duration": roster::clean(&r.duration, 60), "agents": r.roster.iter().map(|g| g.agents.len()).sum::<usize>()}));
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        },
        ["show", slug] => match runbook::build(&from, slug, roster.as_ref()) {
            Ok(t) => {
                match opt.get("--format").map_or("md", String::as_str) {
                    "md" => print!("{}", runbook::outline_md(&t)),
                    "json" => println!("{}", serde_json::to_string_pretty(&t).unwrap_or_default()),
                    _ => return fail("--format is md or json"),
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        },
        ["deploy", slug] => {
            let Some(project) = opt.get("--project") else { return fail("deploy needs --project ID") };
            if !develop::is_id(project) {
                return fail("--project needs a board project id");
            }
            let Some(d) = data_dir else { return fail("cannot tell where the NEXUS data folder is; pass --nexus-data-dir=PATH") };
            let t = match runbook::build(&from, slug, roster.as_ref()) {
                Ok(t) => t,
                Err(e) => return fail(&e),
            };
            let store = DevelopStore::new(d.join("develop"));
            let mut prev: Option<String> = None;
            let mut added = Vec::new();
            for mut item in runbook::board_items(&t) {
                item["projectId"] = serde_json::json!(project);
                if let Some(p) = &prev {
                    item["dependsOn"] = serde_json::json!([p]);
                }
                // SECURITY: as the model actor, through the board's own validation (NIST AC-6).
                match store.act(develop::Actor::Model, "itemAdd", &item) {
                    Ok((v, _)) => {
                        prev = v.get("id").and_then(serde_json::Value::as_str).map(str::to_string);
                        added.push(v.get("title").cloned().unwrap_or_default());
                    }
                    Err(e) => return fail(&format!("the board refused a stage: {e}")),
                }
            }
            println!("{}", serde_json::json!({"team": t.slug, "items": added, "members": t.members.len()}));
            ExitCode::SUCCESS
        }
        _ => fail("use: nexus team list | show SLUG [--format md|json] | deploy SLUG --project ID  [--from DIR] [--roster FILE]"),
    }
}

/// SHP-1: the path locks of one run in `root` (claude_rust_core::path_locks), kept in the Develop data folder.
fn run_locks(data_dir: &std::path::Path, root: &std::path::Path) -> Result<claude_rust_core::path_locks::TurnLocks, String> {
    use claude_rust_core::path_locks::{PathLocks, TurnLocks};
    TurnLocks::for_run(PathLocks::open(&data_dir.join("develop"), root)?, "")
}

/// SHP-2, SHP-3: the commands of claude_rust_core::trees_cli, which work on the person's checkouts.
fn trees_cmd(cmd: &str, rest: &[String]) -> ExitCode {
    let data_dir = rest.iter().rev().find_map(|a| a.strip_prefix("--nexus-data-dir=")).map(PathBuf::from).or_else(default_data_dir);
    let Some(d) = data_dir.filter(|d| d.is_absolute()) else {
        eprintln!("nexus {cmd}: cannot tell where the NEXUS data folder is; pass --nexus-data-dir=PATH (absolute)");
        return ExitCode::from(2);
    };
    let rest: Vec<&str> = rest.iter().map(String::as_str).filter(|a| !a.starts_with("--nexus-data-dir=")).collect();
    let (dev, out, err) = (d.join("develop"), &mut io::stdout(), &mut io::stderr());
    ExitCode::from(match cmd {
        "worktree" => trees_cli::worktree_run(&rest, &dev, out, err),
        "notes" => claude_rust_core::mind_cli::notes_run(&rest, &dev, out, err),
        "traces" => claude_rust_core::mind_cli::traces_run(&rest, &d, out, err),
        "memory" => claude_rust_core::mind_cli::memory_run(&rest, &d, out, err),
        _ => trees_cli::checkpoint_run(&rest, &dev, out, err),
    })
}

/// NTI-63: `nexus schedule ...`: saved tasks that run on an interval with the same rules as a manual run.
///
/// Security: nobody is at the terminal during a scheduled run, so every question is answered no and recorded
/// (claude_rust_core::schedule::Unattended; NIST AC-3); the endpoint key only from NEXUS_API_KEY (never stored,
/// CWE-256); schedules live in the owner-only data folder; ids are checked before use (CWE-22).
fn schedule_cmd(rest: &[String], data_dir: Option<&std::path::Path>) -> ExitCode {
    use claude_rust_core::schedule::{self, RunRecord, Schedule, ScheduleStore, Unattended};
    let fail = |m: &str| {
        eprintln!("nexus schedule: {m}");
        ExitCode::from(2)
    };
    let usage = "nexus schedule: run a saved task on an interval, with the same approvals and budgets as a manual run\n\
                 \n\
                 usage:\n\
                 \x20 nexus schedule add --every 30m|2h|1d --endpoint URL --model NAME [--root DIR] [--mode ask|auto-edit|plan]\n\
                 \x20       [--max-steps N] [--check 'JSON'] [--now] \"TASK\"\n\
                 \x20 nexus schedule list | log ID | pause ID | resume ID | rm ID\n\
                 \x20 nexus schedule run-due     run every due schedule once (for cron, a systemd timer or Task Scheduler)\n\
                 \x20 nexus schedule loop        check every minute until stopped (Ctrl+C)\n\
                 \n\
                 Nobody is asked during a scheduled run: every command or change that would ask is answered no and listed\n\
                 in `nexus schedule log ID`; answer it with `nexus --resume SESSION`. Interval 5m..30d.\n\
                 environment: NEXUS_API_KEY  bearer key for the endpoint, if it needs one (never stored)\n";
    let Some(d) = data_dir else { return fail("cannot tell where the NEXUS data folder is; pass --nexus-data-dir=PATH") };
    let cli_dir = d.join("cli");
    let store = ScheduleStore::new(&cli_dir);
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |x| x.as_secs());
    let sub = rest.first().map(String::as_str).unwrap_or("list");
    let arg_id = || rest.get(1).cloned().unwrap_or_default();
    let done = |r: Result<(), String>| match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e),
    };
    let sessions = SessionStore::new(cli_dir.join("sessions"));
    let mut runner = |s: &Schedule| -> RunRecord {
        let at = now();
        let rec = |session, finished, steps, unanswered, error| RunRecord { at, session, finished, steps, unanswered, error };
        let key = std::env::var("NEXUS_API_KEY").ok().filter(|k| !k.is_empty());
        let mut m = match HttpModel::new(&s.endpoint, &s.model, key, 2048) {
            Ok(m) => m,
            Err(e) => return rec(None, false, 0, vec![], Some(e)),
        };
        let Some(mode) = Mode::parse(&s.mode) else { return rec(None, false, 0, vec![], Some("bad mode".into())) };
        let spec = AgentSpec {
            task: s.task.clone(),
            root: PathBuf::from(&s.root),
            mode,
            max_steps: s.max_steps as usize,
            project_id: None,
            command_timeout_secs: 300,
            check: s.check.clone(),
            show_answers: false,
            sandbox: Sandbox::Auto,
            allow_net: false,
            persona: None,
            plan_files: false,
            challenge: None,
        };
        let id = SessionStore::new_id().ok();
        let meta = id.as_ref().map(|id| SessionMeta { id: id.clone(), task: s.task.clone(), root: s.root.clone(), mode: s.mode.clone(), endpoint: s.endpoint.clone(), model: s.model.clone(), check: s.check.clone(), budget: String::new(), created: at, updated: at });
        let mut state = AgentState::default();
        let mut ap = Unattended::default();
        let mut save = |st: &AgentState| {
            if let Some(m) = &meta {
                let _ = sessions.save(m, st);
            }
        };
        // SHP-1: a scheduled run locks what it changes, like a run by hand.
        let mut locks = match run_locks(d, &spec.root) {
            Ok(l) => l,
            Err(e) => return rec(None, false, 0, vec![], Some(e)),
        };
        // SHP-11: a scheduled run that dies is held for review like a manual one; without its journal it does not start.
        let journal = match id.as_deref().map(|id| TurnStore::new(d).open(id, Origin::Schedule)).transpose() {
            Ok(j) => j,
            Err(e) => return rec(None, false, 0, vec![], Some(e)),
        };
        save(&state);
        let _turn = TurnGuard::start(Some(&d.join("develop")), &spec.root, &mut |s| eprintln!("nexus schedule: {s}"));
        let out = turn_journal::with(journal, || agent_cli::run_state_guarded(&spec, &mut m, &mut ap, None, &mut io::stderr(), &mut state, &mut save, None, &mut locks));
        rec(id, state.report.finished, state.report.steps, ap.asked, out.err())
    };
    match sub {
        "-h" | "--help" => {
            print!("{usage}");
            ExitCode::SUCCESS
        }
        "list" => match store.load() {
            Ok(all) => {
                for s in all {
                    let task: String = s.task.chars().take(60).collect::<String>().replace(['\n', '\r'], " ");
                    println!("{}  every {}s  {}  next {}  {} runs  {}", s.id, s.every_secs, if s.paused { "paused" } else { "active" }, s.next_at, s.runs.len(), task);
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        },
        "log" => match store.load().map(|a| a.into_iter().find(|s| s.id == arg_id())) {
            Ok(Some(s)) => {
                println!("{}", serde_json::to_string_pretty(&s.to_json()).unwrap_or_default());
                ExitCode::SUCCESS
            }
            Ok(None) => fail("no such schedule"),
            Err(e) => fail(&e),
        },
        "pause" => done(store.set_paused(&arg_id(), true, now())),
        "resume" => done(store.set_paused(&arg_id(), false, now())),
        "rm" => done(store.remove(&arg_id())),
        "run-due" => match store.run_due(now(), &mut runner) {
            Ok(ran) => {
                eprintln!("nexus schedule: {} ran", ran.len());
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        },
        "loop" => loop {
            if let Err(e) = store.run_due(now(), &mut runner) {
                return fail(&e);
            }
            std::thread::sleep(std::time::Duration::from_secs(60));
        },
        "add" => {
            let mut o: std::collections::HashMap<&str, String> = Default::default();
            let (mut task, mut run_now) = (None, false);
            let mut i = 1;
            while i < rest.len() {
                let a = rest[i].as_str();
                if let Some(k) = ["--every", "--endpoint", "--model", "--root", "--mode", "--max-steps", "--check"].iter().find(|k| **k == a) {
                    let Some(v) = rest.get(i + 1) else { return fail(&format!("{a} needs a value")) };
                    o.insert(k, v.clone());
                    i += 2;
                    continue;
                }
                if a == "--now" {
                    run_now = true;
                } else if a.starts_with("--") {
                    return fail(&format!("unknown option {a}"));
                } else if task.is_some() {
                    return fail("give the task as one quoted argument");
                } else {
                    task = Some(a.to_string());
                }
                i += 1;
            }
            let (Some(every), Some(endpoint), Some(model), Some(task)) = (o.get("--every"), o.get("--endpoint"), o.get("--model"), task) else {
                return fail("add needs --every, --endpoint, --model and a task (see --help)");
            };
            let every = match schedule::parse_every(every) {
                Ok(e) => e,
                Err(e) => return fail(&e),
            };
            // The endpoint is checked now (https, or http on this computer) so a bad one fails at once.
            if let Err(e) = HttpModel::new(endpoint, model, None, 64) {
                return fail(&e);
            }
            let root = match o.get("--root").map(PathBuf::from).or_else(|| std::env::current_dir().ok()).and_then(|r| r.canonicalize().ok()) {
                Some(r) if r.is_dir() => r,
                _ => return fail("the project folder does not exist"),
            };
            let max_steps = match o.get("--max-steps").map(|v| v.parse::<u64>()) {
                None => 30,
                Some(Ok(n)) if (1..=60).contains(&n) => n,
                _ => return fail("--max-steps is 1..60"),
            };
            let check: Vec<String> = match o.get("--check") {
                None => vec![],
                Some(j) => match serde_json::from_str::<Vec<String>>(j) {
                    Ok(v) if !v.is_empty() && v.len() <= 64 => v,
                    _ => return fail("--check takes a JSON array such as '[\"python3\",\"-m\",\"pytest\"]'"),
                },
            };
            let mode = o.get("--mode").cloned().unwrap_or_else(|| "ask".into());
            match store.add(&task, endpoint, model, &root.to_string_lossy(), &mode, max_steps, check, every, now(), run_now) {
                Ok(id) => {
                    println!("{id}");
                    eprintln!("nexus schedule: added {id}; run `nexus schedule run-due` from cron or Task Scheduler, or `nexus schedule loop`");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
        _ => fail("unknown subcommand (see nexus schedule --help)"),
    }
}

/// NTI-20: `nexus usage [--days N] [--prices FILE] [--local-free]`: tokens (and cost, when priced) of saved runs.
///
/// Security: reads only the person's own session files (owner-only folder, size-capped by SessionStore) and a
/// prices file capped at 64 KiB; prints counts and model names only, never tasks or file contents (CWE-200).
fn usage_cmd(rest: &[String], data_dir: Option<&std::path::Path>) -> ExitCode {
    use claude_rust_core::usage;
    let fail = |m: &str| {
        eprintln!("nexus usage: {m}");
        ExitCode::from(2)
    };
    let (mut days, mut prices, mut local_free) = (30u64, None, false);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print!("nexus usage: tokens and cost of saved nexus runs, per model and per day\n\n\
                        usage: nexus usage [--days N] [--prices FILE] [--local-free]\n\
                        \x20 --days N        only runs updated in the last N days (default 30; 0 = all)\n\
                        \x20 --prices FILE   JSON {{\"currency\": \"USD\", \"models\": {{\"NAME\": {{\"input_per_mtok\": 3, \"output_per_mtok\": 15}}}}}}\n\
                        \x20 --local-free    models missing from the prices cost 0 (local models); otherwise their cost is unknown\n\
                        Tokens are what the endpoint reported for each run (saved sessions, scheduled runs included).\n");
                return ExitCode::SUCCESS;
            }
            "--local-free" => local_free = true,
            "--days" => match it.next().map(|v| v.parse::<u64>()) {
                Some(Ok(n)) if n <= 36_500 => days = n,
                _ => return fail("--days is 0..36500"),
            },
            "--prices" => match it.next() {
                Some(p) => match claude_rust_core::fsutil::read_text_capped(std::path::Path::new(p), 64 * 1024) {
                    Ok(Some(t)) => match usage::parse_prices(&t) {
                        Ok(x) => prices = Some(x),
                        Err(e) => return fail(&e),
                    },
                    Ok(None) => return fail("the prices file does not exist"),
                    Err(_) => return fail("the prices file could not be read (larger than 64 KiB, a link, or unreadable)"),
                },
                None => return fail("--prices needs a file"),
            },
            x => return fail(&format!("unknown option {x} (see --help)")),
        }
    }
    let Some(d) = data_dir else { return fail("cannot tell where the NEXUS data folder is; pass --nexus-data-dir=PATH") };
    let store = SessionStore::new(d.join("cli").join("sessions"));
    let runs: Vec<_> = store.list().into_iter().filter_map(|(m, _, _)| store.load(&m.id).ok().map(|(m, st)| (m, st.report))).collect();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |x| x.as_secs());
    let since = if days == 0 { 0 } else { now.saturating_sub(days * 86_400) };
    println!("{}", serde_json::to_string_pretty(&usage::summarize(&runs, since, prices.as_ref(), local_free)).unwrap_or_default());
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // CLI-9: the installer packaging checks that each bundled program names itself (scripts/package.mjs).
    if args.len() == 1 && (args[0] == "--version" || args[0] == "-V") {
        println!("nexus {} ({})", env!("CARGO_PKG_VERSION"), claude_rust_core::BUILD_ID);
        return ExitCode::SUCCESS;
    }
    // SHP-14: a child of a budgeted run may not call models where no budget counts them (CWE-770).
    if let Some(why) = guards_cli::refused_in_a_budget(&args) {
        eprintln!("nexus: {why}");
        return ExitCode::from(2);
    }
    // NTI-40: `nexus fast ARGS...` runs the fast-anything fork with the person's own ARGS (its --help included), as an
    // argument vector with no shell (CWE-78); the program is found only at absolute locations (agent_fast::locate).
    if args.first().map(String::as_str) == Some("fast") {
        return fast_cmd(&args[1..]);
    }
    // NTI-23/NTI-51: `nexus lean check|mcp` (Lean kernel proof checker; claude_rust_core::lean_check).
    if args.first().map(String::as_str) == Some("lean") {
        let data_dir = args.iter().rev().find_map(|a| a.strip_prefix("--nexus-data-dir=")).map(PathBuf::from).or_else(default_data_dir);
        let rest: Vec<String> = args[1..].iter().filter(|a| !a.starts_with("--nexus-data-dir=")).cloned().collect();
        return ExitCode::from(claude_rust_core::lean_check::cli_main(&rest, data_dir.filter(|d| d.is_absolute())));
    }
    // A2A-2: `nexus a2a ...` hands tasks to allow-listed A2A 1.0 agents (opt-in: NEXUS_A2A_CLIENT=1 and Offline
    // Mode off; claude_rust_core::a2a_client). It handles its own --help.
    if args.first().map(String::as_str) == Some("a2a") {
        let data_dir = args.iter().rev().find_map(|a| a.strip_prefix("--nexus-data-dir=")).map(PathBuf::from).or_else(default_data_dir);
        return ExitCode::from(claude_rust_core::a2a_client::cli_main(&args[1..], data_dir.as_deref().filter(|d| d.is_absolute())));
    }
    // NTI-64: `nexus run-code` (one chat code block in the sandbox after a yes).
    if args.first().map(String::as_str) == Some("run-code") {
        return run_code_cmd(&args[1..]);
    }
    // NTI-108: `nexus explain` handles its own --help, so it is dispatched before the agent's help check.
    if args.first().map(String::as_str) == Some("explain") {
        return explain_cmd(&args[1..]);
    }
    // OMS-E6: `nexus check FILE...` (structured files, the same checkers the agent has to pass); reads files only.
    if args.first().map(String::as_str) == Some("check") {
        return ExitCode::from(claude_rust_core::checkers::cli_main(&args[1..]));
    }
    // NTI-129: `nexus get TARGET` (search and download a model into the NEXUS library, like `lms get`); it handles
    // its own --help. The library lives under the home folder (claude_rust_core::model_get).
    if args.first().map(String::as_str) == Some("get") {
        let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from);
        let Some(home) = home.filter(|h| h.is_absolute()) else {
            eprintln!("nexus get: cannot tell where the home folder is");
            return ExitCode::from(1);
        };
        return ExitCode::from(claude_rust_core::model_get::cli_main(&args[1..], &home));
    }
    // CSH-11: `nexus share ...` (community packages: runtime routes + the nexus-share tool); it handles its own --help.
    if args.first().map(String::as_str) == Some("share") {
        return ExitCode::from(claude_rust_core::share_cli::cli_main(&args[1..]));
    }
    // NTI-98: `nexus draft-ui SHOT.png --model M` writes a reviewable HTML draft from a screenshot (never run).
    if args.first().map(String::as_str) == Some("draft-ui") {
        return ExitCode::from(claude_rust_core::ui_draft::cli_main(&args[1..]));
    }
    // NTI-5: `nexus pack` handles its own --help, so it is dispatched before the agent's help check.
    if args.first().map(String::as_str) == Some("pack") {
        return pack_cmd(&args[1..]);
    }
    // SHP-8: `nexus rail run -- CMD...` runs a test command with its results beside it; everything after `--` belongs to
    // that command (its --help too), so it is dispatched before the agent's help check. The exit code is the command's.
    if args.first().map(String::as_str) == Some("rail") {
        std::process::exit(claude_rust_core::rail::cli_main(&args[1..], default_data_dir()));
    }
    // SHP-18: `nexus teleport ...` (move a checkout to another of the person's machines); it handles its own --help.
    if args.first().map(String::as_str) == Some("teleport") {
        return ExitCode::from(claude_rust_core::teleport_cli::cli_main(&args[1..]));
    }
    // SHP-2, SHP-3: `nexus checkpoint ...` and `nexus worktree ...`; they handle their own --help.
    if let Some(cmd) = args.first().map(String::as_str).filter(|a| matches!(*a, "checkpoint" | "worktree" | "memory" | "notes" | "traces")) {
        return trees_cmd(cmd, &args[1..]);
    }
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", usage());
        return if args.is_empty() { ExitCode::from(2) } else { ExitCode::SUCCESS };
    }
    let fail = |m: &str| {
        eprintln!("nexus: {m}");
        ExitCode::from(2)
    };
    // CLI-5: media commands on the native runtime.
    if let Some(kind) = args.first().and_then(|a| claude_rust_core::agent_media::MediaKind::parse(a)) {
        return media_cmd(kind, &args[1..]);
    }
    let data_dir = args.iter().rev().find_map(|a| a.strip_prefix("--nexus-data-dir=")).map(PathBuf::from).or_else(default_data_dir);
    if data_dir.as_ref().is_some_and(|d| !d.is_absolute()) {
        return fail("--nexus-data-dir must be an absolute folder");
    }
    // CLI-8: sessions live in the NEXUS data folder (owner-only), never in the project folder.
    let sessions = data_dir.as_ref().map(|d| SessionStore::new(d.join("cli").join("sessions")));
    let turns = data_dir.as_ref().map(|d| TurnStore::new(d));
    let mut resending = false;
    // SHP-15: set for `sessions switch`; holds the name given with --key-env.
    let mut switching: Option<Option<String>> = None;
    if args.first().map(String::as_str) == Some("sessions") {
        let Some(st) = &sessions else { return fail("cannot tell where the NEXUS Desktop data folder is; pass --nexus-data-dir=PATH") };
        let mut rest: Vec<String> = args[1..].iter().filter(|a| !a.starts_with("--nexus-data-dir=")).cloned().collect();
        let (Some(d), Some(tj)) = (&data_dir, &turns) else { return fail("no data folder") };
        // SHP-9: list the prompts of a session, go back to before one, or fork it.
        if let Some(sub @ ("prompts" | "rewind" | "fork")) = rest.first().map(String::as_str) {
            let more: Vec<&str> = rest[1..].iter().map(String::as_str).collect();
            return ExitCode::from(trees_cli::sessions_run(sub, &more, d, &mut io::stdout(), &mut io::stderr()));
        }
        let verb = rest.first().cloned().unwrap_or_default();
        if verb != "resend" && verb != "switch" {
            return sessions_cmd(st, tj, &rest, Some(&d.join("develop")));
        }
        rest.remove(0);
        if verb == "switch" {
            match switch_args(tj, &rest) {
                Ok((a, key_env)) => {
                    args = a;
                    resending = true;
                    switching = Some(key_env);
                }
                Err(e) => return fail(&e),
            }
        } else {
            // SHP-11: a held `nexus` turn goes on as `--resume`, with the person's yes that `--resume` alone does not have.
            match resend_args(tj, d, &rest) {
                Ok(None) => return ExitCode::SUCCESS,
                Ok(Some(a)) => {
                    args = a;
                    resending = true;
                }
                Err(e) => return fail(&e),
            }
        }
    }
    // NTI-55: `nexus team list|show|deploy` turns The Agency's runbooks into team templates.
    if args.first().map(String::as_str) == Some("team") {
        return team_cmd(&args[1..], data_dir.as_deref());
    }
    // NTI-20: `nexus usage` (token/cost ledger view over saved sessions).
    if args.first().map(String::as_str) == Some("usage") {
        let rest: Vec<String> = args[1..].iter().filter(|a| !a.starts_with("--nexus-data-dir=")).cloned().collect();
        return usage_cmd(&rest, data_dir.as_deref());
    }
    // NTI-63: `nexus schedule ...` (saved tasks on an interval; nobody is asked, every question is answered no).
    if args.first().map(String::as_str) == Some("schedule") {
        let rest: Vec<String> = args[1..].iter().filter(|a| !a.starts_with("--nexus-data-dir=")).cloned().collect();
        return schedule_cmd(&rest, data_dir.as_deref());
    }
    // NTI-57: `nexus agents [DIVISION] [--roster FILE]` lists the imported roster.
    if args.first().map(String::as_str) == Some("agents") {
        return agents_cmd(&args[1..], data_dir.as_deref());
    }
    // Flags with a value; the one argument left over is the task.
    let valued = ["--resume", "--sandbox", "--check", "--challenge", "--challenge-sha256", "--endpoint", "--model", "--mode", "--root", "--project", "--max-steps", "--max-tokens", "--command-timeout", "--tools", "--media", "--agent", "--roster", "--budget", "--budget-turns", "--budget-tokens", "--budget-seconds", "--worktree"];
    let mut opts: std::collections::HashMap<&str, String> = Default::default();
    let mut task: Option<String> = None;
    let (mut warm, mut show, mut net, mut no_save, mut auto, mut auto_refresh, mut live) = (false, false, false, false, false, false, false);
    let mut plan_files = false;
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
        } else if a == "--no-save" {
            no_save = true;
        } else if a == "--live" {
            live = true;
        } else if a == "--plan-files" {
            plan_files = true;
        } else if a == "--auto" {
            auto = true;
        } else if a == "--auto-refresh" {
            auto = true;
            auto_refresh = true;
        } else if a.starts_with("--nexus-data-dir=") {
        } else if a.starts_with("--") {
            return fail(&format!("unknown option {a} (see --help)"));
        } else if task.is_some() {
            return fail("give the task as one quoted argument");
        } else {
            task = Some(a.to_string());
        }
        i += 1;
    }
    // NTI-40: task "-" = read it from standard input (fast-anything hands TASK.md this way). Capped and checked in
    // agent_fast::read_task (CWE-400, CWE-20). Standard input is then used up, so --live (typed lines) cannot work and
    // the terminal approver refuses every command (deny by default).
    if task.as_deref() == Some("-") {
        if live {
            return fail("--live cannot be used with a task on standard input");
        }
        match claude_rust_core::agent_fast::read_task(&mut io::stdin().lock(), claude_rust_core::agent_fast::MAX_STDIN_TASK_BYTES) {
            Ok(t) => task = Some(t),
            Err(e) => return fail(&e),
        }
    }
    // CLI-8 --resume: settings come from the session unless given again; approvals are never carried over.
    let (meta, mut state) = match opts.get("--resume") {
        None => (None, AgentState::default()),
        Some(id) => {
            let Some(st) = &sessions else { return fail("cannot tell where the sessions are; pass --nexus-data-dir=PATH") };
            match st.load(id) {
                Ok((m, s)) => (Some(m), s),
                Err(e) => return fail(&e),
            }
        }
    };
    let from = |k: &str, f: fn(&SessionMeta) -> String| opts.get(k).cloned().or_else(|| meta.as_ref().map(f).filter(|v| !v.is_empty()));
    let endpoint = from("--endpoint", |m| m.endpoint.clone());
    let mut model = from("--model", |m| m.model.clone());
    // CLI-7 --auto: pick the model (and answer length, warm KV) that fits this computer; measured once, cached.
    let mut auto_max_tokens = None;
    let fresh = ["--budget-turns", "--budget-tokens", "--budget-seconds"].map(|k| opts.get(k).map(String::as_str));
    let budgeted = claude_rust_core::task_budget::is_child()
        || opts.contains_key("--budget")
        || fresh.iter().any(Option::is_some)
        || meta.as_ref().is_some_and(|m| !m.budget.is_empty());
    if auto && budgeted && !opts.contains_key("--model") {
        // The measuring calls of --auto are not paid from a budget (SHP-14).
        return fail("--auto measures models outside a budget; name one with --model");
    }
    if auto && opts.get("--model").is_none() {
        let Some(ep) = &endpoint else { return fail("--auto needs --endpoint (the server whose models to choose from)") };
        let key = std::env::var("NEXUS_API_KEY").ok().filter(|k| !k.is_empty());
        let cache = data_dir.as_ref().map(|d| claude_rust_core::agent_auto::cache_path(d));
        match claude_rust_core::agent_auto::pick(ep, key, cache.as_deref(), auto_refresh, &mut io::stderr()) {
            Ok(p) => {
                eprintln!("auto: using {} ({})", p.model, p.to_json());
                model = Some(p.model.clone());
                auto_max_tokens = Some(p.max_tokens as u64);
                warm |= p.warm;
            }
            Err(e) => return fail(&e),
        }
    }
    let prompt = task.clone().unwrap_or_default();
    let task = match (&meta, task) {
        // More instructions on resume are added to the task, so the model sees them first.
        // SHP-9: a forked session, or one that went back to its start, has no task yet.
        (Some(m), t) if m.task.is_empty() => t,
        (Some(m), Some(more)) => Some(format!("{}\n\nMORE FROM THE PERSON:\n{more}", m.task)),
        (Some(m), None) => Some(m.task.clone()),
        (None, t) => t,
    };
    let (Some(endpoint), Some(model), Some(task)) = (endpoint, model, task) else {
        return fail("needs --endpoint, --model and a task, or --resume ID (see --help)");
    };
    let mode_s = from("--mode", |m| m.mode.clone()).unwrap_or_else(|| "ask".into());
    let Some(mode) = Mode::parse(&mode_s) else {
        return fail("--mode is ask, auto-edit or plan");
    };
    let num = |k: &str, def: u64, lo: u64, hi: u64| -> Option<u64> {
        opts.get(k).map_or(Some(def), |v| v.parse::<u64>().ok()).filter(|n| (lo..=hi).contains(n))
    };
    let (Some(max_steps), Some(max_tokens), Some(timeout)) =
        (num("--max-steps", 30, 1, 60), num("--max-tokens", auto_max_tokens.unwrap_or(2048), 64, 8192), num("--command-timeout", 300, 1, 3600))
    else {
        return fail("--max-steps is 1..60, --max-tokens 64..8192, --command-timeout 1..3600");
    };
    // SHP-3: --worktree ID (or the thread that owns it) of the repository in --root or the current folder.
    let worktree = match opts.get("--worktree") {
        None => None,
        Some(id) => {
            let Some(d) = &data_dir else { return fail("--worktree needs the NEXUS data folder; pass --nexus-data-dir=PATH") };
            let here = std::fs::canonicalize(opts.get("--root").map_or(".", String::as_str)).map_err(|_| "the project folder does not exist".to_string());
            match here.and_then(|h| AgentWorktrees::open(&d.join("develop"), &h)?.folder_of(id)) {
                Ok(f) => Some(f.to_string_lossy().into_owned()),
                Err(e) => return fail(&e),
            }
        }
    };
    let root = match worktree.or_else(|| opts.get("--root").cloned()).or_else(|| meta.as_ref().map(|m| m.root.clone()).filter(|v| !v.is_empty())) {
        Some(r) => PathBuf::from(r),
        None => match std::env::current_dir() {
            Ok(d) => d,
            Err(_) => return fail("cannot tell the current folder; pass --root"),
        },
    };
    let Ok(root) = root.canonicalize() else { return fail("the project folder does not exist") };
    let project_id = opts.get("--project").cloned();
    if project_id.as_deref().is_some_and(|p| !develop::is_id(p)) {
        return fail("--project needs a board project id");
    }
    // The board is opened only when a project is named (TODO items).
    let store = match (&project_id, &data_dir) {
        (Some(_), Some(d)) => Some(DevelopStore::new(d.join("develop"))),
        (Some(_), None) => return fail("cannot tell where the NEXUS Desktop data folder is; pass --nexus-data-dir=PATH"),
        (None, _) => None,
    };
    // SECURITY: the key only from the environment (CWE-214); never printed or saved in a session.
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let key = match &switching {
        None => env("NEXUS_API_KEY"),
        // SECURITY: the old provider's key does not go to the new one (CWE-522); see usage_limit::key_for.
        Some(name) => match usage_limit::key_for(meta.as_ref().map_or("", |m| &m.endpoint), &endpoint, name.as_deref(), &env) {
            Ok(k) => k,
            Err(e) => return fail(&e),
        },
    };
    if switching.is_some() {
        eprintln!("switched to {} at {}; it gets the saved context of this session{}", claude_rust_core::rail::clean(&model, 200), claude_rust_core::rail::clean(&endpoint, 200),
            if key.is_none() { " (no key is sent; name one with --key-env VAR)" } else { "" });
    }
    let live_key = key.clone();
    let mut m = match HttpModel::new(&endpoint, &model, key, max_tokens as u32) {
        Ok(m) => m,
        Err(e) => return fail(&e),
    };
    m.warm = warm;
    // --check takes a JSON array (argv, no shell), e.g. '["python3","-m","pytest","-q"]'.
    let check: Vec<String> = match opts.get("--check") {
        None => meta.as_ref().map(|m| m.check.clone()).unwrap_or_default(),
        Some(j) => match serde_json::from_str::<Vec<String>>(j) {
            Ok(v) if !v.is_empty() && v.len() <= 64 => v,
            _ => return fail("--check takes a JSON array such as '[\"python3\",\"-m\",\"pytest\"]'"),
        },
    };
    let Some(sandbox) = Sandbox::parse(opts.get("--sandbox").map_or("auto", String::as_str)) else {
        return fail("--sandbox is auto, on or off");
    };
    // NTI-52: --challenge FILE (frozen files + independent checkers), optionally pinned with --challenge-sha256.
    let challenge = match opts.get("--challenge") {
        None if opts.contains_key("--challenge-sha256") => return fail("--challenge-sha256 needs --challenge FILE"),
        None => None,
        Some(p) => match claude_rust_core::challenge::Challenge::load(std::path::Path::new(p), &root, opts.get("--challenge-sha256").map(String::as_str), &model) {
            Ok(c) => {
                eprintln!("challenge {} ({} checkers, {} frozen files)", c.sha256, c.checkers.len(), c.frozen.len());
                Some(c)
            }
            Err(e) => return fail(&e),
        },
    };
    // NTI-57 --agent SLUG: an imported role profile as a system-prompt prefix only (crate::roster). It cannot change
    // the mode, tools, sandbox, check or approvals set above (OWASP LLM01/LLM06, NIST AC-6).
    let persona = match opts.get("--agent") {
        None => None,
        Some(slug) => match load_roster(opts.get("--roster"), data_dir.as_deref()) {
            Err(e) => return fail(&e),
            Ok(r) => match r.get(slug) {
                Some(p) => {
                    eprintln!("agent: {} ({}), {}", roster::clean(&p.name, 200), p.division, roster::clean(&p.source, 300));
                    if !p.flags.is_empty() {
                        eprintln!("agent: this profile was flagged at import ({}); it still cannot change tools or approvals", p.flags.join(", "));
                    }
                    if !p.tools_requested.is_empty() {
                        eprintln!("agent: the profile asks for tools ({}); not granted, NEXUS settings decide", roster::clean(&p.tools_requested.join(", "), 200));
                    }
                    Some(roster::persona_prefix(p))
                }
                None => {
                    let near = r.near(slug, 5);
                    return fail(&format!("no agent {:?} in the roster{}", roster::clean(slug, 96), if near.is_empty() { String::new() } else { format!("; did you mean {}", near.join(", ")) }));
                }
            },
        },
    };
    // NTI-49: a resumed run keeps its plan files on when the folder has them.
    let plan_files = plan_files || (opts.contains_key("--resume") && root.join(claude_rust_core::plan_files::DIR).is_dir());
    let spec = AgentSpec {
        challenge,
        persona,
        plan_files,
        task: task.clone(),
        root: root.clone(),
        mode,
        max_steps: max_steps as usize,
        project_id,
        command_timeout_secs: timeout,
        check: check.clone(),
        show_answers: show,
        sandbox,
        allow_net: net,
    };
    // The check and the checkers start without a question on DONE, so what confines them is said before the run (a
    // command question has the same line). SECURITY: nobody relies on a sandbox that is not there (CWE-693).
    if !spec.check.is_empty() || spec.challenge.is_some() {
        let iso = claude_rust_core::mcp_stdio::Isolation::detect();
        eprintln!("The check and the checkers run by themselves. {}", agent_cli::sandbox_line(sandbox, net, &iso));
    }
    // SHP-14: every model call of this run is paid from this budget, and so are the calls of everything it starts.
    let develop_dir = data_dir.as_ref().map(|d| d.join("develop"));
    let session_budget = meta.as_ref().map(|m| m.budget.clone()).unwrap_or_default();
    let purse = match guards_cli::budget_for_nexus(opts.get("--budget").map(String::as_str), fresh, &session_budget, develop_dir.as_deref(), spec.project_id.as_deref(), &root) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let budget_id = purse.as_ref().map(|(_, id)| id.clone()).unwrap_or_default();
    if purse.is_some() {
        eprintln!("budget {budget_id} (see: nexus-develop budget show {budget_id})");
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    if resending && no_save {
        // Without the session its journal could not say that the held turn was decided (CWE-694).
        return fail("--no-save cannot be used with sessions resend or switch");
    }
    // SHP-9: the session as it is before this prompt, so that the person can go back to it (`nexus sessions rewind`).
    let task_before = meta.as_ref().map(|m| m.task.clone()).unwrap_or_default();
    let session = if no_save {
        None
    } else {
        match (&sessions, meta) {
            (Some(st), Some(m)) => Some((st, SessionMeta { task: task.clone(), root: root.to_string_lossy().into(), mode: mode_s.clone(), endpoint: endpoint.clone(), model: model.clone(), check: check.clone(), budget: budget_id.clone(), ..m })),
            (Some(st), None) => match SessionStore::new_id() {
                Ok(id) => Some((st, SessionMeta { id, task: task.clone(), root: root.to_string_lossy().into(), mode: mode_s.clone(), endpoint: endpoint.clone(), model: model.clone(), check: check.clone(), budget: budget_id.clone(), created: now, updated: now })),
                Err(e) => return fail(&e),
            },
            (None, _) => {
                eprintln!("nexus: no data folder, so this run is not saved as a session");
                None
            }
        }
    };
    if let Some((_, m)) = &session {
        eprintln!("session {} (resume with: nexus --resume {})", m.id, m.id);
    }
    let state_before = session.as_ref().map(|_| state.clone());
    // SHP-11: the journal of this session. SECURITY: what an earlier program left open is never sent again by itself, not
    // even by --resume (CWE-694); the person says so with `sessions resend`.
    let journal = match (&session, &turns) {
        (Some((_, m)), Some(tj)) => match tj.open(&m.id, Origin::Person) {
            Ok(mut j) => {
                let held = j.held().to_vec();
                if !held.is_empty() && !resending {
                    eprintln!("nexus: this session holds {} turn(s) for your review:", held.len());
                    for e in &held {
                        eprintln!("  {}: {}", held_state(e), e.describe());
                    }
                    return fail(&format!("send again and go on: nexus sessions resend {0}   leave it: nexus sessions drop {0}", m.id));
                }
                // SECURITY: looked at again under the lock, so a turn decided or added meanwhile is not taken along (CWE-367).
                if switching.is_some() && (held.is_empty() || held.iter().any(|e| e.limit.is_none())) {
                    return fail("this session does not wait for a usage limit any more; see: nexus sessions held");
                }
                if resending {
                    let ids: Vec<String> = held.iter().map(|e| e.id.clone()).collect();
                    if let Err(e) = j.resolve(&ids, State::Resent) {
                        return fail(&e);
                    }
                    // SHP-15: a turn that a usage limit refused has nothing half-done to warn about.
                    if held.iter().any(|e| e.limit.is_none()) {
                        state.steps.push(turn_journal::note_for_model(&held));
                    }
                }
                Some(j)
            }
            Err(e) => return fail(&e),
        },
        _ => None,
    };
    let mut save_err = false;
    let mut save = |st: &AgentState| {
        if let Some((store, m)) = &session {
            if let Err(e) = store.save(m, st) {
                if !save_err {
                    eprintln!("nexus: {e}");
                    save_err = true;
                }
            }
        }
    };
    // SHP-5: the notes of this repository, when the person switched them on for it. A folder without git has none.
    let notes = data_dir.as_deref().and_then(|d| claude_rust_core::repo_notes::Notes::open(d, &root).ok());
    if let Some(n) = &notes {
        match n.for_prompt(if prompt.trim().is_empty() { &task_before } else { &prompt }) {
            Ok(Some(b)) => {
                eprintln!("nexus: repository notes in this prompt: {} characters of MEMORY.md, {} of matching notes", b.index_chars, b.recall_chars);
                state.repo_notes = Some(b.text);
            }
            Ok(None) => {}
            Err(e) => eprintln!("nexus: no repository notes in this prompt: {e}"),
        }
    }
    // SHP-11: saved before the first question too, so that a run that dies in it can go on.
    save(&state);
    // CLI-4 --live: the answer streams and typed lines go into it; one stdin reader serves both the typed lines and
    // the yes/no questions. Needs a terminal (piped input would be sent to the model unseen).
    // CLI-6 --tools: MCP tools through the NEXUS proxy (its router, policy and gateway).
    let mut tools = match opts.get("--tools") {
        None => None,
        Some(u) => match claude_rust_core::agent_tools::HttpTools::new(u, std::env::var("NEXUS_TOOLS_KEY").ok().filter(|k| !k.is_empty())) {
            Ok(t) => Some(t),
            Err(e) => return fail(&e),
        },
    };
    // LTX-E14 --media: the runtime's media queue. The jobs of a session stay together, also after --resume.
    let mut media = match opts.get("--media") {
        None => None,
        Some(u) => {
            let turn = match &session {
                Some((_, m)) => format!("nexus-{}", m.id),
                None => match claude_rust_core::rng::random_hex(16) {
                    Ok(r) => format!("nexus-{r}"),
                    Err(e) => return fail(&e.to_string()),
                },
            };
            let token = std::env::var("NEXUS_MANAGEMENT_TOKEN").ok().filter(|t| !t.is_empty());
            match claude_rust_core::agent_media_tools::MediaTools::new(u, token, &turn, tools.take()) {
                Ok(m) => Some(m),
                Err(e) => return fail(&e),
            }
        }
    };
    let tools_ref = match &mut media {
        Some(m) => Some(m as &mut dyn claude_rust_core::agent_tools::ToolGateway),
        None => tools.as_mut().map(|t| t as &mut dyn claude_rust_core::agent_tools::ToolGateway),
    };
    // SHP-1: files are locked before they are changed and given back when the run ends, also after an error.
    let mut locks = match data_dir.as_deref().map(|d| run_locks(d, &root)).transpose() {
        Ok(l) => l,
        Err(e) => return fail(&e),
    };
    if locks.is_none() {
        eprintln!("nexus: no data folder, so files are not locked against other agents in this folder");
    }
    // SHP-2: a checkpoint before this turn and one after it, when the person switched them on for this repository.
    let turn = TurnGuard::start(develop_dir.as_deref(), &root, &mut |s| eprintln!("nexus: {s}"));
    if let (Some((store, m)), Some(old)) = (&session, state_before) {
        let before = SessionMeta { task: task_before, ..m.clone() };
        if let Err(e) = claude_rust_core::rewind_fork::record(store, &before, &old, &prompt, turn.id()) {
            eprintln!("nexus: you cannot go back to before this prompt: {e}");
        }
    }
    let mut none = agent_cli::NoGuard;
    let guard: &mut dyn agent_cli::RunGuard = match locks.as_mut() {
        Some(l) => l,
        None => &mut none,
    };
    let outcome = turn_journal::with(journal, || if live {
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            return Err("--live needs a terminal".into());
        }
        let lines = claude_rust_core::agent_stream::Lines::stdin();
        let mut sm = match claude_rust_core::agent_stream::StreamModel::new(&endpoint, &model, live_key, max_tokens as u32, &lines) {
            Ok(x) => x,
            Err(e) => return Err(e),
        };
        let mut ap = claude_rust_core::agent_stream::LineApprover { lines: &lines };
        with_budget(&mut sm, purse.as_ref(), "nexus", max_tokens, |m| {
            let r = agent_cli::run_state_guarded(&spec, m, &mut ap, store.as_ref(), &mut io::stderr(), &mut state, &mut save, tools_ref, guard);
            (r, m.limit())
        })
    } else {
        with_budget(&mut m, purse.as_ref(), "nexus", max_tokens, |m| {
            let r = agent_cli::run_state_guarded(&spec, m, &mut TerminalApprover, store.as_ref(), &mut io::stderr(), &mut state, &mut save, tools_ref, guard);
            (r, m.limit())
        })
    });
    // SHP-5: what the model proposed goes on the person's list, also when the run failed. SECURITY: it is no note until
    // the person accepts it (OWASP LLM06).
    if let Some(n) = &notes {
        for (name, text) in std::mem::take(&mut state.proposed_notes) {
            let name = agent_cli::terminal_safe(&name.chars().take(80).collect::<String>());
            match n.propose(&name, &text, "nexus") {
                Ok(_) => eprintln!("nexus: the agent proposes the note {name}. Read it with: nexus memory proposals"),
                Err(e) => eprintln!("nexus: a proposed note was left out ({name}): {e}"),
            }
        }
    }
    let (outcome, limit, stopped) = match outcome {
        Ok(((r, limit), why)) => (r, limit, why),
        Err(e) => return fail(&e),
    };
    match outcome {
        Ok(()) => {
            let mut out = state.report.to_json();
            if purse.is_some() {
                out["budget"] = serde_json::json!({ "id": budget_id, "stopped": stopped });
            }
            if let (Some(why), Some((_, m))) = (&stopped, &session) {
                eprintln!("nexus: {why}\nThen go on with: nexus --resume {} --budget {budget_id}", m.id);
            }
            // SHP-15: the person's two choices. Nothing is sent and nothing switches until one of them is typed.
            if let Some(l) = &limit {
                out["usageLimit"] = serde_json::json!({ "code": l.code, "retryAfter": l.retry_after });
                eprintln!("nexus: {}", l.message());
                if let Some((_, m)) = &session {
                    eprintln!("Switch and share the context with another model: nexus sessions switch {0} --endpoint URL --model NAME [--key-env VAR]\nStay and send this turn again later: nexus sessions resend {0}", m.id);
                }
            }
            if let Some((_, m)) = &session {
                out["session"] = serde_json::json!(m.id);
            }
            println!("{out}");
            if state.report.finished {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => fail(&e),
    }
}
