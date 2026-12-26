//! File: claude-rust/core/src/code_runner.rs
//!
//! Purpose: NTI-64 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): run one code block from a chat in the `nexus`
//! sandbox after the person's yes (the LibreChat code-interpreter idea, built on NEXUS's own CLI-3 jail).
//! `nexus run-code` takes a file (a saved chat answer in Markdown, or a bare source file) or standard input, picks
//! the block, shows it, asks, and runs it in a fresh empty folder with no network by default.
//!
//! Inputs and trust boundaries: the code was written by a model (untrusted). The person's yes is the only way it
//! runs (the terminal question, or `--yes` typed by the person). The code sees only its own empty temporary folder.
//!
//! Security controls:
//! - NIST SC-39 / AC-6 / SC-7: `agent_cli::jail` (bubblewrap on Linux: read-only system, fresh /tmp, empty home but
//!   toolchains, no network unless `--allow-net`; Seatbelt on macOS). On Windows, Python and JavaScript blocks run in
//!   an AppContainer plus a Job Object (`win_sandbox::app_container`), and shell blocks are refused. A Job Object alone
//!   is NOT accepted: it limits neither files nor network (NTI-PC-64 fix, 2026-12-13). With `Sandbox::On` (the
//!   default): no sandbox, no run.
//! - Deny by default: nothing runs without a yes; a refused question is final (CWE-862).
//! - CWE-78: the block is written to a file and the interpreter gets the file name as an argument vector; no shell
//!   parses model text (a `sh` block is run by `sh FILE`, inside the sandbox, after the person read it).
//! - CWE-400: block size cap (256 KiB), time limit, output tail cap; the temporary folder is removed afterwards.
//! - CWE-150: the runner strips control characters from the output before it is shown.
//!
//! Dependencies: crate::agent_cli (jail, Approver), crate::work_loop (bounded runner), crate::rng, crate::fsutil.

use std::path::PathBuf;

use crate::agent_cli::{jail_untrusted, Approver, Sandbox};
use crate::work_loop::{run_command_with, CheckSpec};

/// Largest block that is run.
pub const MAX_CODE_BYTES: usize = 256 * 1024;
/// Output tail shown.
pub const MAX_OUTPUT: usize = 16 * 1024;

/// Languages the runner knows (each needs its interpreter installed by the person).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Python,
    JavaScript,
    Shell,
}

impl Lang {
    /// From a Markdown fence tag or a file extension (case-insensitive).
    pub fn parse(tag: &str) -> Option<Lang> {
        match tag.trim().to_ascii_lowercase().as_str() {
            "python" | "py" | "python3" => Some(Lang::Python),
            "javascript" | "js" | "node" | "mjs" => Some(Lang::JavaScript),
            "sh" | "bash" | "shell" | "zsh" => Some(Lang::Shell),
            _ => None,
        }
    }

    /// (file name, interpreter argv before the file name).
    fn command(self) -> (&'static str, Vec<String>) {
        match self {
            // -I: isolated mode (no user site, no PYTHON* variables, script folder not trusted for imports).
            // NTI-PC-64: on Windows `python3` is often the Microsoft Store alias (exit 9009); the `py` launcher that
            // python.org installs picks the real interpreter. NTI-PC-64b: the launcher can pick a registered Python
            // whose folder was deleted (exit 101), so `run` probes the candidates first (`windows_python`).
            Lang::Python if cfg!(windows) => {
                ("main.py", vec!["py".into(), "-3".into(), "-I".into()])
            }
            Lang::Python => ("main.py", vec!["python3".into(), "-I".into()]),
            Lang::JavaScript => ("main.mjs", vec!["node".into()]),
            Lang::Shell => ("main.sh", vec!["sh".into()]),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Lang::Python => "python",
            Lang::JavaScript => "javascript",
            Lang::Shell => "sh",
        }
    }
}

/// Windows Python candidates in order (NTI-PC-64b): the python.org launcher, then a `python` / `python3` on PATH.
/// The Microsoft Store alias fails the probe (exit 9009), and so does a launcher entry whose folder is gone (101).
pub const WINDOWS_PYTHONS: &[&[&str]] =
    &[&["py", "-3", "-I"], &["python", "-I"], &["python3", "-I"]];

/// Seconds one interpreter probe may take.
const PROBE_SECS: u64 = 10;

/// The first candidate whose probe succeeds, as an owned argv (interpreter and its flags, without the file name).
///
/// `probe` gets the candidate's argv and returns true when it can run Python 3. Pure, so tests can drive it.
pub fn pick_python(candidates: &[&[&str]], probe: &dyn Fn(&[&str]) -> bool) -> Option<Vec<String>> {
    candidates
        .iter()
        .find(|c| probe(c))
        .map(|c| c.iter().map(|a| a.to_string()).collect())
}

/// Runs `argv -c "import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)"` and reports exit 0 within
/// [`PROBE_SECS`].
///
/// # Security
/// A fixed program with fixed arguments, no model text and no shell (CWE-78); stdin/stdout/stderr are closed;
/// a probe that hangs is killed after the time limit (CWE-400).
fn probe_interpreter(argv: &[&str]) -> bool {
    let Some((prog, args)) = argv.split_first() else {
        return false;
    };
    let child = std::process::Command::new(prog)
        .args(args)
        .args([
            "-c",
            "import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return false;
    };
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if start.elapsed().as_secs() < PROBE_SECS => {
                std::thread::sleep(std::time::Duration::from_millis(50))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

/// One fenced block of a chat answer: (language tag, code).
pub fn blocks(markdown: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut cur: Option<(String, String, usize)> = None;
    for line in markdown.lines() {
        let t = line.trim_start();
        let fence = t.chars().take_while(|c| *c == '`' || *c == '~').count();
        match &mut cur {
            None if fence >= 3 => {
                cur = Some((
                    t[fence..]
                        .trim()
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_string(),
                    String::new(),
                    fence,
                ))
            }
            Some((tag, code, n)) if fence >= *n && t[fence..].trim().is_empty() => {
                out.push((std::mem::take(tag), std::mem::take(code)));
                cur = None;
            }
            Some((_, code, _)) => {
                code.push_str(line);
                code.push('\n');
            }
            None => {}
        }
    }
    out
}

/// What the person asked to run.
#[derive(Clone, Debug)]
pub struct RunRequest {
    pub lang: Lang,
    pub code: String,
    pub sandbox: Sandbox,
    pub allow_net: bool,
    pub timeout_secs: u64,
}

/// What happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunResult {
    pub passed: bool,
    pub exit: Option<i32>,
    pub output: String,
    pub sandbox: String,
}

/// Checks, without asking anything, that a block of `lang` could run here under `sandbox`: a POSIX `sh` for shell
/// blocks and real isolation for untrusted code (Windows AppContainer for Python/JS, NTI-109; bubblewrap/Seatbelt on
/// Linux/macOS; refuses a Windows Job elsewhere under `Sandbox::On`). For the Windows sandbox it also looks for the
/// interpreter of the block; to find Python it starts the installed one with a fixed line that prints where it is.
/// Callers that show their own question (the desktop "Run in sandbox" dialog) call this FIRST, so the dialog never
/// promises a sandbox that is then refused (PC check 2026-12-13).
///
/// Two things are still found out only after the yes: on Windows, a failed copy of the interpreter into the sandbox
/// folder; on Linux and macOS, a missing `python3` or `node`. Both end the run with a message.
///
/// # Security
/// CWE-693 / NIST SC-39: no question is put for a run that cannot happen with the isolation it names.
pub fn preflight(lang: Lang, sandbox: Sandbox, allow_net: bool) -> Result<(), String> {
    if cfg!(windows) && lang == Lang::Shell {
        return Err("shell blocks need a POSIX `sh`, which Windows does not have".into());
    }
    #[cfg(windows)]
    if sandbox != Sandbox::Off {
        let _ = allow_net;
        crate::win_sandbox::app_container::available()?;
        return windows_interpreter(lang).map(|_| ());
    }
    let (file, mut argv) = lang.command();
    argv.push(file.to_string());
    jail_untrusted(&argv, &std::env::temp_dir(), sandbox, allow_net).map(|_| ())
}

/// Resolves the actual `python.exe` path for a Windows Python candidate (handles the `py -3` launcher cleanly
/// and rejects Microsoft Store aliases / deleted launcher targets).
#[cfg(windows)]
fn resolve_windows_python_exe() -> Result<PathBuf, String> {
    for cand in WINDOWS_PYTHONS {
        let Some((prog, args)) = cand.split_first() else {
            continue;
        };
        let child = std::process::Command::new(prog)
            .args(args)
            .args([
                "-c",
                "import sys; print(sys.executable if sys.version_info[0] == 3 else '')",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn();
        let Ok(mut child) = child else { continue };
        let start = std::time::Instant::now();
        let ok = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.success(),
                Ok(None) if start.elapsed().as_secs() < PROBE_SECS => {
                    std::thread::sleep(std::time::Duration::from_millis(50))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
            }
        };
        if !ok {
            continue;
        }
        let mut out = String::new();
        if let Some(mut stdout) = child.stdout.take() {
            let _ = std::io::Read::read_to_string(&mut stdout, &mut out);
        }
        let exe = PathBuf::from(out.trim());
        if exe.is_file() {
            return Ok(exe);
        }
    }
    Err("no working Python 3 was found (tried `py -3`, `python`, `python3`); install Python from python.org".into())
}

#[cfg(windows)]
fn resolve_windows_node_exe() -> Result<PathBuf, String> {
    let path_var = std::env::var("PATH").unwrap_or_default();
    let prog = crate::win_sandbox::plan::resolve(&["node".to_string()], &path_var, &|p| {
        std::path::Path::new(p).is_file()
    })
    .map_err(|_| "Node.js was not found; install it from nodejs.org".to_string())?;
    Ok(PathBuf::from(prog.exe))
}

/// The installed interpreter that the Windows sandbox copies for a block of `lang`, or why there is none.
///
/// Security: only fixed program names and fixed arguments are used, never text of the block (CWE-78).
#[cfg(windows)]
fn windows_interpreter(lang: Lang) -> Result<PathBuf, String> {
    match lang {
        Lang::Python => resolve_windows_python_exe(),
        Lang::JavaScript => resolve_windows_node_exe(),
        Lang::Shell => Err("shell blocks need a POSIX `sh`, which Windows does not have".into()),
    }
}

/// The network word of the question. Without a sandbox nothing can switch the network off, so it never says "off"
/// there, whatever `--allow-net` says. Security: CWE-693, CWE-451, NIST SC-7.
fn network_word(confined: bool, allow_net: bool) -> &'static str {
    match (confined, allow_net) {
        (false, _) => "ON (nothing blocks it without a sandbox)",
        (true, true) => "ON",
        (true, false) => "off",
    }
}

/// Asks, then runs the block in a fresh private folder. Err = not run (refused, too large, no sandbox, setup).
pub fn run(req: &RunRequest, approver: &mut dyn Approver) -> Result<RunResult, String> {
    if req.code.trim().is_empty() {
        return Err("the block is empty".into());
    }
    if req.code.len() > MAX_CODE_BYTES {
        return Err("the block is larger than 256 KiB".into());
    }
    // NTI-PC-64: Windows has no `sh` on PATH; say so instead of failing to start.
    if cfg!(windows) && req.lang == Lang::Shell {
        return Err("shell blocks need a POSIX `sh`, which Windows does not have".into());
    }
    // Resolve the sandbox before asking, so the question says what protects the person.
    let (file, mut argv) = req.lang.command();
    #[cfg(windows)]
    let use_app_container = req.sandbox != Sandbox::Off;
    #[cfg(not(windows))]
    let use_app_container = false;
    if !use_app_container {
        if cfg!(windows) && req.lang == Lang::Python {
            argv = pick_python(WINDOWS_PYTHONS, &probe_interpreter).ok_or(
                "no working Python 3 was found (tried `py -3`, `python`, `python3`); install Python from python.org",
            )?;
        }
        argv.push(file.to_string());
    }
    let name = crate::rng::random_hex(12).map_err(|e| e.to_string())?;
    let dir = std::env::temp_dir().join(format!("nexus-run-{name}"));
    // SECURITY: "network off" and "in the sandbox" are said only when a sandbox is really used; with `--sandbox auto`
    // on a computer without one, or `--sandbox off`, nothing blocks the network (CWE-693, CWE-451).
    let (confined, iso_label): (bool, &'static str) = if use_app_container {
        #[cfg(windows)]
        {
            crate::win_sandbox::app_container::available()?;
            (true, "windows-appcontainer")
        }
        #[cfg(not(windows))]
        unreachable!()
    } else {
        let c = req.sandbox != Sandbox::Off && crate::mcp_stdio::Isolation::detect().confines();
        let (_, _, lbl) = jail_untrusted(&argv, &std::env::temp_dir(), req.sandbox, req.allow_net)?;
        (c, lbl)
    };
    // Found before the question, so nobody reads and allows a block that no installed program can run.
    #[cfg(windows)]
    let interpreter = if use_app_container { Some(windows_interpreter(req.lang)?) } else { None };
    let detail = format!(
        "{} block, {} lines; network {}; it runs in an empty temporary folder.\n{}",
        req.lang.name(),
        req.code.lines().count(),
        network_word(confined, req.allow_net),
        crate::develop::tail_text(
            req.code.chars().take(4000).collect::<String>().as_bytes(),
            4000
        )
    );
    let detail = format!("Isolation: {iso_label}\n{detail}");
    // SECURITY: deny by default; the person's yes is required for every run (CWE-862).
    let question = if confined {
        "Run this code block in the sandbox?"
    } else {
        "Run this code block WITHOUT a sandbox? It can read and change your files and use the network."
    };
    if !approver.ask(question, &detail) {
        return Err("not run: the person said no".into());
    }
    crate::fsutil::ensure_private_dir(&dir)
        .map_err(|_| "a temporary folder could not be created".to_string())?;
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            // NTI-PC-64: on Windows a just-killed process can hold a handle for a moment; retry briefly so the
            // temporary folder (which held model-written code) does not stay behind.
            for _ in 0..5 {
                if std::fs::remove_dir_all(&self.0).is_ok() || !self.0.exists() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
    }
    let _cleanup = Cleanup(dir.clone());
    std::fs::write(dir.join(file), &req.code)
        .map_err(|_| "the block could not be written".to_string())?;
    #[cfg(windows)]
    if let Some(src) = interpreter {
        let (staged_exe, run_args) = match req.lang {
            Lang::Python => {
                let staged = crate::win_sandbox::app_container::stage_python(&src)?;
                (staged, vec!["-I".to_string(), file.to_string()])
            }
            Lang::JavaScript => {
                let staged = crate::win_sandbox::app_container::stage_node(&src)?;
                (
                    staged,
                    vec![
                        "--preserve-symlinks-main".to_string(),
                        "--preserve-symlinks".to_string(),
                        file.to_string(),
                    ],
                )
            }
            Lang::Shell => {
                return Err("shell blocks need a POSIX `sh`, which Windows does not have".into())
            }
        };
        let (passed, exit, output) = crate::win_sandbox::app_container::run_confined(
            &staged_exe,
            &run_args,
            &dir,
            req.allow_net,
            req.timeout_secs,
            MAX_OUTPUT,
        )?;
        return Ok(RunResult {
            passed,
            exit,
            output,
            sandbox: "windows-appcontainer".to_string(),
        });
    }
    let (argv, job, label) = jail_untrusted(&argv, &dir, req.sandbox, req.allow_net)?;
    let spec = CheckSpec {
        id: String::new(),
        argv,
        workdir: String::new(),
        timeout_secs: req.timeout_secs.clamp(1, 3600),
    };
    let (passed, exit, output) = run_command_with(&dir, &spec, job, &[], MAX_OUTPUT)?;
    Ok(RunResult {
        passed,
        exit,
        output,
        sandbox: label.to_string(),
    })
}

#[cfg(test)]
mod tests {

    /// The question says "off" only when a sandbox switches the network off (CWE-693).
    #[test]
    fn the_network_word_never_says_off_without_a_sandbox() {
        assert_eq!(network_word(true, false), "off");
        assert_eq!(network_word(true, true), "ON");
        for allow in [false, true] {
            assert!(network_word(false, allow).starts_with("ON (nothing blocks it"));
        }
    }

    #[test]
    fn a_windows_job_is_never_accepted_for_untrusted_code_under_sandbox_on() {
        // NTI-PC-64 (2026-12-13): on Windows the Job Object let a block write outside its folder and open a socket
        // while the question said "network off". The rule is a pure function so Linux CI checks it too.
        assert!(crate::agent_cli::untrusted_isolation_ok(Sandbox::On, true)
            .unwrap_err()
            .contains("Job Object"));
        assert!(crate::agent_cli::untrusted_isolation_ok(Sandbox::On, false).is_ok());
        // PC check 2026-12-13: the refusal never steers people to turning the sandbox off.
        assert!(!crate::agent_cli::NO_UNTRUSTED_ISOLATION.contains("sandbox off"));
        // The preflight the desktop runs before its dialog: sandbox off needs no isolation; on Windows a shell block
        // and Sandbox::On are refused there, before any question.
        assert!(preflight(Lang::Python, Sandbox::Off, false).is_ok());
        assert!(
            crate::agent_cli::untrusted_isolation_ok(Sandbox::Off, true).is_ok(),
            "off is the person's explicit choice"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_appcontainer_runs_and_blocks_escapes() {
        struct Yes(usize);
        impl Approver for Yes {
            fn ask(&mut self, _q: &str, _d: &str) -> bool {
                self.0 += 1;
                true
            }
        }
        let mut ask_sh = Yes(0);
        let sh_req = RunRequest {
            lang: Lang::Shell,
            code: "echo hi".into(),
            sandbox: Sandbox::On,
            allow_net: false,
            timeout_secs: 5,
        };
        assert!(run(&sh_req, &mut ask_sh)
            .unwrap_err()
            .contains("POSIX `sh`"));
        assert_eq!(ask_sh.0, 0, "shell refused before asking");

        assert!(preflight(Lang::Python, Sandbox::On, false).is_ok());
        // The check before the question looks for the interpreter too, so a missing one is reported there.
        assert_eq!(
            preflight(Lang::JavaScript, Sandbox::On, false).err(),
            windows_interpreter(Lang::JavaScript).err()
        );
        assert!(windows_interpreter(Lang::Shell).unwrap_err().contains("POSIX `sh`"));

        let mut yes = Yes(0);
        let py_ok = run(
            &RunRequest {
                lang: Lang::Python,
                code: "print(21 * 2)".into(),
                sandbox: Sandbox::On,
                allow_net: false,
                timeout_secs: 30,
            },
            &mut yes,
        )
        .expect("python appcontainer run");
        assert!(py_ok.passed, "py_ok={py_ok:?} exit_hex={:?}", py_ok.exit.map(|c| format!("0x{:08x}", c as u32)));
        assert_eq!(py_ok.sandbox, "windows-appcontainer");
        assert!(py_ok.output.contains("42"), "{}", py_ok.output);

        let js_ok = run(
            &RunRequest {
                lang: Lang::JavaScript,
                code: "console.log(6 * 7)".into(),
                sandbox: Sandbox::On,
                allow_net: false,
                timeout_secs: 30,
            },
            &mut yes,
        )
        .expect("js appcontainer run");
        assert!(js_ok.passed, "js_ok={js_ok:?} exit_hex={:?}", js_ok.exit.map(|c| format!("0x{:08x}", c as u32)));
        assert_eq!(js_ok.sandbox, "windows-appcontainer");
        assert!(js_ok.output.contains("42"), "{}", js_ok.output);

        // Escape 1: cannot write outside scratch folder.
        let nonce = crate::rng::random_hex(6).unwrap();
        let outside = std::env::temp_dir().join(format!("nti109-escape-{nonce}"));
        std::fs::create_dir_all(&outside).unwrap();
        let target = outside.join("pwn.txt");
        let secret = outside.join("secret.txt");
        std::fs::write(&secret, "TOP-SECRET-NTI109").unwrap();

        let wr = run(
            &RunRequest {
                lang: Lang::Python,
                code: format!("open(r'{}', 'w').write('x')", target.display()),
                sandbox: Sandbox::On,
                allow_net: false,
                timeout_secs: 15,
            },
            &mut yes,
        )
        .unwrap();
        assert!(
            !wr.passed && !target.exists(),
            "outside write leaked: {}",
            wr.output
        );

        // Escape 2: cannot read secret outside scratch folder.
        let rd = run(
            &RunRequest {
                lang: Lang::Python,
                code: format!("print(open(r'{}').read())", secret.display()),
                sandbox: Sandbox::On,
                allow_net: false,
                timeout_secs: 15,
            },
            &mut yes,
        )
        .unwrap();
        assert!(
            !rd.passed && !rd.output.contains("TOP-SECRET-NTI109"),
            "secret read leaked: {}",
            rd.output
        );

        // Escape 3: cannot connect to loopback TCP socket when allow_net == false.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let net = run(
            &RunRequest {
                lang: Lang::Python,
                code: format!(
                    "import socket\nsocket.create_connection(('127.0.0.1', {port}), timeout=3)\n"
                ),
                sandbox: Sandbox::On,
                allow_net: false,
                timeout_secs: 15,
            },
            &mut yes,
        )
        .unwrap();
        assert!(!net.passed, "network leaked: {}", net.output);
        drop(listener);

        // Escape 4: timeout kills infinite loop and reports timeout.
        let to = run(
            &RunRequest {
                lang: Lang::Python,
                code: "while True:\n    pass\n".into(),
                sandbox: Sandbox::On,
                allow_net: false,
                timeout_secs: 2,
            },
            &mut yes,
        )
        .unwrap();
        assert!(
            !to.passed && to.exit.is_none() && to.output.contains("timed out"),
            "timeout failed: {:?}",
            to
        );

        let _ = std::fs::remove_dir_all(&outside);
    }

    use super::*;

    struct Answer(bool, usize);
    impl Approver for Answer {
        fn ask(&mut self, _q: &str, _d: &str) -> bool {
            self.1 += 1;
            self.0
        }
    }

    /// NTI-PC-64b: a broken `py -3` (exit 101, registered Python in a deleted folder) falls back to `python`.
    #[test]
    fn a_broken_py_launcher_falls_back_to_the_next_python() {
        let broken_py = |a: &[&str]| a[0] != "py";
        assert_eq!(
            pick_python(WINDOWS_PYTHONS, &broken_py),
            Some(vec!["python".to_string(), "-I".to_string()])
        );
        let only_python3 = |a: &[&str]| a[0] == "python3";
        assert_eq!(
            pick_python(WINDOWS_PYTHONS, &only_python3),
            Some(vec!["python3".to_string(), "-I".to_string()])
        );
        assert_eq!(pick_python(WINDOWS_PYTHONS, &|_: &[&str]| false), None);
        assert_eq!(
            pick_python(WINDOWS_PYTHONS, &|_: &[&str]| true).unwrap()[0],
            "py"
        );
        // The real probe: a missing program is not a Python; this machine's python3 is (Linux CI).
        assert!(!probe_interpreter(&["nexus-no-such-python-xyz"]));
        if cfg!(unix) {
            assert!(probe_interpreter(&["python3", "-I"]));
        }
    }

    #[test]
    fn finds_fenced_blocks_with_their_tags() {
        let md = "Here:\n```python\nprint(1)\n```\ntext\n~~~sh\necho hi\n~~~\n````\nraw\n```\nstill raw\n````\n";
        let b = blocks(md);
        assert_eq!(b.len(), 3);
        assert_eq!(b[0], ("python".into(), "print(1)\n".into()));
        assert_eq!(b[1], ("sh".into(), "echo hi\n".into()));
        assert_eq!(b[2].1, "raw\n```\nstill raw\n");
        assert_eq!(Lang::parse("Py"), Some(Lang::Python));
        assert_eq!(Lang::parse("rust"), None);
    }

    #[test]
    fn nothing_runs_without_a_yes() {
        let req = RunRequest {
            lang: Lang::Shell,
            code: "touch /tmp/should-not-exist-nti64\n".into(),
            sandbox: Sandbox::Off,
            allow_net: false,
            timeout_secs: 5,
        };
        let mut no = Answer(false, 0);
        assert!(run(&req, &mut no).unwrap_err().contains("said no"));
        assert_eq!(no.1, 1);
        assert!(!std::path::Path::new("/tmp/should-not-exist-nti64").exists());
    }

    #[test]
    fn empty_and_oversized_blocks_are_refused_before_asking() {
        let mut yes = Answer(true, 0);
        let mut req = RunRequest {
            lang: Lang::Python,
            code: " \n".into(),
            sandbox: Sandbox::Off,
            allow_net: false,
            timeout_secs: 5,
        };
        assert!(run(&req, &mut yes).is_err());
        req.code = "x".repeat(MAX_CODE_BYTES + 1);
        assert!(run(&req, &mut yes).is_err());
        assert_eq!(yes.1, 0);
    }

    #[test]
    fn a_yes_runs_it_in_its_own_folder() {
        let mut yes = Answer(true, 0);
        let req = RunRequest {
            lang: Lang::Shell,
            code: "pwd\necho made > out.txt\nls\nexit 3\n".into(),
            sandbox: Sandbox::Off,
            allow_net: false,
            timeout_secs: 10,
        };
        let r = run(&req, &mut yes).unwrap();
        assert!(!r.passed);
        assert_eq!(r.exit, Some(3));
        assert!(r.output.contains("nexus-run-") && r.output.contains("out.txt"));
        // The folder is gone afterwards.
        let dir = r.output.lines().next().unwrap().trim().to_string();
        assert!(!std::path::Path::new(&dir).exists());
    }

    /// NTI-64 gate: the CLI-3 escape checks, for a model's code block (needs bubblewrap; skipped without it).
    #[cfg(target_os = "linux")]
    #[test]
    fn sandboxed_blocks_cannot_escape() {
        if !std::path::Path::new("/usr/bin/bwrap").is_file() {
            eprintln!("skip: no bubblewrap");
            return;
        }
        let outside =
            std::env::temp_dir().join(format!("nti64-out-{}", crate::rng::random_hex(4).unwrap()));
        std::fs::create_dir_all(&outside).unwrap();
        let mut yes = Answer(true, 0);
        let go = |code: String, yes: &mut Answer| {
            run(
                &RunRequest {
                    lang: Lang::Shell,
                    code,
                    sandbox: Sandbox::On,
                    allow_net: false,
                    timeout_secs: 30,
                },
                yes,
            )
            .unwrap()
        };
        // Writing outside its folder: /tmp is a fresh tmpfs, so the real folder stays empty.
        let target = outside.join("x");
        let r = go(format!("touch {}\n", target.display()), &mut yes);
        assert_eq!(r.sandbox, "bubblewrap");
        assert!(!target.exists());
        // The home folder is not the real one.
        let home = std::env::var("HOME").unwrap_or_default();
        if !home.is_empty() {
            let probe = PathBuf::from(&home).join(format!(
                "nti64-probe-{}",
                crate::rng::random_hex(4).unwrap()
            ));
            let _ = go(format!("touch {}\n", probe.display()), &mut yes);
            assert!(!probe.exists());
        }
        // System folders are read-only.
        assert!(!go("touch /usr/nti64-probe\n".into(), &mut yes).passed);
        // No network without --allow-net.
        if std::path::Path::new("/usr/bin/python3").is_file() {
            let r = run(
                &RunRequest {
                    lang: Lang::Python,
                    code: "import socket\nsocket.create_connection(('1.1.1.1', 53), timeout=3)\n"
                        .into(),
                    sandbox: Sandbox::On,
                    allow_net: false,
                    timeout_secs: 30,
                },
                &mut yes,
            )
            .unwrap();
            assert!(!r.passed, "{}", r.output);
        }
        let _ = std::fs::remove_dir_all(&outside);
    }
}
