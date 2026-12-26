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

/// The full path of a working Python 3 on this computer, for tests that start a real program; None when there is none.
#[cfg(test)]
pub(crate) fn test_python() -> Option<String> {
    #[cfg(windows)]
    let found = resolve_windows_python_exe().ok();
    #[cfg(not(windows))]
    let found = ["/usr/bin/python3", "/usr/local/bin/python3"]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.is_file());
    found.map(|p| p.to_string_lossy().into_owned())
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

    /// Runs a Python block in the Windows sandbox. The tests below never skip: without a sandbox or without Python
    /// they fail, and the message says which of the two is missing.
    #[cfg(windows)]
    fn sandboxed_python(code: String, timeout_secs: u64) -> RunResult {
        let req = RunRequest {
            lang: Lang::Python,
            code,
            sandbox: Sandbox::On,
            allow_net: false,
            timeout_secs,
        };
        let r = run(&req, &mut Answer(true, 0)).unwrap_or_else(|e| {
            panic!("the block did not run in the Windows sandbox (this test needs Python 3 from python.org): {e}")
        });
        assert_eq!(r.sandbox, "windows-appcontainer");
        r
    }

    /// `text` as a Python expression, whatever characters it holds (a path with a quote or a backslash too).
    #[cfg(windows)]
    fn python_text(text: &str) -> String {
        format!("bytes.fromhex('{}').decode()", crate::rng::hex(text.as_bytes()))
    }

    /// Runs `step` (one Python line) in the sandbox and checks that Windows refused exactly that step: the block got
    /// there, the step raised `error`, and nothing after it ran. A block that breaks for another reason fails here.
    #[cfg(windows)]
    fn assert_refused(what: &str, prepare: &str, step: &str, error: &str) {
        let r = sandboxed_python(
            format!(
                "import sys\n{prepare}\nprint('READY', flush=True)\ntry:\n    {step}\nexcept {error} as e:\n    \
                 print('REFUSED', type(e).__name__)\n    sys.exit(7)\nprint('ALLOWED')\n"
            ),
            60,
        );
        assert!(
            r.exit == Some(7) && r.output.contains("READY") && r.output.contains("REFUSED"),
            "{what}: Windows did not refuse this step: {r:?}"
        );
        assert!(!r.output.contains("ALLOWED"), "{what}: {r:?}");
    }

    /// Runs only on Windows; no CI job runs it there (docs/features/nexus-run-code.md, section 6).
    #[cfg(windows)]
    #[test]
    fn windows_appcontainer_runs_and_blocks_escapes() {
        let mut ask_sh = Answer(true, 0);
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
        assert_eq!(ask_sh.1, 0, "shell refused before asking");

        if let Err(e) = preflight(Lang::Python, Sandbox::On, false) {
            panic!("the Windows sandbox cannot run a Python block here: {e}");
        }
        // The check before the question looks for the interpreter too, so a missing one is reported there.
        assert_eq!(
            preflight(Lang::JavaScript, Sandbox::On, false).err(),
            windows_interpreter(Lang::JavaScript).err()
        );
        assert!(windows_interpreter(Lang::Shell)
            .unwrap_err()
            .contains("POSIX `sh`"));

        // What a block may do: compute, and write and read in its own folder.
        let py_ok = sandboxed_python(
            "print(21 * 2)\nopen('own.txt', 'w').write('mine')\nprint(open('own.txt').read())\n".into(),
            60,
        );
        let hex = |r: &RunResult| r.exit.map(|c| format!("0x{:08x}", c as u32));
        assert!(py_ok.passed, "{py_ok:?} exit_hex={:?}", hex(&py_ok));
        assert!(
            py_ok.output.contains("42") && py_ok.output.contains("mine"),
            "{}",
            py_ok.output
        );

        let js_ok = run(
            &RunRequest {
                lang: Lang::JavaScript,
                code: "console.log(6 * 7)".into(),
                sandbox: Sandbox::On,
                allow_net: false,
                timeout_secs: 30,
            },
            &mut Answer(true, 0),
        )
        .unwrap_or_else(|e| {
            panic!("the block did not run in the Windows sandbox (this test needs Node.js from nodejs.org): {e}")
        });
        assert!(js_ok.passed, "{js_ok:?} exit_hex={:?}", hex(&js_ok));
        assert_eq!(js_ok.sandbox, "windows-appcontainer");
        assert!(js_ok.output.contains("42"), "{}", js_ok.output);

        // A file in the person's own folder, and a folder outside the block's folder. Both go away with the guard,
        // also when a check below fails.
        struct Remove(Vec<PathBuf>);
        impl Drop for Remove {
            fn drop(&mut self) {
                for p in &self.0 {
                    let _ = std::fs::remove_file(p);
                    let _ = std::fs::remove_dir_all(p);
                }
            }
        }
        let nonce = crate::rng::random_hex(6).unwrap();
        let home = PathBuf::from(std::env::var_os("USERPROFILE").expect("USERPROFILE is set"));
        let secret = home.join(format!("nexus-sandbox-check-{nonce}.txt"));
        let planted = home.join(format!("nexus-sandbox-planted-{nonce}.txt"));
        let outside = std::env::temp_dir().join(format!("nexus-sandbox-outside-{nonce}"));
        let _guard = Remove(vec![secret.clone(), planted.clone(), outside.clone()]);
        std::fs::write(&secret, "TOP-SECRET-NTI109").unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let py = |p: &std::path::Path| python_text(&p.to_string_lossy());

        // Escape 1: it cannot read a file in the person's folder.
        assert_refused(
            "read a file of the person",
            "",
            &format!("print(open({}).read())", py(&secret)),
            "PermissionError",
        );

        // Escape 2: it cannot write outside its own folder: not in the person's folder, not in another temporary
        // folder, and not into the interpreter that the next block will start.
        for target in [&planted, &outside.join("pwn.txt")] {
            assert_refused(
                "write outside the block's folder",
                "",
                &format!("open({}, 'w').write('x')", py(target)),
                "PermissionError",
            );
            assert!(!target.exists(), "{} was written", target.display());
        }
        assert_refused(
            "change the staged interpreter",
            "import os\nbase = os.path.dirname(sys.executable)",
            "open(os.path.join(base, 'Lib', 'planted.py'), 'w').write('x')",
            "PermissionError",
        );

        // Escape 3: it cannot reach a program that listens on this computer. The first connection shows that the
        // listener works, so a refusal below is the sandbox and not a dead port.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let probe = std::net::TcpStream::connect(addr).expect("the listener accepts the test itself");
        listener.accept().expect("the test's own connection arrives");
        drop(probe);
        listener.set_nonblocking(true).unwrap();
        // Windows drops the packets or refuses the call, so a timeout counts as well (TimeoutError is an OSError).
        assert_refused(
            "connect to 127.0.0.1",
            "import socket",
            &format!("socket.create_connection(('127.0.0.1', {}), timeout=5)", addr.port()),
            "OSError",
        );
        assert_eq!(
            listener.accept().map(|_| ()).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "a connection from the sandbox arrived at the listener"
        );

        // Escape 4: it cannot start another program.
        assert_refused(
            "start a program",
            "import os, subprocess\ncmd = os.path.join(os.environ['SystemRoot'], 'System32', 'cmd.exe')",
            "subprocess.run([cmd, '/d', '/c', 'exit', '0'])",
            "OSError",
        );

        // Escape 5: the time limit ends an endless loop and says so.
        let to = sandboxed_python("while True:\n    pass\n".into(), 2);
        assert!(
            !to.passed && to.exit.is_none() && to.output.contains("timed out"),
            "timeout failed: {to:?}"
        );
    }

    /// Every run has its own profile, so what one block writes is not there for the next one, neither in its folder
    /// nor in the temporary folder that Windows gives to an AppContainer. Runs only on Windows, like the test above.
    #[cfg(windows)]
    #[test]
    fn windows_appcontainer_keeps_nothing_between_runs() {
        let name = format!("carry-over-{}.txt", crate::rng::random_hex(8).unwrap());
        let places = "places = [os.getcwd(), tempfile.gettempdir(), os.environ.get('TEMP'), \
                      os.environ.get('LOCALAPPDATA')]\n";
        // The first block writes the file wherever it can and prints each place as hex (no path in a wrong encoding).
        let first = sandboxed_python(
            format!(
                "import os, tempfile\n{places}for place in filter(None, places):\n    \
                 path = os.path.join(place, '{name}')\n    try:\n        open(path, 'w').write('x')\n    \
                 except OSError:\n        continue\n    print('MADE ' + os.fsencode(path).hex())\n"
            ),
            60,
        );
        assert!(first.passed, "{first:?}");
        let made: Vec<String> = first
            .output
            .lines()
            .filter_map(|l| l.trim().strip_prefix("MADE "))
            .map(str::to_string)
            .collect();
        assert!(!made.is_empty(), "the block wrote no file at all: {first:?}");
        for hex in &made {
            let bytes: Vec<u8> = (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
                .collect();
            let path = PathBuf::from(String::from_utf8(bytes).unwrap());
            assert!(!path.exists(), "left behind after the run: {}", path.display());
        }
        // The second block looks at the same paths and in its own places.
        let list: Vec<String> = made
            .iter()
            .map(|h| format!("bytes.fromhex('{h}').decode()"))
            .collect();
        let second = sandboxed_python(
            format!(
                "import os, tempfile\n{places}paths = [{}] + [os.path.join(p, '{name}') for p in places if p]\n\
                 print('SEEN', sum(os.path.exists(p) for p in paths), 'OF', len(paths))\n",
                list.join(", ")
            ),
            60,
        );
        assert!(second.passed, "{second:?}");
        assert!(second.output.contains("SEEN 0 OF"), "{second:?}");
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

    /// A JavaScript block, because Windows refuses a shell block before the question. Node.js is not needed: after a
    /// no, nothing is started.
    #[test]
    fn nothing_runs_without_a_yes() {
        let target = std::env::temp_dir().join(format!(
            "nexus-not-allowed-{}",
            crate::rng::random_hex(6).unwrap()
        ));
        let req = RunRequest {
            lang: Lang::JavaScript,
            code: format!(
                "require('fs').writeFileSync({}, 'x')\n",
                serde_json::json!(target.to_string_lossy())
            ),
            sandbox: Sandbox::Off,
            allow_net: false,
            timeout_secs: 5,
        };
        let mut no = Answer(false, 0);
        assert!(run(&req, &mut no).unwrap_err().contains("said no"));
        assert_eq!(no.1, 1);
        assert!(!target.exists());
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

    /// A shell block on Linux and macOS, the same steps in Python on Windows (needs Python 3 there).
    #[test]
    fn a_yes_runs_it_in_its_own_folder() {
        let mut yes = Answer(true, 0);
        let (lang, code) = if cfg!(windows) {
            (
                Lang::Python,
                "import os, sys\nprint(os.getcwd())\nopen('out.txt', 'w').write('made')\n\
                 print(os.listdir('.'))\nsys.exit(3)\n",
            )
        } else {
            (Lang::Shell, "pwd\necho made > out.txt\nls\nexit 3\n")
        };
        let req = RunRequest {
            lang,
            code: code.into(),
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
