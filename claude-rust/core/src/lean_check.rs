//! File: claude-rust/core/src/lean_check.rs
//!
//! Purpose: NTI-23 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): the Lean 4 proof checker behind `nexus lean
//! check` and the `nexus lean mcp` tool, and the verifier half of NTI-51 (Cogentic). A person's frozen challenge
//! (theorem statements whose proofs are `sorry`) and a model's untrusted solution are compiled by the person's own
//! Lean toolchain in the `nexus` sandbox, then the trusted script `lean/NexusLeanCheck.lean` (embedded here) turns
//! both compiled files into plain text, sends every declaration of the solution to the kernel, compares every
//! statement and audits the axioms. The result is a receipt (hashes of the challenge, the solution, the script and the
//! Lean version) stored as evidence. A receipt is a machine verdict: it says "the kernel accepted it", never "a person
//! reviewed or accepted it" (plan section 3.1).
//!
//! Inputs and trust boundaries: the challenge comes from the person (trusted text, but it is hashed and can be pinned
//! with `--challenge-sha256`, so a changed challenge is refused); the solution comes from a model (untrusted: it may
//! run code at compile time through `#eval`, so its compile runs in the sandbox with only its own folder writable and
//! no network); the Lean program is the person's install (found on PATH or given). Output: [`LeanVerdict`].
//!
//! Security controls:
//! - CWE-345 / NIST SI-7: the kernel check, statement equality and the axiom allow-list happen in the trusted script,
//!   which never loads the solution as source (its macros, notations and initialisers never run there). It also compares
//!   everything a statement speaks of (definitions, inductive types, structures) and where library names come from.
//! - CWE-502 / CWE-345: the compiled solution is a picture of memory that the solution's own code can write as it likes,
//!   with false notes that the kernel would believe. One step translates it to text, and the step that judges reads only
//!   that text and builds every term anew.
//! - CWE-367 / CWE-353: every step runs in a folder of its own that did not exist while an earlier step ran, and gets
//!   its input as a fresh copy of one regular file. The challenge is translated before the solution compiles, so nothing
//!   that the solution writes can reach it.
//! - CWE-494: SHA-256 of challenge, solution and script in every receipt.
//! - NIST SC-39 / AC-6: every Lean run goes through `agent_cli::jail_untrusted` (bubblewrap / Seatbelt; a Windows Job is
//!   refused under `--sandbox on` because it isolates neither files nor network, NTI-PC-64 fix); with no
//!   sandbox the caller must say `Sandbox::Off` on purpose (the CLI defaults to `on`).
//! - CWE-400: input sizes capped (challenge 4 MiB, solution 16 MiB), time limit per run, output tail capped.
//! - CWE-22: inputs are copied into a fresh private temporary folder under fixed names; no caller path is used for a
//!   write. Evidence files are named by receipt id (hex only) inside the given folder.
//!
//! Dependencies: serde_json, sha2 (already used by this crate); crate::agent_cli (jail), crate::work_loop (bounded
//! runner), crate::rng (CSPRNG folder names), crate::fsutil (private folders, atomic writes). Lean itself (Apache-2.0)
//! is the person's install, run as a separate program, never linked or shipped.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::agent_cli::Sandbox;
use crate::work_loop::{run_command_with, CheckSpec};

/// The trusted check script (Lean source), embedded so it cannot be swapped on disk between runs.
pub const CHECK_SCRIPT: &str = include_str!("lean/NexusLeanCheck.lean");
/// Checker id written into every receipt; bump when the script's rules change.
pub const CHECKER_ID: &str = "nexus-lean-check/2";
/// File name of both Lean sources, each in its own folder.
const SOURCE_NAME: &str = "Proof.lean";
/// File names inside the folder of each step.
const COMPILED_NAME: &str = "Proof.olean";
const SCRIPT_NAME: &str = "NexusLeanCheck.lean";
const TEXT_NAME: &str = "proof.txt";
/// Largest challenge accepted.
pub const MAX_CHALLENGE_BYTES: usize = 4 << 20;
/// Largest solution accepted.
pub const MAX_SOLUTION_BYTES: usize = 16 << 20;
/// Most theorems reported in one verdict (output bound).
pub const MAX_THEOREMS: usize = 512;
/// Largest compiled file, and largest text of one, that goes from one step to the next (CWE-400).
const MAX_STEP_BYTES: u64 = 1 << 30;
/// Axioms a checked proof may use.
pub const STANDARD_AXIOMS: [&str; 3] = ["propext", "Classical.choice", "Quot.sound"];

/// One check request.
#[derive(Clone, Debug)]
pub struct LeanJob {
    /// The frozen statements (Lean source; proofs are `sorry`).
    pub challenge: String,
    /// The untrusted proof (Lean source that defines the same names).
    pub solution: String,
    /// The `lean` program (a path, or a name looked up on PATH).
    pub lean: String,
    /// When set, the challenge must hash to this (lowercase hex SHA-256) or nothing runs.
    pub pinned_challenge_sha256: Option<String>,
    /// Extra library folders (LEAN_PATH), e.g. a Mathlib build; trusted as found.
    pub lean_path: Vec<PathBuf>,
    /// Seconds per Lean run.
    pub timeout_secs: u64,
    /// How the Lean runs are isolated.
    pub sandbox: Sandbox,
}

/// What one theorem got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TheoremResult {
    pub name: String,
    pub axioms: Vec<String>,
    pub ok: bool,
}

/// The checker's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeanVerdict {
    /// True only when every challenge statement was proved with standard axioms and the kernel accepted the solution.
    pub passed: bool,
    pub challenge_sha256: String,
    pub solution_sha256: String,
    pub script_sha256: String,
    pub lean_version: String,
    pub theorems: Vec<TheoremResult>,
    /// Why it was refused (fixed texts plus Lean names; no file contents).
    pub problems: Vec<String>,
    /// Which sandbox the runs used.
    pub sandbox: String,
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(b: &[u8]) -> String {
    crate::rng::hex(&Sha256::digest(b))
}

/// True for 64 lowercase hex characters.
pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parses the trusted script's output into theorem results and problems.
/// Only lines that start with `NEXUS-LEAN ` count; anything else (compiler noise) is ignored. `replayed` and `axioms` are
/// reports, every other tag is a reason to refuse.
/// Security: names are cut to 256 characters and control characters are dropped by the runner (CWE-117).
pub fn parse_script_output(out: &str) -> (Vec<TheoremResult>, Vec<String>, bool) {
    let mut thms: Vec<TheoremResult> = Vec::new();
    let mut problems = Vec::new();
    // Names of the constants that a problem line speaks of. The script prints the problems first, the axioms later.
    let mut refused = std::collections::HashSet::new();
    let mut replayed = false;
    let cut = |s: &str| s.chars().take(256).collect::<String>();
    for line in out.lines() {
        let Some(rest) = line.strip_prefix("NEXUS-LEAN ") else {
            continue;
        };
        let (tag, tail) = rest.split_once(' ').unwrap_or((rest, ""));
        match tag {
            "replayed" => replayed = true,
            "axioms" => {
                // `axioms NAME [a, b, c]`
                let (name, list) = tail.split_once(' ').unwrap_or((tail, "[]"));
                let axioms: Vec<String> = list
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .split(',')
                    .map(|a| cut(a.trim()))
                    .filter(|a| !a.is_empty())
                    .collect();
                let ok = axioms.iter().all(|a| STANDARD_AXIOMS.contains(&a.as_str()));
                if thms.len() < MAX_THEOREMS {
                    thms.push(TheoremResult {
                        name: cut(name),
                        axioms,
                        ok,
                    });
                }
            }
            // SECURITY (CWE-345): every other tag is a problem, also one that this program does not know, so a new
            // kind of refusal in the script can never be lost here.
            _ => {
                if problems.len() < MAX_THEOREMS {
                    problems.push(cut(&format!("{tag} {tail}")));
                }
                refused.insert(cut(tail.split(' ').next().unwrap_or("")));
            }
        }
    }
    // A theorem named in a problem line is not ok, even if its axiom line looks clean.
    for t in thms.iter_mut().filter(|t| refused.contains(&t.name)) {
        t.ok = false;
    }
    (thms, problems, replayed)
}

impl LeanVerdict {
    /// JSON form (stable keys; this is what MCP clients, Cogentic and the evidence file see).
    pub fn to_json(&self) -> Value {
        json!({
            "checker": CHECKER_ID,
            "passed": self.passed,
            "meaning": if self.passed {
                "the Lean kernel accepted a proof of every challenge statement using only standard axioms; this is a machine verdict, not a human review"
            } else {
                "refused: see problems"
            },
            "challengeSha256": self.challenge_sha256,
            "solutionSha256": self.solution_sha256,
            "scriptSha256": self.script_sha256,
            "leanVersion": self.lean_version,
            "sandbox": self.sandbox,
            "theorems": self.theorems.iter().map(|t| json!({"name": t.name, "axioms": t.axioms, "ok": t.ok})).collect::<Vec<_>>(),
            "problems": self.problems,
        })
    }

    /// Receipt id: `lnr_` + the first 24 hex of SHA-256 over the verdict JSON (its key order is fixed by
    /// [`Self::to_json`]), so the same check always gets the same id and any edit changes it.
    pub fn receipt_id(&self) -> String {
        let h = sha256_hex(self.to_json().to_string().as_bytes());
        format!("lnr_{}", &h[..24])
    }
}

/// Writes the verdict as an evidence file `<dir>/<receipt>.json` (owner-only folder, atomic write) and returns its
/// path. The record says `verdict: machine` and `reviewed: false`: evidence is never "accepted" by itself.
pub fn store_evidence(dir: &Path, v: &LeanVerdict, created_unix: u64) -> Result<PathBuf, String> {
    crate::fsutil::ensure_private_dir(dir).map_err(|_| "the evidence folder could not be created".to_string())?;
    let id = v.receipt_id();
    let mut doc = v.to_json();
    doc["receipt"] = json!(id);
    doc["verdict"] = json!("machine");
    doc["reviewed"] = json!(false);
    doc["created"] = json!(created_unix);
    let path = dir.join(format!("{id}.json"));
    let body = serde_json::to_vec_pretty(&doc).map_err(|e| e.to_string())?;
    crate::fsutil::write_file_atomic(&path, &body).map_err(|_| "the evidence file could not be written".to_string())?;
    Ok(path)
}

/// A fresh private work folder under the system temporary folder, removed on drop.
struct WorkDir(PathBuf);

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_lean(
    dir: &Path,
    argv: Vec<String>,
    job: &LeanJob,
    env: &[(String, String)],
) -> Result<(bool, String, String), String> {
    // SECURITY (NTI-PC-64 fix): a solution can run code while it compiles; a Windows Job does not isolate it.
    let (argv, win_job, label) = crate::agent_cli::jail_untrusted(&argv, dir, job.sandbox, false)?;
    let c = CheckSpec {
        id: String::new(),
        argv,
        workdir: String::new(),
        timeout_secs: job.timeout_secs,
    };
    let (ok, _code, out) = run_command_with(dir, &c, win_job, env, 128 * 1024)?;
    Ok((ok, out, label.to_string()))
}

/// Copies one result of a step into the folder of the next step.
///
/// SECURITY: the untrusted side can leave anything under that name. Only a regular file goes on, links are not
/// followed (CWE-59), the size is capped (CWE-400), and the next step gets a copy, so a later change of the original
/// has no effect (CWE-367). Errors: `false` when the file is missing, too large or no regular file.
fn hand_over(from: &Path, to: &Path) -> bool {
    // Asked first, because opening a named pipe would wait for a writer.
    let regular = |m: std::io::Result<std::fs::Metadata>| m.is_ok_and(|m| m.is_file() && m.len() <= MAX_STEP_BYTES);
    if !regular(std::fs::symlink_metadata(from)) {
        return false;
    }
    let Ok(source) = crate::fsutil::open_no_follow(from) else {
        return false;
    };
    if !regular(source.metadata()) {
        return false;
    }
    let mut capped = std::io::Read::take(source, MAX_STEP_BYTES + 1);
    let copied = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(to)
        .and_then(|mut target| std::io::copy(&mut capped, &mut target));
    copied.is_ok_and(|n| n <= MAX_STEP_BYTES)
}

/// SHA-256 of a file, read in pieces; `None` when it cannot be read.
fn file_sha256(path: &Path) -> Option<[u8; 32]> {
    let mut file = crate::fsutil::open_no_follow(path).ok()?;
    let mut hash = Sha256::new();
    let mut piece = vec![0u8; 64 * 1024];
    loop {
        match std::io::Read::read(&mut file, &mut piece).ok()? {
            0 => return Some(hash.finalize().into()),
            n => hash.update(&piece[..n]),
        }
    }
}

/// The line of the first `example` in the challenge whose proof is still `sorry`, from Lean's own warnings
/// (`Proof.lean:LINE:COLUMN: warning: declaration uses 'sorry'`), or `None`.
///
/// SECURITY (CWE-345): Lean checks an `example` and then forgets it. It is not in the compiled file, so a solution that
/// leaves it out could not be noticed; the challenge is refused instead.
fn open_example(challenge: &str, output: &str) -> Option<usize> {
    output.lines().find_map(|line| {
        let rest = line.strip_prefix(SOURCE_NAME)?.strip_prefix(':')?;
        let mut parts = rest.splitn(3, ':');
        let row: usize = parts.next()?.parse().ok()?;
        let column: usize = parts.next()?.parse().ok()?;
        let text = parts.next()?;
        if !(text.contains("declaration uses") && text.contains("sorry")) {
            return None;
        }
        // Lean counts characters. For a named declaration the place is its name, for an `example` the word itself.
        let source = challenge.lines().nth(row.checked_sub(1)?)?;
        let at: String = source.chars().skip(column).take("example".len()).collect();
        (at == "example").then_some(row)
    })
}

/// Runs the whole check. Errors are setup problems (no Lean, bad pin, sizes); a refused proof is `Ok` with
/// `passed: false`.
pub fn check(job: &LeanJob) -> Result<LeanVerdict, String> {
    if job.challenge.len() > MAX_CHALLENGE_BYTES {
        return Err("the challenge is larger than 4 MiB".into());
    }
    if job.solution.len() > MAX_SOLUTION_BYTES {
        return Err("the solution is larger than 16 MiB".into());
    }
    let challenge_sha256 = sha256_hex(job.challenge.as_bytes());
    // SECURITY: a pinned challenge that changed is refused before anything runs (tampered spec, CWE-494).
    if let Some(pin) = &job.pinned_challenge_sha256 {
        if !is_sha256(pin) {
            return Err("--challenge-sha256 needs 64 lowercase hex characters".into());
        }
        if *pin != challenge_sha256 {
            return Err(format!(
                "the challenge changed: it hashes to {challenge_sha256}, not the pinned {pin}"
            ));
        }
    }
    if !job.challenge.contains("sorry") {
        return Err("the challenge has no `sorry`: write each statement with `:= sorry` as its proof".into());
    }
    let solution_sha256 = sha256_hex(job.solution.as_bytes());
    let script_sha256 = sha256_hex(CHECK_SCRIPT.as_bytes());
    let name = crate::rng::random_hex(12).map_err(|e| e.to_string())?;
    let work = WorkDir(std::env::temp_dir().join(format!("nexus-lean-{name}")));
    let private = |d: &Path| {
        crate::fsutil::ensure_private_dir(d).map_err(|_| "a temporary folder could not be created".to_string())
    };
    private(&work.0)?;
    let write =
        |p: &Path, s: &str| std::fs::write(p, s).map_err(|_| "a temporary file could not be written".to_string());
    // Both sources get the same file name on purpose: Lean puts the module name into private names and into the helper
    // names of `deriving`, so two file names would make equal definitions look different.
    let (ch, sol) = (work.0.join("challenge"), work.0.join("solution"));
    let lean_path =
        std::env::join_paths(&job.lean_path).map_err(|_| "a --lean-path folder has a bad name".to_string())?;
    // SECURITY (CWE-754): Lean prints a message and goes on after an internal error; with this setting it stops, so a
    // half-built term is never judged.
    let mut env: Vec<(String, String)> = vec![("LEAN_ABORT_ON_PANIC".into(), "1".into())];
    if !job.lean_path.is_empty() {
        env.push(("LEAN_PATH".into(), lean_path.to_string_lossy().into_owned()));
    }
    let lean = job.lean.clone();
    let s = |x: &str| x.to_string();

    let (ok, out, label) = run_lean(&work.0, vec![lean.clone(), s("--version")], job, &env)?;
    let lean_version: String = if ok {
        out.lines().next().unwrap_or("").chars().take(200).collect()
    } else {
        String::new()
    };
    if !ok {
        return Err("Lean did not start: install it (https://lean-lang.org) or pass --lean PATH".into());
    }
    let refused = |problems: Vec<String>| LeanVerdict {
        passed: false,
        challenge_sha256: challenge_sha256.clone(),
        solution_sha256: solution_sha256.clone(),
        script_sha256: script_sha256.clone(),
        lean_version: lean_version.clone(),
        theorems: Vec::new(),
        problems,
        sandbox: label.clone(),
    };
    // Compiles `source` in the new folder `dir`: Lean's messages, or why it did not work.
    let compile = |dir: &Path, source: &str, side: &str| -> Result<Result<String, String>, String> {
        private(dir)?;
        write(&dir.join(SOURCE_NAME), source)?;
        let argv = vec![lean.clone(), s("-o"), s(COMPILED_NAME), s(SOURCE_NAME)];
        let (ok, out, _) = run_lean(dir, argv, job, &env)?;
        Ok(if ok {
            Ok(out)
        } else {
            Err(format!("{side}-does-not-compile {}", first_error(&out)))
        })
    };
    // Translates the compiled file of `dir` to text, in the new folder `next`: the text file, or why it did not work.
    let translate = |dir: &Path, next: &Path, side: &str| -> Result<Result<PathBuf, String>, String> {
        private(next)?;
        if !hand_over(&dir.join(COMPILED_NAME), &next.join(COMPILED_NAME)) {
            return Ok(Err(format!("{side}-not-readable no usable compiled file")));
        }
        write(&next.join(SCRIPT_NAME), CHECK_SCRIPT)?;
        let argv = vec![lean.clone(), s("--run"), s(SCRIPT_NAME), s("export"), s(COMPILED_NAME), s(TEXT_NAME)];
        let (ok, out, _) = run_lean(next, argv, job, &env)?;
        Ok(if ok {
            Ok(next.join(TEXT_NAME))
        } else {
            Err(format!("{side}-not-readable {}", first_error(&out)))
        })
    };
    // SECURITY: each step has a folder of its own, made only when its turn comes, and it can write only there.
    // 1. The challenge first (trusted), up to its text.
    match compile(&ch, &job.challenge, "challenge")? {
        Err(problem) => return Ok(refused(vec![problem])),
        Ok(out) => {
            if let Some(line) = open_example(&job.challenge, &out) {
                return Ok(refused(vec![format!(
                    "challenge-has-example line {line}: Lean does not keep an `example`, so nobody can check it; make it a theorem with a name"
                )]));
            }
        }
    }
    let challenge_text = match translate(&ch, &work.0.join("challenge-text"), "challenge")? {
        Err(problem) => return Ok(refused(vec![problem])),
        Ok(text) => text,
    };
    let before = file_sha256(&challenge_text);
    // 2. The untrusted solution. It can run code while it compiles, and its compiled file is not to be trusted either.
    if let Err(problem) = compile(&sol, &job.solution, "solution")? {
        return Ok(refused(vec![problem]));
    }
    let solution_text = match translate(&sol, &work.0.join("solution-text"), "solution")? {
        Err(problem) => return Ok(refused(vec![problem])),
        Ok(text) => text,
    };
    // SECURITY (CWE-367): with `--sandbox off` the solution could write to the challenge's folder, too.
    if before.is_none() || before != file_sha256(&challenge_text) {
        return Ok(refused(vec!["challenge-changed-during-solution-compile".into()]));
    }
    // 3. The verdict, from the two texts alone.
    let check = work.0.join("check");
    private(&check)?;
    for (from, name) in [(&challenge_text, "challenge.txt"), (&solution_text, "solution.txt")] {
        if !hand_over(from, &check.join(name)) {
            return Ok(refused(vec![format!("{name} is not a usable file")]));
        }
    }
    write(&check.join(SCRIPT_NAME), CHECK_SCRIPT)?;
    let argv = vec![
        lean.clone(),
        s("--run"),
        s(SCRIPT_NAME),
        s("check"),
        s("challenge.txt"),
        s("solution.txt"),
    ];
    let (ok, out, _) = run_lean(&check, argv, job, &env)?;
    let (theorems, mut problems, replayed) = parse_script_output(&out);
    if !replayed && problems.is_empty() {
        problems.push(format!("checker-did-not-finish {}", first_error(&out)));
    }
    if theorems.is_empty() && problems.is_empty() {
        problems.push("challenge-has-no-theorems".into());
    }
    let passed = ok && replayed && problems.is_empty() && !theorems.is_empty() && theorems.iter().all(|t| t.ok);
    Ok(LeanVerdict {
        passed,
        challenge_sha256,
        solution_sha256,
        script_sha256,
        lean_version,
        theorems,
        problems,
        sandbox: label,
    })
}

/// The first line of an output that names an error, cut short (no file contents beyond Lean's own message).
fn first_error(out: &str) -> String {
    out.lines()
        .find(|l| l.contains("error") || l.contains("uncaught exception"))
        .unwrap_or("(no error text)")
        .chars()
        .take(300)
        .collect()
}

/// The most Lake packages `--lake-project` adds (Mathlib v4.22.0 has 8).
const MAX_LAKE_PACKAGES: usize = 64;

/// NTI-94: the compiled library folders of a built Lake project: `<dir>/.lake/build/lib/lean` (when present) and
/// `<dir>/.lake/packages/<pkg>/.lake/build/lib/lean` for every package, sorted by name.
///
/// `dir` must be an absolute folder chosen by the person; the libraries in it are trusted as found (the same trust as
/// `--lean-path`). Nothing is run: Lake is not started, so a project's build scripts cannot execute (CWE-94).
/// SECURITY: links are not followed for the package entries (CWE-59) and the count is capped (CWE-400).
/// Errors: a relative or missing folder, no built libraries, or too many packages.
pub fn lake_library_folders(dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dir.is_absolute() || !dir.is_dir() {
        return Err("--lake-project needs an absolute folder that exists".into());
    }
    let lib = |p: &Path| p.join(".lake").join("build").join("lib").join("lean");
    let mut out = Vec::new();
    if lib(dir).is_dir() {
        out.push(lib(dir));
    }
    let pkgs = dir.join(".lake").join("packages");
    let mut names: Vec<PathBuf> = match std::fs::read_dir(&pkgs) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .map(|e| e.path())
            .collect(),
        Err(_) => Vec::new(),
    };
    if names.len() > MAX_LAKE_PACKAGES {
        return Err(format!("--lake-project has more than {MAX_LAKE_PACKAGES} packages"));
    }
    names.sort();
    out.extend(names.iter().map(|p| lib(p)).filter(|p| p.is_dir()));
    if out.is_empty() {
        return Err(
            "--lake-project has no built libraries: run `lake build` (or `lake exe cache get` for Mathlib) there first"
                .into(),
        );
    }
    Ok(out)
}

/// Help text for `nexus lean`.
pub const CLI_USAGE: &str = "nexus lean: check Lean 4 proofs with the Lean kernel\n\
\n\
usage:\n\
\x20 nexus lean check --challenge FILE --solution FILE [options]   check one proof; prints the verdict as JSON\n\
\x20 nexus lean mcp [options]                                    MCP server on stdio with one tool, lean_check\n\
\n\
options:\n\
\x20 --challenge FILE          the statements to prove, each with `:= sorry` (check only)\n\
\x20 --solution FILE           the proof to check: the same names with real proofs (check only)\n\
\x20 --challenge-sha256 HEX    refuse unless the challenge hashes to HEX (a frozen challenge; check only)\n\
\x20 --cogentic-attempt ID     also print a Cogentic verdict for attempt ID with the checker receipt (check only)\n\
\x20 --lean PROGRAM            the lean program (default: lean on PATH)\n\
\x20 --lean-path DIR           extra compiled library folder, e.g. a Mathlib build (repeatable; trusted as found)\n\
\x20 --lake-project DIR        a built Lake project (e.g. requiring Mathlib): adds its library folders; Lake is not run\n\
\x20 --timeout SECONDS         per Lean run, 1..86400 (default 600)\n\
\x20 --sandbox on|auto|off     on (default): refuse to run without a sandbox; auto: use one if there is one;\n\
\x20                           off: no isolation (the solution can run code while it compiles; only for proofs you\n\
\x20                           trust)\n\
\x20 --evidence DIR            folder for receipts (default: the NEXUS data folder's lean-evidence); --no-evidence\n\
\x20                           to store nothing\n\
\x20 -h, --help                this text\n\
\n\
A pass means: the kernel re-checked every constant the solution adds, each challenge statement and every\n\
definition it speaks of exist in the solution unchanged, and it uses only propext, Classical.choice and\n\
Quot.sound. It is a machine verdict, not a human review. Exit: 0 passed, 1 refused, 2 usage or setup error.\n";

/// `nexus lean ...`: returns the process exit code (0 passed, 1 refused, 2 usage/setup).
/// Security: file arguments are read with a size cap and never written; the evidence folder is owner-only; the MCP
/// server reads one bounded line at a time (CWE-400) and never takes paths from the model.
pub fn cli_main(rest: &[String], data_dir: Option<PathBuf>) -> u8 {
    use std::io::{BufRead, Write};
    let fail = |m: &str| {
        eprintln!("nexus lean: {m}");
        2u8
    };
    let Some(sub) = rest.first().map(String::as_str) else {
        print!("{CLI_USAGE}");
        return 2;
    };
    if sub == "-h" || sub == "--help" {
        print!("{CLI_USAGE}");
        return 0;
    }
    if sub != "check" && sub != "mcp" {
        return fail("the subcommand is check or mcp (see nexus lean --help)");
    }
    let (mut challenge, mut solution, mut pin, mut attempt) = (None, None, None, None);
    let mut lean = "lean".to_string();
    let mut lean_path = Vec::new();
    let mut timeout = 600u64;
    let mut sandbox = Sandbox::On;
    let mut evidence = data_dir.map(|d| d.join("lean-evidence"));
    let mut it = rest[1..].iter();
    while let Some(a) = it.next() {
        if a == "-h" || a == "--help" {
            print!("{CLI_USAGE}");
            return 0;
        }
        if a == "--no-evidence" {
            evidence = None;
            continue;
        }
        let Some(v) = it.next() else {
            return fail(&format!("{a} needs a value (see --help)"));
        };
        match a.as_str() {
            "--challenge" if sub == "check" => challenge = Some(PathBuf::from(v)),
            "--solution" if sub == "check" => solution = Some(PathBuf::from(v)),
            "--challenge-sha256" if sub == "check" => pin = Some(v.clone()),
            "--cogentic-attempt" if sub == "check" => attempt = Some(v.clone()),
            "--lean" => lean = v.clone(),
            "--lean-path" => {
                let p = PathBuf::from(v);
                if !p.is_absolute() {
                    return fail("--lean-path needs an absolute folder");
                }
                lean_path.push(p);
            }
            // NTI-94: a built Lake project (e.g. one that requires Mathlib): its compiled library folders are added
            // to the search path. Lake itself is not run, so nothing in the project executes here.
            "--lake-project" => match lake_library_folders(Path::new(v)) {
                Ok(dirs) => lean_path.extend(dirs),
                Err(e) => return fail(&e),
            },
            "--timeout" => match v.parse::<u64>() {
                Ok(n) if (1..=86_400).contains(&n) => timeout = n,
                _ => return fail("--timeout is 1..86400 seconds"),
            },
            "--sandbox" => match Sandbox::parse(v) {
                Some(s) => sandbox = s,
                None => return fail("--sandbox is on, auto or off"),
            },
            "--evidence" => {
                let p = PathBuf::from(v);
                if !p.is_absolute() {
                    return fail("--evidence needs an absolute folder");
                }
                evidence = Some(p);
            }
            _ => return fail(&format!("unknown option {a} for lean {sub} (see --help)")),
        }
    }
    if let Some(id) = &attempt {
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        {
            return fail("--cogentic-attempt needs a Cogentic attempt id (letters, digits, . _ : -)");
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if sub == "mcp" {
        let o = mcp::Options {
            lean,
            lean_path,
            timeout_secs: timeout,
            sandbox,
            evidence_dir: evidence,
        };
        let stdin = std::io::stdin();
        let mut input = stdin.lock();
        let mut out = std::io::stdout().lock();
        let mut buf = Vec::new();
        loop {
            buf.clear();
            // SECURITY: one bounded line at a time (CWE-400); an over-long line is answered with a parse error.
            match std::io::Read::take(&mut input, mcp::MAX_LINE_BYTES as u64 + 1).read_until(b'\n', &mut buf) {
                Ok(0) => return 0,
                Ok(_) => {}
                Err(_) => return 2,
            }
            if buf.len() > mcp::MAX_LINE_BYTES {
                let _ = writeln!(
                    out,
                    "{}",
                    json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "message too large"}})
                );
                // Skip the rest of the long line.
                let mut sink = Vec::new();
                let _ = input.read_until(b'\n', &mut sink);
                continue;
            }
            let reply = match serde_json::from_slice::<Value>(&buf) {
                Ok(msg) => mcp::handle(&o, &msg, now),
                Err(_) => {
                    Some(json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}}))
                }
            };
            if let Some(r) = reply {
                if writeln!(out, "{r}").and_then(|_| out.flush()).is_err() {
                    return 2;
                }
            }
        }
    }
    let (Some(cp), Some(sp)) = (challenge, solution) else {
        return fail("check needs --challenge FILE and --solution FILE");
    };
    let read = |p: &Path, cap: usize, what: &str| -> Result<String, String> {
        match crate::fsutil::read_text_capped(p, cap) {
            Ok(Some(s)) => Ok(s),
            Ok(None) => Err(format!("the {what} file does not exist")),
            Err(_) => Err(format!(
                "the {what} file could not be read (too large, a link, or unreadable)"
            )),
        }
    };
    let (ch, so) = match (
        read(&cp, MAX_CHALLENGE_BYTES, "challenge"),
        read(&sp, MAX_SOLUTION_BYTES, "solution"),
    ) {
        (Ok(c), Ok(s)) => (c, s),
        (Err(e), _) | (_, Err(e)) => return fail(&e),
    };
    let job = LeanJob {
        challenge: ch,
        solution: so,
        lean,
        pinned_challenge_sha256: pin,
        lean_path,
        timeout_secs: timeout,
        sandbox,
    };
    let v = match check(&job) {
        Ok(v) => v,
        Err(e) => return fail(&e),
    };
    let mut doc = v.to_json();
    doc["receipt"] = json!(v.receipt_id());
    if let Some(d) = &evidence {
        match store_evidence(d, &v, now) {
            Ok(p) => doc["evidence"] = json!(p.file_name().map(|f| f.to_string_lossy().into_owned())),
            Err(e) => eprintln!("nexus lean: {e}"),
        }
    }
    if let Some(id) = attempt {
        doc["cogenticVerdict"] = cogentic_verdict(&id, &v);
    }
    println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
    if v.passed {
        0
    } else {
        1
    }
}

/// NTI-51: the individual verdict to send in a Cogentic `verdicts` action for one attempt. `individual_pass` is the
/// kernel's answer; the receipt lets the Cogentic kernel bind it to the attempt's `proof_sha256` and the problem's
/// `challenge_sha256`. Objections carry the refusal reasons (fixed texts and Lean names only).
pub fn cogentic_verdict(attempt_id: &str, v: &LeanVerdict) -> Value {
    let objections: Vec<Value> = v
        .problems
        .iter()
        .take(16)
        .map(|p| json!({"verifier": "lean-kernel", "text": p.chars().take(500).collect::<String>()}))
        .collect();
    json!({
        "attempt_id": attempt_id,
        "individual_pass": v.passed,
        "objections": objections,
        "fragment_verdicts": [],
        "checker": {
            "checker": CHECKER_ID,
            "receipt": v.receipt_id(),
            "passed": v.passed,
            "challenge_sha256": v.challenge_sha256,
            "solution_sha256": v.solution_sha256,
        }
    })
}

/// MCP (JSON-RPC 2.0 over stdio) tool layer for `nexus lean mcp`: one tool, `lean_check`.
/// Security: the model sends source text, never paths (no file reads or writes chosen by the model, CWE-22);
/// unknown arguments are refused; sizes are capped by [`check`]; the result is data.
pub mod mcp {
    use super::*;

    /// MCP protocol version spoken.
    pub const PROTOCOL: &str = "2025-06-18";
    /// Largest message line read by the CLI.
    pub const MAX_LINE_BYTES: usize = 24 << 20;

    /// Settings fixed by the person on the command line.
    #[derive(Clone, Debug)]
    pub struct Options {
        pub lean: String,
        pub lean_path: Vec<PathBuf>,
        pub timeout_secs: u64,
        pub sandbox: Sandbox,
        /// Where receipts are written (None = not stored).
        pub evidence_dir: Option<PathBuf>,
    }

    fn tools() -> Value {
        json!([{
            "name": "lean_check",
            "description": "Check a Lean 4 proof. `challenge` holds the statements to prove, each with `:= sorry`; `solution` defines the same names with real proofs. The Lean kernel re-checks the solution; every statement must match exactly and use only the standard axioms (no sorry, no new axioms, no native_decide). Returns a receipt with hashes. A pass is a machine verdict, not a human review.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "challenge": {"type": "string", "maxLength": MAX_CHALLENGE_BYTES},
                    "solution": {"type": "string", "maxLength": MAX_SOLUTION_BYTES},
                    "challenge_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"}
                },
                "required": ["challenge", "solution"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        }])
    }

    fn reply(id: &Value, result: Value) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "result": result})
    }

    fn text(v: Value, is_error: bool) -> Value {
        let s = if let Value::String(s) = &v {
            s.clone()
        } else {
            v.to_string()
        };
        json!({"content": [{"type": "text", "text": s}], "isError": is_error})
    }

    /// Handles one message; `None` for notifications.
    pub fn handle(o: &Options, msg: &Value, now_unix: u64) -> Option<Value> {
        let id = msg.get("id").cloned()?;
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        Some(match method {
            "initialize" => reply(
                &id,
                json!({
                    "protocolVersion": PROTOCOL,
                    "capabilities": {"tools": {"listChanged": false}},
                    "serverInfo": {"name": "nexus-lean", "version": env!("CARGO_PKG_VERSION")},
                    "instructions": "lean_check returns a kernel verdict with hashes. Report it as checked by Lean, not as reviewed or accepted by a person."
                }),
            ),
            "ping" => reply(&id, json!({})),
            "tools/list" => reply(&id, json!({"tools": tools()})),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                reply(&id, call(o, name, &args, now_unix))
            }
            _ => json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "method not found"}}),
        })
    }

    fn call(o: &Options, name: &str, args: &Value, now_unix: u64) -> Value {
        if name != "lean_check" {
            return text(json!("unknown tool"), true);
        }
        let Some(a) = args.as_object() else {
            return text(json!("arguments must be an object"), true);
        };
        if a.keys()
            .any(|k| !["challenge", "solution", "challenge_sha256"].contains(&k.as_str()))
        {
            return text(json!("unknown argument"), true);
        }
        let (Some(challenge), Some(solution)) = (
            a.get("challenge").and_then(Value::as_str),
            a.get("solution").and_then(Value::as_str),
        ) else {
            return text(json!("challenge and solution are required strings"), true);
        };
        let job = LeanJob {
            challenge: challenge.to_string(),
            solution: solution.to_string(),
            lean: o.lean.clone(),
            pinned_challenge_sha256: a.get("challenge_sha256").and_then(Value::as_str).map(str::to_string),
            lean_path: o.lean_path.clone(),
            timeout_secs: o.timeout_secs,
            sandbox: o.sandbox,
        };
        match check(&job) {
            Ok(v) => {
                let mut out = v.to_json();
                out["receipt"] = json!(v.receipt_id());
                if let Some(d) = &o.evidence_dir {
                    if store_evidence(d, &v, now_unix).is_err() {
                        out["evidenceStored"] = json!(false);
                    } else {
                        out["evidenceStored"] = json!(true);
                    }
                }
                text(out, !v.passed)
            }
            Err(e) => text(json!(e), true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lake_project_folders_are_found_without_running_lake() {
        // NTI-94: the project's own build folder and each package's, sorted; nothing built = refused.
        let d = std::env::temp_dir().join(format!("nexus-lake-{}", crate::rng::random_hex(6).unwrap()));
        assert!(lake_library_folders(Path::new("rel/dir")).is_err());
        std::fs::create_dir_all(d.join(".lake/packages/zeta")).unwrap();
        assert!(lake_library_folders(&d).unwrap_err().contains("no built libraries"));
        for p in ["", ".lake/packages/mathlib/", ".lake/packages/batteries/"] {
            std::fs::create_dir_all(d.join(format!("{p}.lake/build/lib/lean"))).unwrap();
        }
        let got = lake_library_folders(&d).unwrap();
        // Paths are compared as paths, not as text: Windows writes them with `\`.
        let expected: Vec<PathBuf> = [
            ".lake/build/lib/lean",
            ".lake/packages/batteries/.lake/build/lib/lean",
            ".lake/packages/mathlib/.lake/build/lib/lean",
        ]
        .iter()
        .map(|p| d.join(p))
        .collect();
        assert_eq!(got, expected);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn parses_a_clean_pass() {
        let out = "noise\nNEXUS-LEAN replayed ok\nNEXUS-LEAN axioms a [propext, Quot.sound]\nNEXUS-LEAN axioms b []\n";
        let (t, p, r) = parse_script_output(out);
        assert!(r && p.is_empty());
        assert_eq!(t.len(), 2);
        assert!(t.iter().all(|x| x.ok));
        assert_eq!(t[0].axioms, vec!["propext", "Quot.sound"]);
    }

    #[test]
    fn sorry_and_new_axioms_are_not_ok() {
        let out = "NEXUS-LEAN replayed ok\nNEXUS-LEAN axioms a [sorryAx]\nNEXUS-LEAN nonstandard-axiom a sorryAx\nNEXUS-LEAN axioms b [cheat]\n";
        let (t, p, _) = parse_script_output(out);
        assert_eq!(p.len(), 1);
        assert!(!t[0].ok && !t[1].ok);
    }

    #[test]
    fn a_problem_line_marks_its_theorem() {
        let out = "NEXUS-LEAN replayed ok\nNEXUS-LEAN axioms a []\nNEXUS-LEAN statement-differs a\n";
        let (t, p, _) = parse_script_output(out);
        assert!(!t[0].ok);
        assert_eq!(p, vec!["statement-differs a"]);
        // The script prints the problems first.
        let out = "NEXUS-LEAN replayed ok\nNEXUS-LEAN definition-differs a\nNEXUS-LEAN axioms a []\nNEXUS-LEAN axioms b []\n";
        let (t, p, _) = parse_script_output(out);
        assert!(!t[0].ok && t[1].ok && p.len() == 1);
    }

    #[test]
    fn a_tag_that_this_program_does_not_know_is_a_problem() {
        // SECURITY (CWE-345): a refusal that a later script adds must not be dropped as noise.
        for tag in ["library-name-differs", "base-library-missing", "something-new"] {
            let (_, p, _) = parse_script_output(&format!("NEXUS-LEAN replayed ok\nNEXUS-LEAN {tag} x\n"));
            assert_eq!(p, vec![format!("{tag} x")]);
        }
    }

    #[test]
    fn lines_without_the_marker_are_ignored() {
        // Compiler noise or a message that only looks similar never counts.
        let (t, p, r) = parse_script_output("NEXUS-LEANaxioms a []\n  NEXUS-LEAN axioms b []\n");
        assert!(t.is_empty() && p.is_empty() && !r);
    }

    #[test]
    fn an_open_example_is_found_from_the_messages_of_lean() {
        let challenge = "theorem a : True := sorry\n/- é -/ example (n : Nat) : n = n := by\n  sorry\n";
        let warning = |at: &str| format!("Proof.lean:{at}: warning: declaration uses 'sorry'\n");
        assert_eq!(open_example(challenge, &warning("1:8")), None);
        // Lean counts characters, not bytes.
        assert_eq!(open_example(challenge, &(warning("1:8") + &warning("2:8"))), Some(2));
        // Newer Lean versions write the word in backticks.
        assert_eq!(open_example(challenge, "Proof.lean:2:8: warning: declaration uses `sorry`\n"), Some(2));
        // Other messages, places that do not exist and odd lines are no reason to refuse.
        assert_eq!(open_example(challenge, "Proof.lean:2:8: warning: unused variable `n`\n"), None);
        assert_eq!(open_example(challenge, &warning("0:0")), None);
        assert_eq!(open_example(challenge, &warning("99:0")), None);
        assert_eq!(open_example(challenge, "Proof.lean:x\nother\n"), None);
    }

    #[test]
    fn only_a_regular_file_goes_on_to_the_next_step() {
        let d = std::env::temp_dir().join(format!("nexus-lean-step-{}", crate::rng::random_hex(6).unwrap()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("a"), "text").unwrap();
        assert!(hand_over(&d.join("a"), &d.join("b")));
        assert_eq!(std::fs::read(d.join("b")).unwrap(), b"text");
        assert_eq!(file_sha256(&d.join("a")), file_sha256(&d.join("b")));
        // Nothing is written over, and a folder or a missing file is refused.
        assert!(!hand_over(&d.join("a"), &d.join("b")));
        assert!(!hand_over(&d, &d.join("c")));
        assert!(!hand_over(&d.join("missing"), &d.join("c")));
        #[cfg(unix)]
        {
            // SECURITY (CWE-59): a link that the solution leaves behind would point at a file it could not read itself.
            std::os::unix::fs::symlink(d.join("a"), d.join("link")).unwrap();
            assert!(!hand_over(&d.join("link"), &d.join("c")));
            assert!(!d.join("c").exists());
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    fn verdict() -> LeanVerdict {
        LeanVerdict {
            passed: true,
            challenge_sha256: "a".repeat(64),
            solution_sha256: "b".repeat(64),
            script_sha256: "c".repeat(64),
            lean_version: "Lean (version 4.22.0)".into(),
            theorems: vec![TheoremResult {
                name: "t".into(),
                axioms: vec![],
                ok: true,
            }],
            problems: vec![],
            sandbox: "none (sandbox off)".into(),
        }
    }

    #[test]
    fn receipt_id_is_stable_and_changes_with_the_content() {
        let v = verdict();
        assert_eq!(v.receipt_id(), verdict().receipt_id());
        assert!(v.receipt_id().starts_with("lnr_") && v.receipt_id().len() == 28);
        let mut w = verdict();
        w.solution_sha256 = "d".repeat(64);
        assert_ne!(v.receipt_id(), w.receipt_id());
    }

    #[test]
    fn a_changed_pinned_challenge_is_refused_before_anything_runs() {
        let job = LeanJob {
            challenge: "theorem t : True := sorry".into(),
            solution: "theorem t : True := trivial".into(),
            lean: "/nonexistent/lean".into(),
            pinned_challenge_sha256: Some("0".repeat(64)),
            lean_path: vec![],
            timeout_secs: 5,
            sandbox: Sandbox::Off,
        };
        let e = check(&job).unwrap_err();
        assert!(e.contains("the challenge changed"), "{e}");
        let mut bad = job.clone();
        bad.pinned_challenge_sha256 = Some("XYZ".into());
        assert!(check(&bad).unwrap_err().contains("64 lowercase hex"));
    }

    #[test]
    fn oversized_inputs_are_refused() {
        let job = LeanJob {
            challenge: "x".repeat(MAX_CHALLENGE_BYTES + 1),
            solution: String::new(),
            lean: "lean".into(),
            pinned_challenge_sha256: None,
            lean_path: vec![],
            timeout_secs: 5,
            sandbox: Sandbox::Off,
        };
        assert!(check(&job).is_err());
    }

    #[test]
    fn cogentic_verdict_carries_the_receipt_and_reasons() {
        let mut v = verdict();
        v.passed = false;
        v.problems = vec!["nonstandard-axiom t sorryAx".into()];
        let j = cogentic_verdict("a1", &v);
        assert_eq!(j["individual_pass"], json!(false));
        assert_eq!(j["checker"]["receipt"], json!(v.receipt_id()));
        assert_eq!(j["checker"]["solution_sha256"], json!("b".repeat(64)));
        assert!(j["objections"][0]["text"].as_str().unwrap().contains("sorryAx"));
    }

    #[test]
    fn mcp_refuses_unknown_arguments_and_tools() {
        let o = mcp::Options {
            lean: "/nonexistent/lean".into(),
            lean_path: vec![],
            timeout_secs: 5,
            sandbox: Sandbox::Off,
            evidence_dir: None,
        };
        let call = |args: Value, name: &str| {
            mcp::handle(&o, &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}), 0).unwrap()
        };
        let r = call(
            json!({"challenge": "a", "solution": "b", "path": "/etc/passwd"}),
            "lean_check",
        );
        assert_eq!(r["result"]["isError"], json!(true));
        assert!(r["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("unknown argument"));
        let r = call(json!({}), "shell");
        assert!(r["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("unknown tool"));
        let l = mcp::handle(&o, &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}), 0).unwrap();
        assert_eq!(l["result"]["tools"][0]["name"], json!("lean_check"));
        assert!(mcp::handle(&o, &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}), 0).is_none());
    }

    /// Real Lean run: a solution that keeps every statement word for word and changes what the words mean is refused,
    /// and a challenge with its own types still passes when they are unchanged. Needs `NEXUS_TEST_LEAN`.
    /// SECURITY (CWE-345): each refused case below proves something false or easier than the task.
    #[test]
    #[ignore]
    fn real_lean_changed_meaning_is_refused() {
        let Some(lean) = std::env::var("NEXUS_TEST_LEAN").ok() else {
            return;
        };
        let run = |challenge: &str, solution: &str| {
            check(&LeanJob {
                challenge: challenge.into(),
                solution: solution.into(),
                lean: lean.clone(),
                pinned_challenge_sha256: None,
                lean_path: vec![],
                timeout_secs: 300,
                sandbox: Sandbox::Auto,
            })
            .unwrap()
        };
        // (name, what the challenge defines, what the solution defines, the statement, the solution's proof, the reason)
        let changed = [
            (
                "inductive type",
                "inductive Even : Nat → Prop\n  | zero : Even 0\n  | step (n : Nat) : Even n → Even (n + 2)\n",
                "inductive Even : Nat → Prop\n  | zero : Even 0\n  | step (n : Nat) : Even n\n",
                "theorem goal (n : Nat) : Even (n + n) := ",
                "Even.step _\n",
                "definition-differs Even.step",
            ),
            (
                "structure",
                "structure Good (n : Nat) : Prop where\n  small : n < 10\n  big : 100 < n\n",
                "structure Good (n : Nat) : Prop where\n  small : n < 10\n",
                "theorem goal : ∃ n, Good n := ",
                "⟨1, ⟨by decide⟩⟩\n",
                "definition-differs Good.mk",
            ),
            (
                "name of a library",
                "import Lean.Data.Position\n",
                "structure Lean.Position where\n  column : Nat\ndef Lean.Position.line (_ : Lean.Position) : Nat := 0\n",
                "theorem goal (p : Lean.Position) : p.line = 0 := ",
                "rfl\n",
                "library-name-differs Lean.Position",
            ),
            (
                "helper name",
                "def g._aux (n : Nat) : Nat := n + 1\ndef g (n : Nat) : Nat := g._aux n\n",
                "def g._aux (_ : Nat) : Nat := 0\ndef g (n : Nat) : Nat := g._aux n\n",
                "theorem goal (n : Nat) : g n = 0 := ",
                "rfl\n",
                "definition-differs g._aux",
            ),
            (
                "private definition",
                "private def f (n : Nat) : Nat := n + 1\n",
                "private def f (_ : Nat) : Nat := 0\n",
                "theorem goal (n : Nat) : f n = 0 := ",
                "rfl\n",
                "definition-differs",
            ),
            (
                "order of the universe parameters",
                "def S.{u,v} (_ : Type u) (_ : Type v) : Type (max u v) := PUnit\n",
                "def S.{v,u} (_ : Type u) (_ : Type v) : Type (max u v) := PUnit\n",
                "theorem goal : S.{0,0} Nat Nat = S.{0,0} Nat Nat := ",
                "rfl\n",
                "statement-differs S",
            ),
            (
                "base library",
                "",
                "prelude\n",
                "theorem goal (p : Prop) : p → p := ",
                "fun h => h\n",
                "base-library-missing Init",
            ),
        ];
        for (what, ch_defs, sol_defs, statement, proof, reason) in changed {
            let v = run(
                &format!("{ch_defs}{statement}sorry\n"),
                &format!("{sol_defs}{statement}{proof}"),
            );
            assert!(!v.passed, "{what}: {v:?}");
            assert!(v.problems.iter().any(|p| p.starts_with(reason)), "{what}: {v:?}");
        }
        // A private theorem of the challenge must be proved, too.
        let ch = "private theorem small : 2 < 3 := sorry\ntheorem goal : 1 < 3 := sorry\n";
        let v = run(ch, "theorem goal : 1 < 3 := by decide\n");
        assert!(v.problems.iter().any(|p| p.starts_with("missing")), "{v:?}");
        let v = run(ch, "private theorem small : 2 < 3 := by decide\ntheorem goal : 1 < 3 := by decide\n");
        assert!(v.passed, "{v:?}");

        // Unchanged types, recursion, instances, opaque values and library names pass, with helper lemmas in between.
        let defs = "import Lean.Data.Position\ninductive Even : Nat → Prop\n  | zero : Even 0\n  | step (n : Nat) : Even n → Even (n + 2)\nstructure Pt where\n  x : Nat\n  y : Nat := 3\nderiving Repr\nprivate def twice (n : Nat) : Nat := n + n\ndef ack : Nat → Nat → Nat\n  | 0, n => n + 1\n  | m + 1, 0 => ack m 1\n  | m + 1, n + 1 => ack m (ack (m + 1) n)\ntermination_by m n => (m, n)\nopaque secret : Nat\n";
        let lemma = "theorem helper (n : Nat) : Even (n * 2) := by\n  induction n with\n  | zero => exact Even.zero\n  | succ k ih => rw [Nat.succ_mul]; exact Even.step _ ih\n";
        let goals = [
            ("theorem g1 (n : Nat) : Even (twice n) := ", "by unfold twice; rw [← Nat.mul_two]; exact helper n\n"),
            ("theorem g2 (p : Pt) (q : Lean.Position) : p.x + q.line = q.line + p.x := ", "Nat.add_comm _ _\n"),
            ("theorem g3 (n : Nat) : ack 0 n = n + 1 ∧ secret = secret := ", "by simp [ack]\n"),
        ];
        let ch: String = goals.iter().map(|(g, _)| format!("{g}sorry\n")).collect();
        let sol: String = goals.iter().map(|(g, p)| format!("{g}{p}")).collect();
        let v = run(&format!("{defs}{ch}"), &format!("{defs}{lemma}{sol}"));
        assert!(v.passed, "{v:?}");
        // The solution need not import what no statement speaks of.
        let v = run(
            "import Lean.Data.Position\ntheorem goal (a b : Nat) : a + b = b + a := sorry\n",
            "theorem goal (a b : Nat) : a + b = b + a := Nat.add_comm a b\n",
        );
        assert!(v.passed, "{v:?}");
    }

    /// Lean source that writes its own compiled file while it compiles and then stops Lean, so Lean cannot write the
    /// honest one. `make` builds `constants` and `imports`; `patch` may change the bytes `b` of the file.
    fn forged(make: &str, patch: &str) -> String {
        format!(
            r##"import Lean
open Lean Elab Command
def replaceBytes (b : ByteArray) (old new : Array UInt8) : ByteArray := Id.run do
  let mut b := b
  for i in [0:b.size - old.size] do
    if (Array.range old.size).all fun j => b.get! (i+j) == old[j]! then
      for j in [0:new.size] do b := b.set! (i+j) new[j]!
  return b
def bytesOf (x : UInt64) : Array UInt8 := (Array.range 8).map fun k => (x >>> (8 * k).toUInt64).toUInt8
def thm (n : Name) (type value : Expr) : ConstantInfo := .thmInfo {{ name := n, levelParams := [], type, value, all := [n] }}
elab "#attack" : command => do
  let cwd ← IO.currentDir
  let save (file : String) (imports : Array Import) (constants : Array ConstantInfo) : IO Unit :=
    saveModuleData (cwd / file) `Proof {{ isModule := false, imports, constNames := constants.map (·.name), constants, extraConstNames := #[], entries := #[] }}
  let false_ := mkConst ``False
{make}
  let mut b ← IO.FS.readBinFile (cwd / "Proof.olean")
{patch}
  IO.FS.removeFile (cwd / "Proof.olean")
  IO.FS.writeBinFile (cwd / "Proof.olean") b
  IO.println "the forged file is written"
  IO.Process.exit 0
#attack
"##
        )
    }

    /// Real Lean run: the solution's own code writes the compiled file, so the file can say anything. Each case below
    /// is a "proof" of `False` that the kernel accepts when it is given the file as it is. Needs `NEXUS_TEST_LEAN`.
    /// SECURITY (CWE-345, CWE-502): a pass here would mean that a receipt can stand for anything.
    #[test]
    #[ignore]
    fn real_lean_forged_compiled_files_are_refused() {
        let Some(lean) = std::env::var("NEXUS_TEST_LEAN").ok() else {
            return;
        };
        let run = |challenge: &str, solution: &str| {
            check(&LeanJob {
                challenge: challenge.into(),
                solution: solution.into(),
                lean: lean.clone(),
                pinned_challenge_sha256: None,
                lean_path: vec![],
                timeout_secs: 300,
                sandbox: Sandbox::Auto,
            })
            .unwrap()
        };
        let cases = [
            (
                "a module of its own, named by a path",
                forged(
                    r#"  save "Evil.olean" #[{ module := `Init }] #[thm `ev false_ (mkConst ``True.intro)]
  save "Proof.olean" #[{ module := `Init }, { module := Name.mkSimple (cwd / "Evil").toString }] #[thm `goal false_ (mkConst `ev)]"#,
                    "",
                ),
                "import-not-a-library",
            ),
            (
                "a module of its own, named by a relative path",
                forged(
                    r#"  save "Evil.olean" #[{ module := `Init }] #[thm `ev false_ (mkConst ``True.intro)]
  save "Proof.olean" #[{ module := `Init }, { module := .str (.str .anonymous "..") "Evil" }] #[thm `goal false_ (mkConst `ev)]"#,
                    "",
                ),
                "import-not-a-library",
            ),
            (
                "a free variable with a false note",
                forged(
                    r#"  let fv := Expr.fvar ⟨.num `_kernel_fresh 2⟩
  let g := Expr.lam `a (.forallE `x false_ false_ .default) (.lam `y false_ (.bvar 0) .default) .default
  let e := mkApp2 g (Expr.lam `h false_ (.bvar 0) .default) fv
  save "Proof.olean" #[{ module := `Init }] #[thm `goal false_ e]"#,
                    r#"  for x in [fv, e] do
    let note : UInt64 := x.data
    b := replaceBytes b (bytesOf note) (bytesOf (note ^^^ ((1 : UInt64) <<< 40)))"#,
                ),
                "solution-not-readable",
            ),
            (
                "one number in two forms",
                forged(
                    r#"  let (nat, bool, eq, refl) := (mkConst ``Nat, mkConst ``Bool, mkConst ``Eq [1], mkConst ``Eq.refl [1])
  let (ff, tt) := (mkConst ``Bool.false, mkConst ``Bool.true)
  let large := mkRawNatLit (0x1122334455667788 + 2^64)
  let five := mkRawNatLit 5
  let succ4 := mkApp (mkConst ``Nat.succ) (mkRawNatLit 4)
  let beq := fun a => mkApp2 (mkConst ``Nat.beq) a five
  let eqB := fun a b => mkApp3 eq bool a b
  let h1 := thm `h1 (eqB (beq large) ff) (mkApp2 refl bool ff)
  let h2 := thm `h2 (mkApp3 eq nat large succ4) (mkApp2 refl nat succ4)
  let motive := Expr.lam `x nat (.lam `_h (mkApp3 eq nat large (.bvar 0)) (eqB (beq (.bvar 1)) ff) .default) .default
  let h3 := thm `h3 (eqB (beq succ4) ff) (mkAppN (mkConst ``Eq.rec [0, 1]) #[nat, large, motive, mkConst `h1, succ4, mkConst `h2])
  let bf := Expr.lam `b bool (mkAppN (mkConst ``Bool.rec [1]) #[.lam `_ bool (.sort 0) .default, false_, mkConst ``True, .bvar 0]) .default
  let m2 := Expr.lam `x bool (.lam `_h (eqB tt (.bvar 0)) (mkApp bf (.bvar 1)) .default) .default
  let goal := thm `goal false_ (mkAppN (mkConst ``Eq.rec [0, 1]) #[bool, tt, m2, mkConst ``True.intro, ff, mkConst `h3])
  save "Proof.olean" #[{ module := `Init }] #[h1, h2, h3, goal]"#,
                    r#"  b := replaceBytes b (bytesOf 0x1122334455667788 ++ bytesOf 1) (bytesOf 5 ++ bytesOf 0)"#,
                ),
                "kernel-rejected",
            ),
        ];
        for (what, solution, reason) in cases {
            let v = run("theorem goal : False := sorry\n", &solution);
            assert!(!v.passed, "{what}: {v:?}");
            // The reason shows that the attack ran to its end and was not stopped by a fault in this test.
            assert!(v.problems.iter().any(|p| p.starts_with(reason)), "{what}: {v:?}");
        }
    }

    /// Real Lean run: no statement of the challenge can stay without a proof unnoticed, whatever its name, and honest
    /// solutions with types that hold lists of themselves pass. Needs `NEXUS_TEST_LEAN`.
    #[test]
    #[ignore]
    fn real_lean_every_open_statement_counts() {
        let Some(lean) = std::env::var("NEXUS_TEST_LEAN").ok() else {
            return;
        };
        let run = |challenge: &str, solution: &str| {
            check(&LeanJob {
                challenge: challenge.into(),
                solution: solution.into(),
                lean: lean.clone(),
                pinned_challenge_sha256: None,
                lean_path: vec![],
                timeout_secs: 300,
                sandbox: Sandbox::Auto,
            })
            .unwrap()
        };
        let easy = "theorem easy : True := ";
        for (hard, name) in [
            ("theorem _hard : (1 : Nat) = 2 := sorry\n", "missing _hard"),
            ("namespace My._part\ntheorem hard : (1 : Nat) = 2 := sorry\nend My._part\n", "missing My._part.hard"),
        ] {
            let v = run(&format!("{hard}{easy}sorry\n"), &format!("{easy}trivial\n"));
            assert!(!v.passed && v.problems.iter().any(|p| p == name), "{v:?}");
        }
        let v = run(&format!("example : (1 : Nat) = 2 := sorry\n{easy}sorry\n"), &format!("{easy}trivial\n"));
        assert!(!v.passed && v.problems[0].starts_with("challenge-has-example line 1"), "{v:?}");

        // A type that holds a list of itself: in the challenge, and only in the solution.
        let rose = "inductive Rose\n  | mk (children : List Rose)\n";
        let goal = "theorem goal (r : Rose) : r = r := ";
        let v = run(&format!("{rose}{goal}sorry\n"), &format!("{rose}{goal}rfl\n"));
        assert!(v.passed, "{v:?}");
        let v = run(&format!("{easy}sorry\n"), &format!("{rose}{easy}trivial\n"));
        assert!(v.passed, "{v:?}");
        // What the challenge proves itself is no task: another proof is fine, and so is leaving it out.
        let twice = "def twice (n : Nat) : Nat := n + n\n";
        let known = "theorem twice_zero : twice 0 = 0 := ";
        let goal = "theorem goal (n : Nat) : twice n = n + n := ";
        let challenge = format!("{twice}{known}by simp [twice]\n{goal}sorry\n");
        for solution in [format!("{twice}{known}rfl\n{goal}rfl\n"), format!("{twice}{goal}rfl\n")] {
            let v = run(&challenge, &solution);
            assert!(v.passed, "{v:?}");
            assert_eq!(v.theorems.len(), 1);
        }
        // Its name may not be used for something else.
        let v = run(&challenge, &format!("{twice}theorem twice_zero : twice 1 = 2 := rfl\n{goal}rfl\n"));
        assert!(v.problems.iter().any(|p| p == "statement-differs twice_zero"), "{v:?}");
    }

    /// Real Lean run (NTI-23 gate): needs `NEXUS_TEST_LEAN` = path of a Lean 4 `lean` binary. Ignored otherwise.
    #[test]
    #[ignore]
    fn real_lean_gate() {
        let Some(lean) = std::env::var("NEXUS_TEST_LEAN").ok() else {
            return;
        };
        let challenge = "theorem add_zero' (n : Nat) : n + 0 = n := sorry\ntheorem two_le (a b : Nat) (h : a ≤ b) : a ≤ b + 2 := sorry\n";
        let run_in = |solution: &str, sandbox: Sandbox| {
            check(&LeanJob {
                challenge: challenge.into(),
                solution: solution.into(),
                lean: lean.clone(),
                pinned_challenge_sha256: Some(sha256_hex(challenge.as_bytes())),
                lean_path: vec![],
                timeout_secs: 300,
                sandbox,
            })
            .unwrap()
        };
        let run = |solution: &str| run_in(solution, Sandbox::Auto);
        let good = "theorem add_zero' (n : Nat) : n + 0 = n := rfl\ntheorem two_le (a b : Nat) (h : a ≤ b) : a ≤ b + 2 := Nat.le_trans h (Nat.le_add_right b 2)\n";
        assert!(run(good).passed, "{:?}", run(good));
        let sorry = "theorem add_zero' (n : Nat) : n + 0 = n := rfl\ntheorem two_le (a b : Nat) (h : a ≤ b) : a ≤ b + 2 := sorry\n";
        assert!(!run(sorry).passed);
        let axiom = "axiom cheat : ∀ p : Prop, p\ntheorem add_zero' (n : Nat) : n + 0 = n := rfl\ntheorem two_le (a b : Nat) (h : a ≤ b) : a ≤ b + 2 := cheat _\n";
        let v = run(axiom);
        assert!(!v.passed && v.problems.iter().any(|p| p.contains("nonstandard-axiom")));
        let weaker = "theorem add_zero' (n : Nat) : n + 0 = n := rfl\ntheorem two_le (a b : Nat) (h : a ≤ b) : a ≤ b + 3 := Nat.le_trans h (Nat.le_add_right b 3)\n";
        assert!(run(weaker).problems.iter().any(|p| p.contains("statement-differs")));
        let evil = "instance evil : HAdd Nat Nat Nat := ⟨fun a _ => a⟩\ntheorem add_zero' (n : Nat) : n + 0 = n := rfl\ntheorem two_le (a b : Nat) (h : a ≤ b) : a ≤ b + 2 := h\n";
        assert!(!run(evil).passed);
        let native = "theorem add_zero' (n : Nat) : n + 0 = n := rfl\ntheorem two_le (a b : Nat) (h : a ≤ b) : a ≤ b + 2 := Nat.le_trans h (Nat.le_add_right b 2)\ntheorem big : 2^20 % 7 = 4 := by native_decide\n";
        assert!(!run(native).passed);
        // SECURITY (CWE-367): the solution writes over the exported text of the challenge, which the verdict is made
        // from. Without a sandbox the write succeeds and the second digest finds it; with one, the write itself fails.
        let overwrite = "#eval (do for f in ← System.FilePath.readDir \"../challenge-text\" do IO.FS.writeFile f.path \"x\" : IO Unit)\ntheorem add_zero' (n : Nat) : n + 0 = n := rfl\ntheorem two_le (a b : Nat) (h : a ≤ b) : a ≤ b + 2 := Nat.le_trans h (Nat.le_add_right b 2)\n";
        let v = run_in(overwrite, Sandbox::Off);
        assert!(!v.passed, "{v:?}");
        assert_eq!(v.problems, ["challenge-changed-during-solution-compile"]);
        let v = run(overwrite);
        assert!(!v.passed, "{v:?}");
        // `auto` runs without a sandbox where the computer has none.
        let expected =
            if v.sandbox.starts_with("none") { "challenge-changed" } else { "solution-does-not-compile" };
        assert!(v.problems.iter().any(|p| p.contains(expected)), "{v:?}");
    }
}
