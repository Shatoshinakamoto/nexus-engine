//! File: claude-rust/core/src/challenge.rs
//!
//! Purpose: NTI-52 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): `nexus --challenge FILE`. The person's
//! challenge is a small JSON file that names several independent checkers (tests, a type checker, a linter, a second
//! model as reviewer ...) and the files that must stay frozen (the spec, the hidden tests). It is the "trusted
//! statement" of the Lean method (plan item 03): the model's work is the untrusted "proof", and the run counts as
//! done only when EVERY checker passes against an UNCHANGED challenge. Each checker's verdict is recorded.
//!
//! Challenge file format (JSON, at most 64 KiB):
//! ```json
//! {"version": 1,
//!  "frozen": ["tests/test_add.py", "SPEC.md"],
//!  "checkers": [{"name": "tests", "argv": ["python3", "-m", "pytest", "-q"]},
//!               {"name": "types", "argv": ["mypy", "src"]}]}
//! ```
//!
//! Inputs and trust boundaries: the challenge file comes from the person (it can be pinned with
//! `--challenge-sha256`, so an edited challenge is refused before the run starts); everything the model writes is
//! untrusted. Checkers are run as argument vectors (no shell) in the same sandbox as the agent's commands.
//!
//! Security controls:
//! - CWE-494 / CWE-353 / NIST SI-7: SHA-256 of the challenge file and of every frozen file at the start; on every
//!   DONE they are hashed again and any change ends the run as refused (the model also cannot EDIT them: they are
//!   protected like the `--check` files).
//! - Independent checkers: all of them run on every DONE (no short-circuit), so each verdict is recorded; one
//!   failing checker fails the DONE.
//! - Blind review (sycophancy rule, plan item 07): checkers get a cleared environment (no NEXUS_* variables, no
//!   API keys, no model or endpoint name; work_loop::run_command), and a checker whose command line names the
//!   model is refused at load time, so a checker never learns which model or person wrote the work.
//! - CWE-22: frozen paths must be safe relative paths to existing regular files inside the project folder.
//! - CWE-400: caps on file sizes, checker count (8), argv length (64), frozen files (256), output tails.
//!
//! Dependencies: serde_json, sha2 (already in this crate); crate::work_loop (safe paths, bounded runner),
//! crate::agent_cli (jail).

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::agent_cli::{jail, Sandbox};
use crate::work_loop::{run_command, safe_rel_path, CheckSpec};

/// Largest challenge file.
pub const MAX_CHALLENGE_BYTES: usize = 64 * 1024;
/// Largest frozen file hashed.
pub const MAX_FROZEN_BYTES: u64 = 256 << 20;
/// Most checkers in one challenge.
pub const MAX_CHECKERS: usize = 8;
/// Most frozen files.
pub const MAX_FROZEN: usize = 256;
/// Output tail kept per checker verdict.
pub const MAX_VERDICT_TAIL: usize = 2048;

/// One independent checker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checker {
    pub name: String,
    pub argv: Vec<String>,
}

/// A loaded, hashed challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    /// Where the challenge file is (absolute).
    pub path: PathBuf,
    /// SHA-256 of the challenge file bytes.
    pub sha256: String,
    pub checkers: Vec<Checker>,
    /// (relative path, SHA-256) of each frozen file, in the challenge's order.
    pub frozen: Vec<(String, String)>,
    /// The challenge file's own relative path when it lies inside the project folder (then it is protected too).
    pub inside_rel: Option<String>,
}

/// One checker's verdict on one DONE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub name: String,
    pub passed: bool,
    pub exit: Option<i32>,
    /// Last lines of its output (control characters removed by the runner).
    pub tail: String,
    /// What it really ran in, in the words of [`jail`] ("bubblewrap", "none (no sandbox found)", …), or "not started".
    /// A checker runs code the model may have changed, so a verdict says whether anything confined it (CWE-693).
    pub sandbox: String,
}

impl Verdict {
    /// The verdict of a checker that could not be started: it counts as failed (fail closed).
    fn not_started(name: &str, why: &str) -> Self {
        Verdict {
            name: name.to_string(),
            passed: false,
            exit: None,
            tail: format!("could not start: {why}"),
            sandbox: "not started".into(),
        }
    }
}

fn sha256_file(p: &Path) -> Result<String, String> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(p).map_err(|_| "a frozen file is missing".to_string())?;
    // SECURITY: regular files only (a link could point anywhere, CWE-59).
    if !meta.is_file() {
        return Err("a frozen path is not a regular file".into());
    }
    if meta.len() > MAX_FROZEN_BYTES {
        return Err("a frozen file is larger than 256 MiB".into());
    }
    let mut f = std::fs::File::open(p).map_err(|_| "a frozen file could not be read".to_string())?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|_| "a frozen file could not be read".to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(crate::rng::hex(&h.finalize()))
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl Challenge {
    /// Reads, checks and hashes a challenge. `root` must be the canonical project folder. `pin`: the SHA-256 the
    /// person expects (refused when different). `model`: the model name of this run (a checker may not name it).
    pub fn load(path: &Path, root: &Path, pin: Option<&str>, model: &str) -> Result<Challenge, String> {
        let path = path
            .canonicalize()
            .map_err(|_| "the challenge file does not exist".to_string())?;
        let bytes = match crate::fsutil::read_bytes_capped(&path, MAX_CHALLENGE_BYTES) {
            Ok(Some(b)) => b,
            Ok(None) => return Err("the challenge file does not exist".into()),
            Err(_) => {
                return Err("the challenge file could not be read (larger than 64 KiB, a link, or unreadable)".into())
            }
        };
        let sha256 = crate::rng::hex(&Sha256::digest(&bytes));
        // SECURITY: a pinned challenge that changed is refused before anything runs (CWE-494).
        if let Some(p) = pin {
            if !(p.len() == 64 && p.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))) {
                return Err("--challenge-sha256 needs 64 lowercase hex characters".into());
            }
            if p != sha256 {
                return Err(format!(
                    "the challenge changed: it hashes to {sha256}, not the pinned {p}"
                ));
            }
        }
        let v: Value =
            serde_json::from_slice(&bytes).map_err(|_| "the challenge file is not valid JSON".to_string())?;
        let obj = v.as_object().ok_or("the challenge must be a JSON object")?;
        if obj
            .keys()
            .any(|k| !["version", "frozen", "checkers", "note"].contains(&k.as_str()))
        {
            return Err("the challenge has an unknown key (allowed: version, frozen, checkers, note)".into());
        }
        if obj.get("version").and_then(Value::as_u64) != Some(1) {
            return Err("the challenge needs \"version\": 1".into());
        }
        let raw = obj
            .get("checkers")
            .and_then(Value::as_array)
            .ok_or("the challenge needs a \"checkers\" list")?;
        if raw.is_empty() || raw.len() > MAX_CHECKERS {
            return Err(format!("the challenge needs 1..{MAX_CHECKERS} checkers"));
        }
        let model_l = model.trim().to_lowercase();
        let mut checkers: Vec<Checker> = Vec::new();
        for c in raw {
            let name = c.get("name").and_then(Value::as_str).unwrap_or("");
            if !is_name(name) {
                return Err("each checker needs a \"name\" (letters, digits, - _ ., at most 32)".into());
            }
            if checkers.iter().any(|x| x.name == name) {
                return Err(format!("two checkers are named {name}"));
            }
            let argv: Vec<String> = match c.get("argv").and_then(Value::as_array) {
                Some(a)
                    if !a.is_empty()
                        && a.len() <= 64
                        && a.iter()
                            .all(|x| x.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 4096)) =>
                {
                    a.iter().filter_map(Value::as_str).map(str::to_string).collect()
                }
                _ => {
                    return Err(format!(
                        "checker {name} needs \"argv\": a list of 1..64 non-empty strings"
                    ))
                }
            };
            // SECURITY (blind review): a checker must not be told which model wrote the work.
            if model_l.len() >= 3 && argv.iter().any(|a| a.to_lowercase().contains(&model_l)) {
                return Err(format!(
                    "checker {name} names this run's model; checkers must not know who wrote the work"
                ));
            }
            checkers.push(Checker {
                name: name.to_string(),
                argv,
            });
        }
        let mut frozen = Vec::new();
        if let Some(f) = obj.get("frozen") {
            let list = f.as_array().ok_or("\"frozen\" must be a list of relative file paths")?;
            if list.len() > MAX_FROZEN {
                return Err(format!("at most {MAX_FROZEN} frozen files"));
            }
            for p in list {
                let rel = p
                    .as_str()
                    .and_then(safe_rel_path)
                    .ok_or("a frozen path is not a safe relative path inside the project folder")?;
                let full = root.join(&rel);
                let h = sha256_file(&full)?;
                if !frozen.iter().any(|(r, _): &(String, String)| *r == rel) {
                    frozen.push((rel, h));
                }
            }
        }
        let inside_rel = path
            .strip_prefix(root)
            .ok()
            .map(|r| r.to_string_lossy().replace('\\', "/"));
        Ok(Challenge {
            path,
            sha256,
            checkers,
            frozen,
            inside_rel,
        })
    }

    /// Relative paths the model may not change (frozen files, and the challenge itself when it is in the folder).
    pub fn protected(&self) -> Vec<String> {
        let mut v: Vec<String> = self.frozen.iter().map(|(r, _)| r.clone()).collect();
        if let Some(r) = &self.inside_rel {
            v.push(r.clone());
        }
        v
    }

    /// Hashes the challenge and the frozen files again. Err names what changed (paths only, no contents).
    pub fn verify_unchanged(&self, root: &Path) -> Result<(), String> {
        let now = match crate::fsutil::read_bytes_capped(&self.path, MAX_CHALLENGE_BYTES) {
            Ok(Some(b)) => crate::rng::hex(&Sha256::digest(&b)),
            _ => String::new(),
        };
        if now != self.sha256 {
            return Err("the challenge file changed during the run".into());
        }
        for (rel, h) in &self.frozen {
            if sha256_file(&root.join(rel)).ok().as_deref() != Some(h.as_str()) {
                return Err(format!("the frozen file {rel} changed during the run"));
            }
        }
        Ok(())
    }

    /// Runs every checker (all of them, in order) and returns each verdict. They run in this computer's sandbox where
    /// there is one; with [`Sandbox::Auto`] and none they run with the person's rights, and with [`Sandbox::On`] they
    /// do not start. Each verdict names which of these it was.
    pub fn run_all(&self, root: &Path, sandbox: Sandbox, allow_net: bool, timeout_secs: u64) -> Vec<Verdict> {
        self.checkers
            .iter()
            .map(|c| {
                #[cfg(windows)]
                let argv: Vec<String> = {
                    let path_var = std::env::var("PATH").unwrap_or_default();
                    match crate::win_sandbox::plan::resolve(&c.argv, &path_var, &|p| Path::new(p).is_file()) {
                        Ok(prog) => std::iter::once(prog.exe).chain(prog.args.into_iter().skip(1)).collect(),
                        Err(e) => return Verdict::not_started(&c.name, &e),
                    }
                };
                #[cfg(not(windows))]
                let argv = c.argv.clone();
                let (argv, job, label) = match jail(&argv, root, sandbox, allow_net) {
                    Ok(jailed) => jailed,
                    Err(e) => return Verdict::not_started(&c.name, &e),
                };
                let spec = CheckSpec {
                    id: String::new(),
                    argv,
                    workdir: String::new(),
                    timeout_secs,
                };
                match run_command(root, &spec, job) {
                    Ok((passed, exit, tail)) => {
                        let tail: String = tail
                            .chars()
                            .rev()
                            .take(MAX_VERDICT_TAIL)
                            .collect::<Vec<_>>()
                            .into_iter()
                            .rev()
                            .collect();
                        Verdict {
                            name: c.name.clone(),
                            passed,
                            exit,
                            tail,
                            sandbox: label.to_string(),
                        }
                    }
                    Err(e) => Verdict::not_started(&c.name, &e),
                }
            })
            .collect()
    }

    /// The record kept in the run report: the challenge hash, frozen file count and the last verdicts.
    pub fn report(&self, rounds: usize, last: &[Verdict], tampered: Option<&str>) -> Value {
        json!({
            "sha256": self.sha256,
            "frozenFiles": self.frozen.len(),
            "checkers": self.checkers.iter().map(|c| c.name.clone()).collect::<Vec<_>>(),
            "rounds": rounds,
            "tampered": tampered,
            "lastVerdicts": last.iter().map(|v| json!({"name": v.name, "passed": v.passed, "exit": v.exit, "sandbox": v.sandbox})).collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::test_os;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-challenge-{}", crate::rng::random_hex(8).unwrap()));
        std::fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    }

    fn write(root: &Path, rel: &str, body: &str) {
        std::fs::write(root.join(rel), body).unwrap();
    }

    /// A challenge with one checker that passes and one that ends with exit code 3, on every system.
    fn ok_challenge() -> String {
        let b = test_os::shell("exit 3", "exit 3");
        let checkers = json!([{"name": "a", "argv": test_os::passing()}, {"name": "b", "argv": b}]);
        json!({"version": 1, "frozen": ["spec.md"], "checkers": checkers}).to_string()
    }

    #[test]
    fn loads_hashes_and_protects() {
        let r = tmp();
        write(&r, "spec.md", "the spec");
        write(&r, "challenge.json", &ok_challenge());
        let c = Challenge::load(&r.join("challenge.json"), &r, None, "qwen2.5-coder").unwrap();
        assert_eq!(c.checkers.len(), 2);
        assert_eq!(c.frozen.len(), 1);
        assert_eq!(c.protected(), vec!["spec.md".to_string(), "challenge.json".to_string()]);
        assert!(c.verify_unchanged(&r).is_ok());
    }

    #[test]
    fn a_pinned_challenge_that_changed_is_refused() {
        let r = tmp();
        write(&r, "spec.md", "the spec");
        write(&r, "challenge.json", &ok_challenge());
        let good = crate::rng::hex(&Sha256::digest(ok_challenge().as_bytes()));
        assert!(Challenge::load(&r.join("challenge.json"), &r, Some(&good), "m").is_ok());
        write(&r, "challenge.json", &ok_challenge().replace("exit 3", "exit 0"));
        let e = Challenge::load(&r.join("challenge.json"), &r, Some(&good), "m").unwrap_err();
        assert!(e.contains("the challenge changed"), "{e}");
    }

    #[test]
    fn tampering_during_the_run_is_detected() {
        let r = tmp();
        write(&r, "spec.md", "the spec");
        write(&r, "challenge.json", &ok_challenge());
        let c = Challenge::load(&r.join("challenge.json"), &r, None, "m").unwrap();
        write(&r, "spec.md", "the spec, but easier");
        assert!(c.verify_unchanged(&r).unwrap_err().contains("spec.md"));
        write(&r, "spec.md", "the spec");
        write(&r, "challenge.json", &ok_challenge().replace("exit 3", "exit 0"));
        assert!(c.verify_unchanged(&r).unwrap_err().contains("challenge file changed"));
        std::fs::remove_file(r.join("challenge.json")).unwrap();
        assert!(c.verify_unchanged(&r).is_err());
    }

    #[test]
    fn every_checker_runs_and_one_failure_fails() {
        let r = tmp();
        write(&r, "spec.md", "s");
        write(&r, "challenge.json", &ok_challenge());
        let c = Challenge::load(&r.join("challenge.json"), &r, None, "m").unwrap();
        let v = c.run_all(&r, Sandbox::Off, false, 10);
        assert_eq!(v.len(), 2, "no short-circuit: both verdicts recorded");
        assert!(v[0].passed && !v[1].passed);
        assert_eq!(v[1].exit, Some(3));
        let rep = c.report(1, &v, None);
        assert_eq!(rep["lastVerdicts"][1]["passed"], json!(false));
        // Every verdict says what confined the checker, also in the record that is kept.
        assert!(v.iter().all(|x| x.sandbox == "none (sandbox off)"), "{v:?}");
        assert_eq!(rep["lastVerdicts"][0]["sandbox"], json!("none (sandbox off)"));
    }

    #[test]
    fn checkers_are_blind_to_the_model_and_keys() {
        let r = tmp();
        // A checker that prints its environment sees no NEXUS_* variable, key or model name.
        let print_env = if cfg!(windows) {
            json!(["cmd", "/d", "/c", "set"])
        } else {
            json!(["env"])
        };
        let ch = json!({"version": 1, "checkers": [{"name": "env", "argv": print_env}]});
        write(&r, "challenge.json", &ch.to_string());
        std::env::set_var("NEXUS_API_KEY_TEST_CHALLENGE", "zz-not-a-key");
        let c = Challenge::load(&r.join("challenge.json"), &r, None, "secret-model-7b").unwrap();
        let v = c.run_all(&r, Sandbox::Off, false, 10);
        assert!(v[0].passed);
        assert!(
            !v[0].tail.contains("NEXUS_") && !v[0].tail.contains("zz-not-a-key") && !v[0].tail.contains("secret-model")
        );
        // A checker that names the model is refused at load time.
        write(
            &r,
            "challenge.json",
            r#"{"version":1,"checkers":[{"name":"rev","argv":["review","--author","Secret-Model-7B"]}]}"#,
        );
        let e = Challenge::load(&r.join("challenge.json"), &r, None, "secret-model-7b").unwrap_err();
        assert!(e.contains("names this run's model"));
    }

    #[test]
    fn bad_challenges_are_refused() {
        let r = tmp();
        let bad = [
            r#"{"version":1,"checkers":[]}"#,
            r#"{"version":2,"checkers":[{"name":"a","argv":["true"]}]}"#,
            r#"{"version":1,"checkers":[{"name":"a b","argv":["true"]}]}"#,
            r#"{"version":1,"checkers":[{"name":"a","argv":[]}]}"#,
            r#"{"version":1,"checkers":[{"name":"a","argv":["true"]},{"name":"a","argv":["true"]}]}"#,
            r#"{"version":1,"frozen":["../etc/passwd"],"checkers":[{"name":"a","argv":["true"]}]}"#,
            r#"{"version":1,"frozen":["missing.txt"],"checkers":[{"name":"a","argv":["true"]}]}"#,
            r#"{"version":1,"shell":"rm -rf /","checkers":[{"name":"a","argv":["true"]}]}"#,
            r#"not json"#,
        ];
        for b in bad {
            write(&r, "challenge.json", b);
            assert!(
                Challenge::load(&r.join("challenge.json"), &r, None, "m").is_err(),
                "{b}"
            );
        }
    }
}
