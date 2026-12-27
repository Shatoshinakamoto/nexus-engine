//! `nexus --envelope` (fourth mode CAP-438): an unattended run held inside a signed Overnight Goal Envelope.
//!
//! The envelope (goal, hours, watt-hours, steps, allowed tools, staging branch only, stop when the tests pass) is
//! signed with the person's Ed25519 key; `nexus` obeys it only when the signature verifies against the public key the
//! person names on the command line. Inputs: the envelope file (untrusted until verified), the model's answer
//! (untrusted), the folder's `.git/HEAD`. Output: allow, or the reason the run stops.
//!
//! Security: the envelope only ADDS limits. It never answers an approval question, so with nobody at the keyboard
//! commands stay refused (NIST AC-3, AC-6; OWASP LLM06). Unknown tools are refused, a refusal ends the run (fail
//! closed), and budgets are checked before anything is changed or run (CWE-400, CWE-862, CWE-347).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nexus_envelope::{GoalEnvelope, SignedEnvelope, StopReason};

use crate::agent_cli::{check_matches, normalize_blocks, parse_action, Action, AgentSpec, Sandbox};
use crate::work_loop;

/// Largest envelope, policy or key file read (CWE-400).
const MAX_FILE: u64 = 64 * 1024;

/// A verified envelope and the meters of the run it limits.
#[derive(Clone, Debug)]
pub struct Limits {
    env: GoalEnvelope,
    /// The computer's power draw in watts, as stated by the person: energy is this times the hours run. It is an
    /// estimate, not a meter reading.
    watts: f64,
    started: Instant,
}

fn read_capped(path: &Path) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_FILE + 1).read_to_end(&mut out))
        .map_err(|_| format!("could not read {}", path.display()))?;
    if out.len() as u64 > MAX_FILE {
        return Err(format!("{} is larger than 64 KiB", path.display()));
    }
    Ok(out)
}

/// Writes a file that must not exist yet, readable by its owner only (CWE-732).
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|_| format!("could not create {} (it must not exist yet)", path.display()))
}

/// `nexus envelope keygen KEY`: a new signing key in `key`; returns the public key to give to `--envelope-key`.
pub fn keygen(key: &Path) -> Result<String, String> {
    let pkcs8 = nexus_envelope::generate_key().map_err(|e| e.to_string())?;
    write_new(key, &pkcs8)?;
    nexus_envelope::public_key_hex(&pkcs8).map_err(|e| e.to_string())
}

/// `nexus envelope sign KEY POLICY OUT`: signs the policy (JSON, the envelope's fields) into `out`.
pub fn sign(key: &Path, policy: &Path, out: &Path) -> Result<(), String> {
    let env: GoalEnvelope = serde_json::from_slice(&read_capped(policy)?)
        .map_err(|e| format!("{} is not an envelope: {e}", policy.display()))?;
    let signature = env.sign(&read_capped(key)?).map_err(|e| e.to_string())?;
    let body = serde_json::to_vec_pretty(&SignedEnvelope { envelope: env, signature }).map_err(|_| "cannot encode".to_string())?;
    write_new(out, &body)
}

impl Limits {
    /// Reads and verifies a signed envelope. `trusted_key` is the public key (hex) the person typed; `watts` is
    /// 1..=5000. The clock of the run starts now.
    pub fn load(path: &Path, trusted_key: &str, watts: f64) -> Result<Self, String> {
        if !(watts.is_finite() && (1.0..=5000.0).contains(&watts)) {
            return Err("--watts is 1..5000".into());
        }
        let file: SignedEnvelope = serde_json::from_slice(&read_capped(path)?)
            .map_err(|_| "the file is not a signed envelope".to_string())?;
        // SECURITY: no run without a valid signature by the named key (CWE-347).
        file.envelope.verify(&file.signature, trusted_key).map_err(|e| e.to_string())?;
        Ok(Self { env: file.envelope, watts, started: Instant::now() })
    }

    /// The task of the run: the signed goal, never something typed beside it.
    pub fn goal(&self) -> &str {
        &self.env.goal
    }

    /// The signed step budget.
    pub fn max_steps(&self) -> u32 {
        self.env.max_steps
    }

    /// Refuses settings the envelope does not cover, before the run starts.
    pub fn check_settings(&self, spec: &AgentSpec, has_tools: bool) -> Result<(), String> {
        let allows = |t: &str| self.env.allowed_tools.iter().any(|a| a == t);
        if (!spec.check.is_empty() || spec.challenge.is_some()) && !allows("sandbox_test") {
            return Err("--check and --challenge run commands: the envelope must allow sandbox_test".into());
        }
        if spec.allow_net && !allows("network_fetch") {
            return Err("--allow-net: the envelope does not allow network_fetch".into());
        }
        if self.env.stop_on_all_tests_green && spec.check.is_empty() {
            return Err("the envelope stops when all tests are green: give the test with --check".into());
        }
        if spec.sandbox == Sandbox::Off {
            return Err("--sandbox off cannot be used with an envelope".into());
        }
        if has_tools || spec.project_id.is_some() {
            return Err("--tools and --project cannot be used with an envelope".into());
        }
        Ok(())
    }

    /// Seconds until the wall budget ends (at least 1), for limiting a command's time.
    pub fn seconds_left(&self) -> u64 {
        let max = Duration::from_secs_f64(self.env.max_wall_hours * 3600.0);
        max.saturating_sub(self.started.elapsed()).as_secs().max(1)
    }

    /// True when the envelope asks to stop as soon as the person's check passes.
    pub fn stop_on_green(&self) -> bool {
        self.env.stop_on_all_tests_green
    }

    /// Why a used-up budget ends the run after `executed` steps, if one is used up.
    pub fn over_budget(&self, executed: usize) -> Option<String> {
        let wall = self.started.elapsed();
        let wh = self.watts * wall.as_secs_f64() / 3600.0;
        self.env
            .over_budget(wall, wh, u32::try_from(executed).unwrap_or(u32::MAX))
            .map(|s| reason(&s))
    }

    /// Why this model answer may not be carried out, if the envelope refuses any part of it.
    pub fn refuses_answer(&self, root: &Path, answer: &str, spec: &AgentSpec) -> Option<String> {
        let blocks = normalize_blocks(answer);
        let paths: Vec<String> = work_loop::parse_files(&blocks)
            .into_iter()
            .map(|(p, _)| p)
            .chain(work_loop::parse_edits(&blocks).into_iter().map(|(p, _, _)| p))
            .collect();
        if !paths.is_empty() {
            // SECURITY: the branch is read from .git, so no path may reach into it, in any letter case.
            if paths.iter().any(|p| p.split(['/', '\\']).any(|c| c.trim().eq_ignore_ascii_case(".git"))) {
                return Some("a change inside .git".into());
            }
            // Unknown branch counts as "not staging" (fail closed).
            let branch = current_branch(root).unwrap_or_default();
            if let Some(s) = self.env.refuses("edit_staging", Some(&branch)) {
                return Some(format!("{} (editing files on branch {:?})", reason(&s), branch));
            }
        }
        let tool = match parse_action(answer)? {
            Action::Read { .. } | Action::List { .. } | Action::Search { .. } | Action::Todo { .. } => "readonly",
            Action::Run { argv } if check_matches(&argv, &spec.check) => "sandbox_test",
            Action::Run { .. } => "shell",
            Action::Tool { .. } | Action::Tools { .. } => return Some("connected tools are not covered by an envelope".into()),
            Action::Done { .. } => return None,
        };
        self.env.refuses(tool, None).map(|s| format!("{} ({tool})", reason(&s)))
    }
}

fn reason(s: &StopReason) -> String {
    match s {
        StopReason::StepBudget => "the step budget is used up",
        StopReason::WallBudget => "the time budget is used up",
        StopReason::EnergyBudget => "the energy budget is used up",
        StopReason::ToolRefused => "this kind of action is not allowed",
        StopReason::BranchRefused => "only staging/ branches may be edited",
        StopReason::AllTestsGreen | StopReason::AgentsDone => "finished",
    }
    .to_string()
}

/// The checked-out branch of the repository that holds `root` (also for a linked worktree). None when there is no
/// repository or HEAD is detached.
fn current_branch(root: &Path) -> Option<String> {
    let dot_git = root.ancestors().map(|d| d.join(".git")).find(|p| p.exists())?;
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else {
        let text = String::from_utf8(read_capped(&dot_git).ok()?).ok()?;
        let named = PathBuf::from(text.strip_prefix("gitdir:")?.trim());
        dot_git.parent()?.join(named)
    };
    let head = String::from_utf8(read_capped(&git_dir.join("HEAD")).ok()?).ok()?;
    head.trim().strip_prefix("ref: refs/heads/").map(str::to_string)
}
