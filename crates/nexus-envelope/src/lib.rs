// =============================================================================
// File: crates/nexus-envelope/src/lib.rs
// Purpose: The Overnight Goal Envelope (fourth mode CAP-438): a signed policy that limits an
//          unattended agent run, its signature, and the checks made before every step. Used by
//          nexus-runtime (`goal_runner`) and by the `nexus` terminal agent (`--envelope`).
// Inputs:  the envelope and its signature (untrusted until verified against the key the person
//          gives), agent proposals (untrusted), elapsed time and energy.
// Outputs: verify / refuse decisions; `GoalReport` from `run_goal`.
// Security controls:
//   - NIST AC-3 / CWE-862 / CWE-347: no run without a valid signature from the trusted key; any
//     change to the envelope after signing breaks it.
//   - Least privilege (NIST AC-6): deny-by-default tool list; `staging_branch_only` limits writes
//     to `staging/...` branches. The envelope only ADDS limits. It approves nothing.
//   - CWE-400 / CWE-770: hard caps on wall time, energy and steps, checked before each action.
// Dependencies: ring (Ed25519, SHA-256), serde, serde_json.
// =============================================================================

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Why an envelope or a signature was refused (fixed text, safe to show).
#[derive(Debug, Clone, PartialEq)]
pub struct EnvelopeError(pub String);

impl std::fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "goal envelope: {}", self.0)
    }
}

impl std::error::Error for EnvelopeError {}

pub type Result<T> = std::result::Result<T, EnvelopeError>;

fn bad(m: &str) -> EnvelopeError {
    EnvelopeError(m.to_string())
}

/// The signature over an envelope (same fields and digest as the runtime's provenance binding).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub state_sha256: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

/// An envelope file as the `nexus` agent reads it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEnvelope {
    pub envelope: GoalEnvelope,
    pub signature: Signature,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    let ok =
        s.len().is_multiple_of(2) && s.len() <= 512 && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !ok {
        return Err(bad("not hex"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| bad("not hex")))
        .collect()
}

/// Object keys sorted at every level. Needed because a build with serde_json's `preserve_order`
/// feature (the terminal agent's) would otherwise sign a different byte string.
fn sorted(v: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::Object(m) => {
            let mut keys: Vec<(String, Value)> = m.into_iter().collect();
            keys.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(keys.into_iter().map(|(k, v)| (k, sorted(v))).collect())
        }
        Value::Array(a) => Value::Array(a.into_iter().map(sorted).collect()),
        other => other,
    }
}

fn digest(env: &GoalEnvelope) -> Result<Vec<u8>> {
    let value = serde_json::to_value(env).map_err(|_| bad("cannot encode"))?;
    let canon = serde_json::to_vec(&sorted(value)).map_err(|_| bad("cannot encode"))?;
    let mut h = ring::digest::Context::new(&ring::digest::SHA256);
    h.update(b"NEXUS-FM-PROVENANCE-V1\n");
    h.update(&canon);
    Ok(h.finish().as_ref().to_vec())
}

/// A new Ed25519 private key (PKCS#8) from the operating system's random generator.
pub fn generate_key() -> Result<Vec<u8>> {
    let rng = ring::rand::SystemRandom::new();
    ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
        .map(|k| k.as_ref().to_vec())
        .map_err(|_| bad("could not make a key"))
}

/// The public key (hex) of a PKCS#8 private key.
pub fn public_key_hex(pkcs8: &[u8]) -> Result<String> {
    use ring::signature::KeyPair;
    let kp =
        ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| bad("bad Ed25519 key"))?;
    Ok(hex(kp.public_key().as_ref()))
}

/// Tool classes an envelope can allow.
pub const TOOL_CLASSES: [&str; 5] = [
    "readonly",
    "sandbox_test",
    "edit_staging",
    "network_fetch",
    "shell",
];

/// The signed overnight policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalEnvelope {
    pub goal: String,
    pub max_wall_hours: f64,
    pub max_watt_hours: f64,
    pub max_steps: u32,
    pub allowed_tools: Vec<String>,
    pub staging_branch_only: bool,
    pub stop_on_all_tests_green: bool,
}

impl GoalEnvelope {
    /// Field checks: goal 1..=4096 bytes, budgets finite and positive (wall <= 24 h, energy <=
    /// 10 kWh), steps 1..=100_000, tools from `TOOL_CLASSES` only.
    pub fn validate(&self) -> Result<()> {
        if self.goal.is_empty() || self.goal.len() > 4096 {
            return Err(bad("goal must be 1..=4096 bytes"));
        }
        if !(self.max_wall_hours.is_finite()
            && self.max_wall_hours > 0.0
            && self.max_wall_hours <= 24.0)
        {
            return Err(bad("max_wall_hours must be in (0, 24]"));
        }
        if !(self.max_watt_hours.is_finite()
            && self.max_watt_hours > 0.0
            && self.max_watt_hours <= 10_000.0)
        {
            return Err(bad("max_watt_hours must be in (0, 10000]"));
        }
        if self.max_steps == 0 || self.max_steps > 100_000 {
            return Err(bad("max_steps must be 1..=100000"));
        }
        if self
            .allowed_tools
            .iter()
            .any(|t| !TOOL_CLASSES.contains(&t.as_str()))
        {
            return Err(bad("unknown tool class in allowed_tools"));
        }
        Ok(())
    }

    /// SECURITY (CWE-347): refuses a signature by another key, or over any other envelope.
    pub fn verify(&self, sig: &Signature, trusted_key_hex: &str) -> Result<()> {
        self.validate()?;
        if sig.public_key_hex != trusted_key_hex {
            return Err(bad("untrusted signer"));
        }
        let d = digest(self)?;
        if hex(&d) != sig.state_sha256 {
            return Err(bad("the envelope changed since it was signed"));
        }
        let pk = unhex(&sig.public_key_hex)?;
        let raw = unhex(&sig.signature_hex)?;
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pk)
            .verify(&d, &raw)
            .map_err(|_| bad("bad signature"))
    }

    /// Which budget is used up, if any. Checked before every action (CWE-400).
    pub fn over_budget(
        &self,
        wall: Duration,
        watt_hours: f64,
        executed: u32,
    ) -> Option<StopReason> {
        if wall >= Duration::from_secs_f64(self.max_wall_hours * 3600.0) {
            Some(StopReason::WallBudget)
        } else if watt_hours.is_nan() || watt_hours >= self.max_watt_hours {
            Some(StopReason::EnergyBudget)
        } else if executed >= self.max_steps {
            Some(StopReason::StepBudget)
        } else {
            None
        }
    }

    /// Why the envelope refuses an action, if it does. Deny by default (NIST AC-6).
    pub fn refuses(&self, tool: &str, branch: Option<&str>) -> Option<StopReason> {
        if !self.allowed_tools.iter().any(|t| t == tool) {
            return Some(StopReason::ToolRefused);
        }
        match branch {
            Some(b)
                if self.staging_branch_only
                    && (!b.starts_with("staging/") || b.contains("..") || b.len() > 200) =>
            {
                Some(StopReason::BranchRefused)
            }
            _ => None,
        }
    }

    /// Signs the envelope with the owner's Ed25519 key (PKCS#8).
    pub fn sign(&self, pkcs8: &[u8]) -> Result<Signature> {
        self.validate()?;
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8)
            .map_err(|_| bad("bad Ed25519 key"))?;
        let d = digest(self)?;
        Ok(Signature {
            state_sha256: hex(&d),
            public_key_hex: public_key_hex(pkcs8)?,
            signature_hex: hex(kp.sign(&d).as_ref()),
        })
    }
}

/// One proposed action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Action {
    /// Tool class (must be allowed).
    pub tool: String,
    /// Branch written to, for edits.
    pub branch: Option<String>,
    pub detail: String,
}

/// What an executed action reported.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct StepResult {
    pub all_tests_green: bool,
}

/// One agent of the run.
pub trait GoalAgent {
    /// Next action, or None when the agent has nothing left.
    fn propose(&mut self, goal: &str, step: u32) -> Option<Action>;
    /// Executes an action the runner allowed.
    fn execute(&mut self, action: &Action) -> StepResult;
}

/// Why the run stopped.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    AllTestsGreen,
    AgentsDone,
    StepBudget,
    WallBudget,
    EnergyBudget,
    ToolRefused,
    BranchRefused,
}

/// Run outcome.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GoalReport {
    pub stop: StopReason,
    pub executed: u32,
    /// The refused action, if the run stopped on one.
    pub refused: Option<Action>,
    pub watt_hours: f64,
    pub wall_ms: u64,
    /// Agent index that executed each step (teamwork order).
    pub by_agent: Vec<usize>,
}

/// Runs the envelope. `trusted_key_hex` is the owner's Ed25519 public key; `energy_wh` returns
/// the energy used since the start (RAPL / battery meter); `clock` returns elapsed time (the real
/// clock in production, a test clock in tests).
pub fn run_goal(
    env: &GoalEnvelope,
    sig: &Signature,
    trusted_key_hex: &str,
    agents: &mut [&mut dyn GoalAgent],
    energy_wh: &mut dyn FnMut() -> f64,
    clock: &mut dyn FnMut() -> Duration,
) -> Result<GoalReport> {
    // SECURITY: no run without the owner's signature over exactly this envelope (CWE-347).
    env.verify(sig, trusted_key_hex)?;
    if agents.is_empty() || agents.len() > 16 {
        return Err(bad("1..=16 agents"));
    }
    let mut rep = GoalReport {
        stop: StopReason::AgentsDone,
        executed: 0,
        refused: None,
        watt_hours: 0.0,
        wall_ms: 0,
        by_agent: Vec::new(),
    };
    let mut idle_agents = 0usize;
    let mut turn = 0usize;
    loop {
        let wall = clock();
        let wh = energy_wh();
        rep.wall_ms = wall.as_millis() as u64;
        rep.watt_hours = if wh.is_finite() { wh } else { f64::INFINITY };
        // SECURITY: budgets are checked before every action (CWE-400).
        if let Some(stop) = env.over_budget(wall, rep.watt_hours, rep.executed) {
            rep.stop = stop;
            return Ok(rep);
        }
        let i = turn % agents.len();
        turn += 1;
        let Some(action) = agents[i].propose(&env.goal, rep.executed) else {
            idle_agents += 1;
            if idle_agents >= agents.len() {
                rep.stop = StopReason::AgentsDone;
                return Ok(rep);
            }
            continue;
        };
        idle_agents = 0;
        if let Some(stop) = env.refuses(&action.tool, action.branch.as_deref()) {
            rep.stop = stop;
            rep.refused = Some(action);
            return Ok(rep);
        }
        let r = agents[i].execute(&action);
        rep.executed += 1;
        rep.by_agent.push(i);
        if env.stop_on_all_tests_green && r.all_tests_green {
            rep.stop = StopReason::AllTestsGreen;
            rep.watt_hours = energy_wh();
            rep.wall_ms = clock().as_millis() as u64;
            return Ok(rep);
        }
    }
}

/// The real clock from `start`.
pub fn wall_clock(start: Instant) -> impl FnMut() -> Duration {
    move || start.elapsed()
}
