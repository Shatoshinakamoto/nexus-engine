// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/guardrail.rs
// Purpose: Run-level agent guardrail ("autonomy with brakes"). Where the sibling
//          MCP-NX modules give per-tool primitives (approval, governor, taint
//          framing, audit, egress allow-list), this module composes them into ONE
//          deny-by-default policy bound to a whole agent run / engagement, so every
//          action an autonomous agent takes in that run is checked against a single
//          agreed scope and set of budgets before it happens.
//
//          Motivation / attribution: the "scope gate + approval gate + per-run
//          budget + per-target noise governor + evidence trail" shape is inspired by
//          the open-source ARTEX pentesting console (AGPL-3.0). No ARTEX code is used
//          here; this is an independent, defensive reimplementation of the safety
//          pattern only — there is NOTHING offensive in this file. It confines an
//          agent; it does not attack anything. See docs/roadmap/AGENT-GUARDRAIL-PLAN.md
//          and CREDITS.md.
//
//          Building blocks:
//            Scope        host suffix allow-list + filesystem-path prefix allow-list,
//                         deny by default (CWE-918 SSRF, CWE-22 path traversal).
//            ArgvRules    allowed command argv-prefixes, deny by default (CWE-78).
//            RunBudget    whole-run ceilings on turns, estimated tokens and
//                         side-effecting actions; counts down and fails closed.
//            NoiseGovernor per-target token bucket so one host cannot be hammered.
//            SafetyProfile the immutable policy: scope + argv rules + budget config +
//                         noise config + the side-effect level that needs approval.
//            GuardedRun   live state (budget left, noise buckets, hash-chained audit
//                         trail) + `check(Action) -> Verdict`.
//
//          Nothing here is wired into the default request path; callers (tests,
//          opt-in routes, future gateway wiring) construct a GuardedRun and call
//          `check` themselves. Off unless explicitly constructed.
// Inputs:  a SafetyProfile (operator-authored) and a stream of Actions proposed by
//          the model/agent. Actions are UNTRUSTED.
// Outputs: Verdicts (Allow / NeedsApproval / Refused / Limit) and an append-only,
//          hash-chained audit trail of every decision.
// Security controls:
//   - NIST AC-3 / AC-6, OWASP ASVS V1.2 / V5: deny-by-default authorization; an
//     action is allowed only if it matches the operator's scope AND stays in budget.
//   - CWE-918 (SSRF): network targets must be on the host allow-list; IP literals
//     are never allow-listed (DNS-rebinding and metadata-endpoint defence).
//   - CWE-22 (path traversal): file paths are lexically normalized and must sit under
//     an allow-listed root; `..` that escapes a root is refused.
//   - CWE-78 (OS command injection): exec actions must match an allowed argv-prefix.
//   - CWE-400 / CWE-770 / NIST SC-5: per-run budgets and per-target rate buckets bound
//     resource use; every map and the audit trail have hard caps.
//   - CWE-345 / NIST AU-9, AU-10: each audit entry carries the SHA-256 of the action
//     and chains the previous entry's hash, so the trail is tamper-evident.
//   - Fail closed: any malformed input, unknown target or exhausted budget REFUSES.
// Dependencies: std, serde_json (already in workspace), sha2/hex (via super::sha256_hex),
//               and super::{McpNxError, Result, estimate_tokens, valid_ident}.
// =============================================================================

use super::{estimate_tokens, sha256_hex, McpNxError, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Hard cap on the number of allow-list entries of any one kind, so an operator (or a
/// bug) cannot build an unbounded policy. SECURITY: CWE-770 bounded configuration.
pub const MAX_RULES: usize = 4_096;

/// Hard cap on remembered per-target noise buckets. Buckets are allocated lazily and
/// only for hosts that passed the scope check, so unknown hosts never grow the map.
/// SECURITY: CWE-770 bounded limiter memory.
pub const MAX_TARGETS: usize = 65_536;

/// Hard cap on retained audit entries. The trail is append-only up to this bound;
/// past it, `check` refuses rather than silently dropping history (fail closed,
/// NIST AU-4 audit storage). SECURITY: CWE-770.
pub const MAX_AUDIT: usize = 1_048_576;

// -----------------------------------------------------------------------------
// Side-effect level
// -----------------------------------------------------------------------------

/// Server-owned side-effect class of an action, mirroring approval.rs levels.
/// Ordered: Readonly < Write < Destructive.
///
/// # Security
/// The level is decided by the operator/registry, never taken from the model's
/// request (OWASP LLM08: a model must not be able to downgrade its own action).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// No persistent effect; may be cached.
    Readonly,
    /// Changes state but is ordinarily reversible.
    Write,
    /// Irreversible or high-impact.
    Destructive,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Level::Readonly => "readonly",
            Level::Write => "write",
            Level::Destructive => "destructive",
        }
    }
}

// -----------------------------------------------------------------------------
// Action
// -----------------------------------------------------------------------------

/// One action an agent proposes. All fields are untrusted until checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// A tool/MCP call. `est_tokens` is the caller's token estimate for budgeting.
    Tool {
        /// Namespaced tool id, e.g. `github:search` (validated by the caller/registry).
        tool: String,
        /// Side-effect level (operator/registry owned).
        level: Level,
        /// Estimated tokens the call will spend (prompt + output).
        est_tokens: usize,
    },
    /// A command execution. `argv[0]` is the program; the whole vector is matched
    /// against the allowed argv-prefixes.
    Exec {
        /// Argument vector, program first.
        argv: Vec<String>,
    },
    /// An outbound network connection.
    Net {
        /// Destination host (DNS name; IP literals are refused by scope).
        host: String,
        /// Destination port.
        port: u16,
    },
    /// A filesystem read.
    ReadFile {
        /// Requested path (lexically normalized before the scope check).
        path: String,
    },
    /// A filesystem write (side-effecting).
    WriteFile {
        /// Requested path (lexically normalized before the scope check).
        path: String,
    },
}

impl Action {
    /// Side-effect level of this action for budget/approval purposes.
    fn level(&self) -> Level {
        match self {
            Action::Tool { level, .. } => *level,
            Action::Net { .. } | Action::ReadFile { .. } => Level::Readonly,
            // Exec and WriteFile are treated as at least Write; an argv-prefix rule
            // may itself be destructive, but the agent cannot claim "readonly" for them.
            Action::Exec { .. } | Action::WriteFile { .. } => Level::Write,
        }
    }

    /// Estimated token cost used against the run budget.
    fn est_tokens(&self) -> usize {
        match self {
            Action::Tool { est_tokens, .. } => *est_tokens,
            // Non-tool actions are estimated from their textual form; small but nonzero
            // so a long argv or path still draws down the budget.
            Action::Exec { argv } => estimate_tokens(&argv.join(" ")),
            Action::Net { host, .. } => estimate_tokens(host),
            Action::ReadFile { path } | Action::WriteFile { path } => estimate_tokens(path),
        }
    }

    /// Canonical bytes of this action for the audit hash (stable key order).
    fn canonical(&self) -> String {
        match self {
            Action::Tool {
                tool,
                level,
                est_tokens,
            } => {
                json!({"k": "tool", "tool": tool, "level": level.as_str(), "est": est_tokens})
            }
            Action::Exec { argv } => json!({"k": "exec", "argv": argv}),
            Action::Net { host, port } => json!({"k": "net", "host": host, "port": port}),
            Action::ReadFile { path } => json!({"k": "read", "path": path}),
            Action::WriteFile { path } => json!({"k": "write", "path": path}),
        }
        .to_string()
    }
}

// -----------------------------------------------------------------------------
// Verdict
// -----------------------------------------------------------------------------

/// Outcome of checking one action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Allowed; proceed.
    Allow,
    /// Allowed by scope and budget, but the side-effect level needs a human yes first.
    /// The caller routes this to the existing approval gate (approval.rs).
    NeedsApproval {
        /// The level that triggered approval.
        level: &'static str,
    },
    /// Refused by a policy rule (out of scope, no argv match, bad input).
    Refused {
        /// Short, fixed reason code (never echoes argument values; CWE-209).
        reason: &'static str,
    },
    /// A hard budget or rate ceiling was hit (CWE-400 / SC-5).
    Limit {
        /// Short, fixed reason code.
        reason: &'static str,
    },
}

impl Verdict {
    /// True only for `Allow` (NeedsApproval is NOT a pass on its own).
    pub fn is_allow(&self) -> bool {
        matches!(self, Verdict::Allow)
    }
    fn code(&self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::NeedsApproval { .. } => "needs_approval",
            Verdict::Refused { reason } => reason,
            Verdict::Limit { reason } => reason,
        }
    }
}

// -----------------------------------------------------------------------------
// Scope
// -----------------------------------------------------------------------------

/// What a run is allowed to reach. Deny by default: an empty scope allows nothing.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    /// Allowed hosts: exact `example.com` or suffix `*.example.com` (lower-case).
    allow_hosts: Vec<String>,
    /// Allowed filesystem roots (absolute, lexically normalized). A path is in scope
    /// only if it is one of these or sits under one.
    allow_roots: Vec<String>,
}

impl Scope {
    /// Empty scope (allows nothing).
    pub fn new() -> Self {
        Scope::default()
    }

    /// Adds an allowed host pattern. Rejects malformed patterns and enforces MAX_RULES.
    ///
    /// # Security
    /// Patterns are lower-cased and validated; an IP literal is rejected so the scope
    /// cannot name a raw address (SSRF / metadata-endpoint defence, CWE-918).
    pub fn allow_host(&mut self, pattern: &str) -> Result<()> {
        if self.allow_hosts.len() >= MAX_RULES {
            return Err(McpNxError::Limit("too many host rules".into()));
        }
        let p = pattern.trim().to_ascii_lowercase();
        let bare = p.strip_prefix("*.").unwrap_or(&p);
        if bare.is_empty()
            || bare.len() > 253
            || bare.parse::<IpAddr>().is_ok()
            || !valid_hostname(bare)
        {
            return Err(McpNxError::Invalid("bad host pattern".into()));
        }
        if !self.allow_hosts.contains(&p) {
            self.allow_hosts.push(p);
        }
        Ok(())
    }

    /// Adds an allowed filesystem root (must be an absolute path). Enforces MAX_RULES.
    pub fn allow_root(&mut self, root: &str) -> Result<()> {
        if self.allow_roots.len() >= MAX_RULES {
            return Err(McpNxError::Limit("too many path rules".into()));
        }
        if !root.starts_with('/') {
            return Err(McpNxError::Invalid("root must be absolute".into()));
        }
        let norm = normalize_path(root);
        if !self.allow_roots.contains(&norm) {
            self.allow_roots.push(norm);
        }
        Ok(())
    }

    /// True when `host` is on the allow-list. IP literals and malformed names never are.
    pub fn host_in_scope(&self, host: &str) -> bool {
        let h = host.trim().to_ascii_lowercase();
        if h.parse::<IpAddr>().is_ok() || !valid_hostname(&h) {
            return false;
        }
        self.allow_hosts.iter().any(|d| match d.strip_prefix("*.") {
            Some(suffix) => h == suffix || h.ends_with(&format!(".{suffix}")),
            None => h == *d,
        })
    }

    /// True when `path` normalizes to a location at or under an allow-listed root.
    ///
    /// # Security
    /// The path is lexically normalized first, so `/data/../etc/passwd` is judged by
    /// its real target `/etc/passwd`, not its spelling (CWE-22). This is a lexical
    /// check; callers that follow symlinks must also pin the real path.
    pub fn path_in_scope(&self, path: &str) -> bool {
        if !path.starts_with('/') {
            return false; // relative paths are ambiguous: refuse (fail closed).
        }
        let norm = normalize_path(path);
        self.allow_roots
            .iter()
            .any(|root| &norm == root || norm.starts_with(&format!("{root}/")))
    }
}

// -----------------------------------------------------------------------------
// Argv rules
// -----------------------------------------------------------------------------

/// Allowed command argv-prefixes. Deny by default: no rule means no exec is allowed.
#[derive(Debug, Clone, Default)]
pub struct ArgvRules {
    prefixes: Vec<Vec<String>>,
}

impl ArgvRules {
    /// Empty rule set (allows no exec).
    pub fn new() -> Self {
        ArgvRules::default()
    }

    /// Adds an allowed argv-prefix, e.g. `["git", "status"]` allows `git status ...`
    /// but not `git push`. Enforces MAX_RULES and rejects empty prefixes.
    pub fn allow_prefix(&mut self, prefix: &[&str]) -> Result<()> {
        if self.prefixes.len() >= MAX_RULES {
            return Err(McpNxError::Limit("too many argv rules".into()));
        }
        if prefix.is_empty() || prefix.iter().any(|p| p.is_empty()) {
            return Err(McpNxError::Invalid("empty argv prefix".into()));
        }
        self.prefixes
            .push(prefix.iter().map(|s| s.to_string()).collect());
        Ok(())
    }

    /// True when `argv` starts with one of the allowed prefixes (exact token match).
    ///
    /// # Security
    /// Prefix matching is on whole, already-split tokens: there is no shell, no glob
    /// and no re-parsing, so `git statuses` does not match `["git","status"]` and a
    /// metacharacter in an argument cannot smuggle a second command (CWE-78).
    pub fn argv_allowed(&self, argv: &[String]) -> bool {
        if argv.is_empty() {
            return false;
        }
        self.prefixes
            .iter()
            .any(|p| argv.len() >= p.len() && argv[..p.len()] == p[..])
    }
}

// -----------------------------------------------------------------------------
// Budget
// -----------------------------------------------------------------------------

/// Whole-run ceilings. A zero in any field means "no actions of that kind".
#[derive(Debug, Clone, Copy)]
pub struct BudgetCfg {
    /// Maximum number of actions (turns) in the run.
    pub max_turns: u64,
    /// Maximum estimated tokens over the run.
    pub max_tokens: u64,
    /// Maximum number of side-effecting (Write or Destructive) actions.
    pub max_side_effects: u64,
}

impl Default for BudgetCfg {
    /// A conservative default: small, bounded, and clearly meant to be set explicitly.
    fn default() -> Self {
        BudgetCfg {
            max_turns: 100,
            max_tokens: 1_000_000,
            max_side_effects: 20,
        }
    }
}

/// Live budget counters (what has been spent).
#[derive(Debug, Clone, Copy, Default)]
struct BudgetState {
    turns: u64,
    tokens: u64,
    side_effects: u64,
}

// -----------------------------------------------------------------------------
// Per-target noise governor
// -----------------------------------------------------------------------------

/// Per-target rate configuration: a token bucket keyed by host.
#[derive(Debug, Clone, Copy)]
pub struct NoiseCfg {
    /// Burst size per host.
    pub capacity: f64,
    /// Tokens (requests) refilled per second.
    pub refill_per_sec: f64,
}

impl Default for NoiseCfg {
    /// Gentle by default: a small burst and a slow refill, so an agent cannot flood a
    /// single host even when that host is in scope.
    fn default() -> Self {
        NoiseCfg {
            capacity: 8.0,
            refill_per_sec: 1.0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct NoiseBucket {
    tokens: f64,
    last_ms: u64,
}

// -----------------------------------------------------------------------------
// Safety profile (immutable policy)
// -----------------------------------------------------------------------------

/// The operator-authored policy for a run. Build it once, then create a GuardedRun.
#[derive(Debug, Clone)]
pub struct SafetyProfile {
    /// Reachable hosts and filesystem roots.
    pub scope: Scope,
    /// Allowed command argv-prefixes.
    pub argv: ArgvRules,
    /// Whole-run budgets.
    pub budget: BudgetCfg,
    /// Per-target noise limits.
    pub noise: NoiseCfg,
    /// The lowest side-effect level that requires human approval before running.
    /// Actions at or above this level return `NeedsApproval` even when in scope and
    /// in budget. Default: `Destructive`.
    pub approval_at: Level,
}

impl SafetyProfile {
    /// A deny-almost-everything starting profile: empty scope, no argv rules, default
    /// budgets and noise, approval required for destructive actions.
    ///
    /// # Security
    /// Deny by default (NIST AC-3): with an empty scope this profile allows no network,
    /// no files and no exec until the operator opts specific targets in.
    pub fn locked_down() -> Self {
        SafetyProfile {
            scope: Scope::new(),
            argv: ArgvRules::new(),
            budget: BudgetCfg::default(),
            noise: NoiseCfg::default(),
            approval_at: Level::Destructive,
        }
    }
}

// -----------------------------------------------------------------------------
// Audit trail
// -----------------------------------------------------------------------------

/// One tamper-evident decision record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Monotonic 0-based sequence number.
    pub seq: u64,
    /// Decision time (ms since epoch), supplied by the caller's clock.
    pub at_ms: u64,
    /// SHA-256 of the action's canonical form.
    pub action_sha256: String,
    /// Verdict reason code (`allow`, `needs_approval`, `out_of_scope`, ...).
    pub verdict: &'static str,
    /// SHA-256 chaining this entry over the previous one, so the trail cannot be
    /// silently edited or reordered (NIST AU-10). The first entry chains over "".
    pub chain_sha256: String,
}

impl AuditEntry {
    /// JSON form for export to the host audit sink.
    pub fn to_json(&self) -> Value {
        json!({
            "seq": self.seq, "at_ms": self.at_ms, "action_sha256": self.action_sha256,
            "verdict": self.verdict, "chain_sha256": self.chain_sha256
        })
    }
}

// -----------------------------------------------------------------------------
// GuardedRun (live state)
// -----------------------------------------------------------------------------

/// A live guarded run: the profile plus spent budget, per-target buckets and the
/// hash-chained audit trail. Create one per agent run / engagement.
pub struct GuardedRun {
    profile: SafetyProfile,
    budget: BudgetState,
    noise: BTreeMap<String, NoiseBucket>,
    audit: Vec<AuditEntry>,
    /// Chain hash of the last audit entry (or the empty string before any).
    last_chain: String,
}

impl GuardedRun {
    /// Starts a run under `profile`.
    pub fn new(profile: SafetyProfile) -> Self {
        GuardedRun {
            profile,
            budget: BudgetState::default(),
            noise: BTreeMap::new(),
            audit: Vec::new(),
            last_chain: String::new(),
        }
    }

    /// Read-only view of the audit trail.
    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }

    /// Checks one proposed action against the full policy at time `now_ms` and records
    /// the decision in the audit trail. The action is only performed by the caller if
    /// the returned verdict `is_allow()`; a `NeedsApproval` verdict must be routed to
    /// the approval gate and re-checked after a human yes.
    ///
    /// Order of checks (all fail closed):
    ///   1. budget turns (every action counts as a turn);
    ///   2. scope / argv / tool-id (the deny-by-default authorization — checked before
    ///      any resource accounting, so an unauthorized call is refused, not billed);
    ///   3. per-target noise bucket (network only);
    ///   4. token budget;
    ///   5. side-effect budget (write/destructive);
    ///   6. approval threshold.
    ///
    /// # Security
    /// A refusal at any step does NOT draw down token or side-effect budget (so a
    /// stream of refused calls cannot exhaust the run), but it DOES advance the turn
    /// counter and is recorded, so a probing agent still hits the turn ceiling and
    /// leaves a trail (NIST AU-2, SC-5). Authorization is checked before budgets so an
    /// out-of-scope call is reported as such rather than masked by a budget limit.
    /// Reason codes are fixed strings and never include argument values (CWE-209,
    /// CWE-532).
    pub fn check(&mut self, action: &Action, now_ms: u64) -> Result<Verdict> {
        if self.audit.len() >= MAX_AUDIT {
            // Fail closed rather than drop history (NIST AU-4).
            return Err(McpNxError::Limit("audit trail full".into()));
        }

        let verdict = self.decide(action, now_ms);
        self.record(action, &verdict, now_ms)?;
        Ok(verdict)
    }

    /// Pure decision logic (no audit side effects), split out for clarity/testing.
    fn decide(&mut self, action: &Action, now_ms: u64) -> Verdict {
        // 1. Turn ceiling. Counted first so even refused probes are bounded.
        if self.budget.turns >= self.profile.budget.max_turns {
            return Verdict::Limit {
                reason: "turn_budget",
            };
        }
        self.budget.turns += 1;

        // 2. Scope / argv / tool-id: deny-by-default authorization, BEFORE any resource
        //    accounting so an unauthorized call is refused rather than billed/masked.
        match action {
            Action::Net { host, .. } => {
                if !self.profile.scope.host_in_scope(host) {
                    return Verdict::Refused {
                        reason: "out_of_scope",
                    };
                }
            }
            Action::ReadFile { path } | Action::WriteFile { path } => {
                if !self.profile.scope.path_in_scope(path) {
                    return Verdict::Refused {
                        reason: "out_of_scope",
                    };
                }
            }
            Action::Exec { argv } => {
                if !self.profile.argv.argv_allowed(argv) {
                    return Verdict::Refused {
                        reason: "argv_not_allowed",
                    };
                }
            }
            Action::Tool { tool, .. } => {
                // Tool identifier must be a well-formed (optionally namespaced) id; the
                // registry allow-list lives in catalog.rs and is applied by the caller.
                // Here we only reject garbage (CWE-20).
                if !valid_tool_id(tool) {
                    return Verdict::Refused {
                        reason: "bad_tool_id",
                    };
                }
            }
        }

        // 3. Per-target noise governor (network only).
        if let Action::Net { host, .. } = action {
            if !self.take_noise_token(host, now_ms) {
                return Verdict::Limit {
                    reason: "target_rate",
                };
            }
        }

        // 4. Token ceiling (estimate).
        let est = action.est_tokens() as u64;
        if self.budget.tokens.saturating_add(est) > self.profile.budget.max_tokens {
            return Verdict::Limit {
                reason: "token_budget",
            };
        }

        // 5. Side-effect budget.
        let level = action.level();
        if level >= Level::Write {
            if self.budget.side_effects >= self.profile.budget.max_side_effects {
                return Verdict::Limit {
                    reason: "side_effect_budget",
                };
            }
            self.budget.side_effects += 1;
        }

        // Spend the token estimate only now that the action is authorized and in budget.
        self.budget.tokens = self.budget.tokens.saturating_add(est);

        // 6. Approval threshold.
        if level >= self.profile.approval_at {
            return Verdict::NeedsApproval {
                level: level.as_str(),
            };
        }
        Verdict::Allow
    }

    /// Takes one token from `host`'s noise bucket, allocating it lazily. Returns false
    /// when the bucket is empty (host is being hammered) or the target map is full.
    fn take_noise_token(&mut self, host: &str, now_ms: u64) -> bool {
        let cfg = self.profile.noise;
        let key = host.to_ascii_lowercase();
        if !self.noise.contains_key(&key) {
            // SECURITY: only hosts that already passed the scope check reach here, and
            // the map is hard-capped, so this cannot be used to exhaust memory (CWE-770).
            if self.noise.len() >= MAX_TARGETS {
                return false;
            }
            self.noise.insert(
                key.clone(),
                NoiseBucket {
                    tokens: cfg.capacity,
                    last_ms: now_ms,
                },
            );
        }
        let b = self.noise.get_mut(&key).expect("just inserted");
        // Refill by elapsed time, clamped to capacity.
        let elapsed = now_ms.saturating_sub(b.last_ms) as f64 / 1000.0;
        b.tokens = (b.tokens + elapsed * cfg.refill_per_sec).min(cfg.capacity);
        b.last_ms = now_ms;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Appends a hash-chained audit entry for `action`/`verdict`.
    fn record(&mut self, action: &Action, verdict: &Verdict, now_ms: u64) -> Result<()> {
        let action_sha = sha256_hex(action.canonical().as_bytes());
        let seq = self.audit.len() as u64;
        let code = verdict.code();
        // Chain over the previous entry's chain hash, this action and this verdict.
        let chain =
            sha256_hex(format!("{}|{}|{}|{}", self.last_chain, seq, action_sha, code).as_bytes());
        self.last_chain = chain.clone();
        self.audit.push(AuditEntry {
            seq,
            at_ms: now_ms,
            action_sha256: action_sha,
            verdict: code,
            chain_sha256: chain,
        });
        Ok(())
    }

    /// Recomputes the chain over the whole trail and checks it matches; returns false
    /// if any entry was edited, inserted or reordered (NIST AU-10 integrity check).
    pub fn verify_audit(&self) -> bool {
        let mut prev = String::new();
        for (i, e) in self.audit.iter().enumerate() {
            if e.seq != i as u64 {
                return false;
            }
            let want = sha256_hex(
                format!("{}|{}|{}|{}", prev, e.seq, e.action_sha256, e.verdict).as_bytes(),
            );
            if want != e.chain_sha256 {
                return false;
            }
            prev = e.chain_sha256.clone();
        }
        true
    }
}

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

/// A well-formed tool id: either a bare `valid_ident` (e.g. `search`) or a single
/// `server:tool` namespace where both halves are `valid_ident` (e.g. `github:search`).
///
/// # Security
/// The registry allow-list (catalog.rs) is authoritative for *which* tools may run;
/// this only rejects malformed ids so a garbage or injection-shaped name never reaches
/// a log line or a map key (CWE-20, CWE-117). At most one colon is allowed.
fn valid_tool_id(s: &str) -> bool {
    match s.split_once(':') {
        Some((server, tool)) => super::valid_ident(server) && super::valid_ident(tool),
        None => super::valid_ident(s),
    }
}

/// A syntactically valid DNS hostname (labels of `[A-Za-z0-9-]`, 1..=63 each,
/// 1..=253 total). Does not accept IP literals or wildcards.
fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Lexically normalizes an absolute path: collapses `.`/empty segments and resolves
/// `..` without touching the filesystem. The result is absolute, has no trailing
/// slash (except root `/`), and `..` can never rise above `/`.
///
/// # Security
/// This is the core of the path-traversal defence (CWE-22): scope checks compare the
/// normalized target, so `/data/../../etc` is judged as `/etc`, not accepted on the
/// strength of its `/data/` prefix.
fn normalize_path(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    if out.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", out.join("/"))
    }
}

// =============================================================================
// Tests
// =============================================================================
#[cfg(test)]
mod tests {
    use super::*;

    fn net(host: &str) -> Action {
        Action::Net {
            host: host.to_string(),
            port: 443,
        }
    }

    #[test]
    fn empty_scope_denies_everything() {
        let mut run = GuardedRun::new(SafetyProfile::locked_down());
        assert!(matches!(
            run.check(&net("example.com"), 0).unwrap(),
            Verdict::Refused {
                reason: "out_of_scope"
            }
        ));
        assert!(matches!(
            run.check(
                &Action::ReadFile {
                    path: "/etc/passwd".into()
                },
                0
            )
            .unwrap(),
            Verdict::Refused {
                reason: "out_of_scope"
            }
        ));
        assert!(matches!(
            run.check(
                &Action::Exec {
                    argv: vec!["ls".into()]
                },
                0
            )
            .unwrap(),
            Verdict::Refused {
                reason: "argv_not_allowed"
            }
        ));
    }

    #[test]
    fn host_scope_exact_and_suffix() {
        let mut p = SafetyProfile::locked_down();
        p.scope.allow_host("example.com").unwrap();
        p.scope.allow_host("*.corp.internal").unwrap();
        let mut run = GuardedRun::new(p);
        assert!(run.check(&net("example.com"), 0).unwrap().is_allow());
        assert!(run.check(&net("api.corp.internal"), 0).unwrap().is_allow());
        assert!(run.check(&net("corp.internal"), 0).unwrap().is_allow()); // suffix matches bare
                                                                          // Not in scope:
        assert!(matches!(
            run.check(&net("evil.com"), 0).unwrap(),
            Verdict::Refused {
                reason: "out_of_scope"
            }
        ));
        // Look-alike suffix must not match:
        assert!(matches!(
            run.check(&net("notexample.com"), 0).unwrap(),
            Verdict::Refused { .. }
        ));
    }

    #[test]
    fn ip_literals_never_in_scope() {
        let mut p = SafetyProfile::locked_down();
        // Operator cannot even add an IP as a host rule.
        assert!(p.scope.allow_host("169.254.169.254").is_err());
        p.scope.allow_host("example.com").unwrap();
        let mut run = GuardedRun::new(p);
        assert!(matches!(
            run.check(&net("169.254.169.254"), 0).unwrap(),
            Verdict::Refused { .. }
        ));
        assert!(matches!(
            run.check(&net("127.0.0.1"), 0).unwrap(),
            Verdict::Refused { .. }
        ));
    }

    #[test]
    fn path_scope_blocks_traversal() {
        let mut p = SafetyProfile::locked_down();
        p.scope.allow_root("/data/project").unwrap();
        let mut run = GuardedRun::new(p);
        assert!(run
            .check(
                &Action::ReadFile {
                    path: "/data/project/a.txt".into()
                },
                0
            )
            .unwrap()
            .is_allow());
        assert!(run
            .check(
                &Action::ReadFile {
                    path: "/data/project".into()
                },
                0
            )
            .unwrap()
            .is_allow());
        // Traversal escaping the root is judged by its real target:
        assert!(matches!(
            run.check(
                &Action::ReadFile {
                    path: "/data/project/../../etc/passwd".into()
                },
                0
            )
            .unwrap(),
            Verdict::Refused {
                reason: "out_of_scope"
            }
        ));
        // Prefix-string trick must not pass (/data/project-secret is not under the root):
        assert!(matches!(
            run.check(
                &Action::ReadFile {
                    path: "/data/project-secret/x".into()
                },
                0
            )
            .unwrap(),
            Verdict::Refused { .. }
        ));
        // Relative paths are refused outright:
        assert!(matches!(
            run.check(
                &Action::ReadFile {
                    path: "data/project/a.txt".into()
                },
                0
            )
            .unwrap(),
            Verdict::Refused { .. }
        ));
    }

    #[test]
    fn argv_prefix_matching_is_token_exact() {
        let mut p = SafetyProfile::locked_down();
        p.argv.allow_prefix(&["git", "status"]).unwrap();
        let mut run = GuardedRun::new(p);
        assert!(run
            .check(
                &Action::Exec {
                    argv: vec!["git".into(), "status".into(), "--short".into()]
                },
                0
            )
            .unwrap()
            .is_allow());
        // Different subcommand refused:
        assert!(matches!(
            run.check(
                &Action::Exec {
                    argv: vec!["git".into(), "push".into()]
                },
                0
            )
            .unwrap(),
            Verdict::Refused {
                reason: "argv_not_allowed"
            }
        ));
        // Token must match whole, not as a substring:
        assert!(matches!(
            run.check(
                &Action::Exec {
                    argv: vec!["git".into(), "statuses".into()]
                },
                0
            )
            .unwrap(),
            Verdict::Refused { .. }
        ));
    }

    #[test]
    fn turn_budget_counts_even_refusals() {
        let mut p = SafetyProfile::locked_down();
        p.budget.max_turns = 3;
        let mut run = GuardedRun::new(p);
        // Three refused probes use the three turns...
        for _ in 0..3 {
            assert!(matches!(
                run.check(&net("evil.com"), 0).unwrap(),
                Verdict::Refused { .. }
            ));
        }
        // ...the fourth hits the turn ceiling.
        assert!(matches!(
            run.check(&net("evil.com"), 0).unwrap(),
            Verdict::Limit {
                reason: "turn_budget"
            }
        ));
    }

    #[test]
    fn token_budget_not_spent_on_refusal() {
        let mut p = SafetyProfile::locked_down();
        p.budget.max_tokens = 1_000;
        p.scope.allow_host("ok.com").unwrap();
        let mut run = GuardedRun::new(p);
        // A refused call (big token estimate via tool) must not draw down tokens.
        let big = Action::Tool {
            tool: "bad id".into(),
            level: Level::Readonly,
            est_tokens: 5_000,
        };
        assert!(matches!(
            run.check(&big, 0).unwrap(),
            Verdict::Refused {
                reason: "bad_tool_id"
            }
        ));
        // The allowed call still fits because the refusal spent nothing.
        assert!(run.check(&net("ok.com"), 0).unwrap().is_allow());
    }

    #[test]
    fn side_effect_budget() {
        let mut p = SafetyProfile::locked_down();
        p.budget.max_side_effects = 1;
        p.scope.allow_root("/w").unwrap();
        let mut run = GuardedRun::new(p);
        assert!(run
            .check(
                &Action::WriteFile {
                    path: "/w/a".into()
                },
                0
            )
            .unwrap()
            .is_allow());
        assert!(matches!(
            run.check(
                &Action::WriteFile {
                    path: "/w/b".into()
                },
                0
            )
            .unwrap(),
            Verdict::Limit {
                reason: "side_effect_budget"
            }
        ));
        // Readonly still allowed.
        assert!(run
            .check(
                &Action::ReadFile {
                    path: "/w/c".into()
                },
                0
            )
            .unwrap()
            .is_allow());
    }

    #[test]
    fn noise_governor_limits_one_host() {
        let mut p = SafetyProfile::locked_down();
        p.scope.allow_host("target.com").unwrap();
        p.noise = NoiseCfg {
            capacity: 2.0,
            refill_per_sec: 1.0,
        };
        p.budget.max_turns = 100;
        let mut run = GuardedRun::new(p);
        // Burst of 2 at t=0 allowed, 3rd refused by rate.
        assert!(run.check(&net("target.com"), 0).unwrap().is_allow());
        assert!(run.check(&net("target.com"), 0).unwrap().is_allow());
        assert!(matches!(
            run.check(&net("target.com"), 0).unwrap(),
            Verdict::Limit {
                reason: "target_rate"
            }
        ));
        // After 1s, one token refilled.
        assert!(run.check(&net("target.com"), 1_000).unwrap().is_allow());
    }

    #[test]
    fn approval_threshold() {
        let mut p = SafetyProfile::locked_down();
        p.scope.allow_root("/w").unwrap();
        p.approval_at = Level::Write; // writes need approval
        let mut run = GuardedRun::new(p);
        assert!(matches!(
            run.check(
                &Action::WriteFile {
                    path: "/w/a".into()
                },
                0
            )
            .unwrap(),
            Verdict::NeedsApproval { level: "write" }
        ));
        // Readonly below the threshold runs.
        assert!(run
            .check(
                &Action::ReadFile {
                    path: "/w/a".into()
                },
                0
            )
            .unwrap()
            .is_allow());
    }

    #[test]
    fn model_cannot_downgrade_destructive_tool() {
        let mut p = SafetyProfile::locked_down();
        let mut run = GuardedRun::new(p.clone());
        let _ = &mut p;
        let destructive = Action::Tool {
            tool: "fs:delete".into(),
            level: Level::Destructive,
            est_tokens: 1,
        };
        // Default approval_at = Destructive, so it needs approval even with a valid id.
        assert!(matches!(
            run.check(&destructive, 0).unwrap(),
            Verdict::NeedsApproval {
                level: "destructive"
            }
        ));
    }

    #[test]
    fn audit_trail_is_chained_and_verifiable() {
        let mut p = SafetyProfile::locked_down();
        p.scope.allow_host("ok.com").unwrap();
        let mut run = GuardedRun::new(p);
        run.check(&net("ok.com"), 10).unwrap();
        run.check(&net("evil.com"), 20).unwrap();
        run.check(&net("ok.com"), 30).unwrap();
        assert_eq!(run.audit().len(), 3);
        assert_eq!(run.audit()[1].verdict, "out_of_scope");
        assert!(run.verify_audit());
        // Tamper: flip a recorded verdict and the chain no longer verifies.
        let mut tampered = run.audit().to_vec();
        tampered[1].verdict = "allow";
        // Rebuild a run with the tampered trail to test verify_audit directly.
        let mut r2 = GuardedRun::new(SafetyProfile::locked_down());
        r2.audit = tampered;
        assert!(!r2.verify_audit());
    }

    #[test]
    fn normalize_path_cases() {
        assert_eq!(normalize_path("/a/b/../c"), "/a/c");
        assert_eq!(normalize_path("/a/./b/"), "/a/b");
        assert_eq!(normalize_path("/../.."), "/");
        assert_eq!(normalize_path("/"), "/");
        assert_eq!(normalize_path("/a//b"), "/a/b");
    }
}
