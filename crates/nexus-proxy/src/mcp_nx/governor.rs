// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/governor.rs
// Purpose: Call governance for MCP-NX tools:
//          - `RateGovernor`: per-tool and per-server token buckets, allocated only
//            after the tool is found in the registry, so random fake tool names cannot
//            grow limiter memory (CAP-298).
//          - `CircuitBreaker`: per-server sliding window of outcomes and latencies;
//            opens on a high failure rate or a p95 over the limit, half-opens after a
//            cooldown, closes on a good probe (CAP-304).
//          - `StdioSupervisor`: notices a crashed stdio MCP worker, respawns it with a
//            sanitized environment, re-runs discovery and swaps the server's tools into
//            the registry atomically; if re-discovery fails the old registry is kept
//            (CAP-304).
// Inputs:  tool ids (untrusted until resolved), outcomes, clock values.
// Outputs: allow/refuse verdicts, restart reports.
// Security controls:
//   - CWE-770 / CWE-400: bounded bucket map; unknown tools never allocate.
//   - NIST SC-5 (DoS protection): rate ceilings per tool and per server.
//   - Fail closed: an open breaker refuses calls instead of queueing them.
//   - Restarts are capped (no crash loop); children get the sanitized env from proc.rs.
// Dependencies: std only (+ sibling modules).
// =============================================================================

use super::catalog::{ToolRegistry, ToolSpec};
use super::{McpNxError, Result};
use std::collections::{BTreeMap, VecDeque};
use std::process::{Child, Command, Stdio};

/// Token bucket settings.
#[derive(Debug, Clone, Copy)]
pub struct BucketCfg {
    /// Bucket size (burst).
    pub capacity: f64,
    /// Tokens added per second.
    pub refill_per_sec: f64,
}

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last_ms: u64,
}

impl Bucket {
    fn refill(&mut self, cfg: BucketCfg, now_ms: u64) {
        let dt = now_ms.saturating_sub(self.last_ms) as f64 / 1000.0;
        self.tokens = (self.tokens + dt * cfg.refill_per_sec).min(cfg.capacity);
        self.last_ms = now_ms;
    }
}

/// Most buckets held (tools + servers).
pub const MAX_BUCKETS: usize = 16_384;

/// Per-tool and per-server rate limiter.
#[derive(Debug, Clone)]
pub struct RateGovernor {
    tool_cfg: BucketCfg,
    server_cfg: BucketCfg,
    buckets: BTreeMap<String, Bucket>,
}

impl RateGovernor {
    /// New governor.
    pub fn new(tool_cfg: BucketCfg, server_cfg: BucketCfg) -> Self {
        Self {
            tool_cfg,
            server_cfg,
            buckets: BTreeMap::new(),
        }
    }

    /// Number of live buckets (for memory checks).
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    /// Takes one token from the tool's and the server's bucket.
    ///
    /// # Security
    /// The id is resolved against the registry FIRST; an unknown tool is refused before
    /// any bucket exists (CWE-770). Both buckets are checked before either is charged, so
    /// a refused call costs nothing.
    pub fn acquire(&mut self, registry: &ToolRegistry, tool: &str, now_ms: u64) -> Result<()> {
        let spec = registry.resolve(tool)?;
        let tk = format!("t/{}", spec.id());
        let sk = format!("s/{}", spec.server);
        let new_needed = [&tk, &sk]
            .iter()
            .filter(|k| !self.buckets.contains_key(k.as_str()))
            .count();
        if self.buckets.len() + new_needed > MAX_BUCKETS {
            return Err(McpNxError::Limit("rate bucket count".into()));
        }
        let (tc, sc) = (self.tool_cfg, self.server_cfg);
        self.buckets
            .entry(tk.clone())
            .or_insert(Bucket {
                tokens: tc.capacity,
                last_ms: now_ms,
            })
            .refill(tc, now_ms);
        self.buckets
            .entry(sk.clone())
            .or_insert(Bucket {
                tokens: sc.capacity,
                last_ms: now_ms,
            })
            .refill(sc, now_ms);
        if self.buckets[&tk].tokens < 1.0 {
            return Err(McpNxError::Limit(format!(
                "rate limit for tool {}",
                spec.id()
            )));
        }
        if self.buckets[&sk].tokens < 1.0 {
            return Err(McpNxError::Limit(format!(
                "rate limit for server {}",
                spec.server
            )));
        }
        self.buckets.get_mut(&tk).expect("present").tokens -= 1.0;
        self.buckets.get_mut(&sk).expect("present").tokens -= 1.0;
        Ok(())
    }
}

/// Circuit breaker state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    /// Calls flow.
    Closed,
    /// Calls refused until `until_ms`.
    Open {
        /// When the breaker half-opens.
        until_ms: u64,
    },
    /// One probe call is allowed.
    HalfOpen,
}

/// Per-server circuit breaker over a sliding window.
#[derive(Debug, Clone)]
pub struct CircuitBreaker {
    window: VecDeque<(bool, u64)>,
    /// Window length (calls).
    pub window_len: usize,
    /// Fewest samples before the breaker may trip.
    pub min_samples: usize,
    /// Failure ratio that trips the breaker.
    pub max_failure_rate: f64,
    /// p95 latency (ms) that trips the breaker.
    pub max_p95_ms: u64,
    /// How long the breaker stays open.
    pub cooldown_ms: u64,
    state: BreakerState,
    probe_in_flight: bool,
}

impl CircuitBreaker {
    /// New closed breaker.
    pub fn new(
        window_len: usize,
        min_samples: usize,
        max_failure_rate: f64,
        max_p95_ms: u64,
        cooldown_ms: u64,
    ) -> Self {
        Self {
            window: VecDeque::new(),
            window_len: window_len.clamp(1, 10_000),
            min_samples: min_samples.max(1),
            max_failure_rate,
            max_p95_ms,
            cooldown_ms,
            state: BreakerState::Closed,
            probe_in_flight: false,
        }
    }

    /// Current state (after applying the clock).
    pub fn state(&mut self, now_ms: u64) -> BreakerState {
        if let BreakerState::Open { until_ms } = self.state {
            if now_ms >= until_ms {
                self.state = BreakerState::HalfOpen;
                self.probe_in_flight = false;
            }
        }
        self.state
    }

    /// Asks to start a call.
    pub fn allow(&mut self, now_ms: u64) -> Result<()> {
        match self.state(now_ms) {
            BreakerState::Closed => Ok(()),
            BreakerState::Open { .. } => Err(McpNxError::Refused("server circuit is open".into())),
            BreakerState::HalfOpen if !self.probe_in_flight => {
                self.probe_in_flight = true;
                Ok(())
            }
            BreakerState::HalfOpen => Err(McpNxError::Refused(
                "server circuit is half-open; probe in flight".into(),
            )),
        }
    }

    /// p95 latency of the window (nearest-rank), 0 when empty.
    pub fn p95_ms(&self) -> u64 {
        let mut l: Vec<u64> = self.window.iter().map(|x| x.1).collect();
        if l.is_empty() {
            return 0;
        }
        l.sort_unstable();
        let rank = ((0.95 * l.len() as f64).ceil() as usize).clamp(1, l.len());
        l[rank - 1]
    }

    /// Records the outcome of a call.
    pub fn record(&mut self, ok: bool, latency_ms: u64, now_ms: u64) {
        if self.state(now_ms) == BreakerState::HalfOpen {
            self.probe_in_flight = false;
            if ok && latency_ms <= self.max_p95_ms {
                self.state = BreakerState::Closed;
                self.window.clear();
            } else {
                self.state = BreakerState::Open {
                    until_ms: now_ms + self.cooldown_ms,
                };
            }
            return;
        }
        self.window.push_back((ok, latency_ms));
        while self.window.len() > self.window_len {
            self.window.pop_front();
        }
        if self.window.len() >= self.min_samples {
            let fails = self.window.iter().filter(|x| !x.0).count() as f64;
            if fails / self.window.len() as f64 >= self.max_failure_rate
                || self.p95_ms() > self.max_p95_ms
            {
                self.state = BreakerState::Open {
                    until_ms: now_ms + self.cooldown_ms,
                };
            }
        }
    }
}

/// What a supervisor check did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuperviseOutcome {
    /// Worker is running.
    Alive,
    /// Worker had exited; it was respawned and the registry now holds the new tools.
    Restarted {
        /// Tools registered after re-discovery.
        tools: usize,
    },
    /// Worker was respawned but re-discovery failed; the previous registry was kept.
    RolledBack,
}

/// Supervises one stdio MCP worker.
pub struct StdioSupervisor {
    server: String,
    program: String,
    args: Vec<String>,
    env: Vec<(String, String)>,
    child: Option<Child>,
    /// Restarts so far.
    pub restarts: u32,
    /// Restart cap (no crash loop).
    pub max_restarts: u32,
}

impl StdioSupervisor {
    /// New supervisor; `env` should come from `proc::sanitized_child_env`.
    pub fn new(
        server: &str,
        program: &str,
        args: &[&str],
        env: Vec<(String, String)>,
        max_restarts: u32,
    ) -> Self {
        Self {
            server: server.into(),
            program: program.into(),
            args: args.iter().map(|s| s.to_string()).collect(),
            env,
            child: None,
            restarts: 0,
            max_restarts,
        }
    }

    fn spawn(&mut self) -> Result<()> {
        // SECURITY: no shell; cleared environment plus the sanitized allow-list (CWE-78, CWE-526).
        let child = Command::new(&self.program)
            .args(&self.args)
            .env_clear()
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| McpNxError::Io("could not start MCP worker".into()))?;
        self.child = Some(child);
        Ok(())
    }

    /// Starts the worker.
    pub fn start(&mut self) -> Result<()> {
        self.spawn()
    }

    /// OS process id of the current worker.
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    /// Checks the worker; if it exited, respawns it and re-discovers its tools.
    ///
    /// `rediscover` returns the server's tool list from the fresh worker. The registry
    /// is changed only if every new spec registers; otherwise it is left exactly as it
    /// was (atomic swap on a clone).
    pub fn check(
        &mut self,
        registry: &mut ToolRegistry,
        rediscover: impl FnOnce() -> Result<Vec<ToolSpec>>,
    ) -> Result<SuperviseOutcome> {
        let exited = match self.child.as_mut() {
            None => true,
            Some(c) => c
                .try_wait()
                .map_err(|_| McpNxError::Io("wait failed".into()))?
                .is_some(),
        };
        if !exited {
            return Ok(SuperviseOutcome::Alive);
        }
        if self.restarts >= self.max_restarts {
            return Err(McpNxError::Limit("worker restart cap reached".into()));
        }
        self.restarts += 1;
        self.spawn()?;
        let specs = match rediscover() {
            Ok(s) => s,
            Err(_) => return Ok(SuperviseOutcome::RolledBack),
        };
        let mut next = registry.clone();
        next.remove_server(&self.server);
        for s in specs {
            if s.server != self.server || next.register(s).is_err() {
                return Ok(SuperviseOutcome::RolledBack);
            }
        }
        let tools = next.all().filter(|s| s.server == self.server).count();
        *registry = next;
        Ok(SuperviseOutcome::Restarted { tools })
    }
}

impl Drop for StdioSupervisor {
    fn drop(&mut self) {
        if let Some(c) = self.child.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
