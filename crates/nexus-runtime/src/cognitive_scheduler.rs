//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/cognitive_scheduler.rs
// Purpose: Pluggable custom cognitive scheduler policies (fourth mode CAP-428, Domain XI,
//          2026-12-08). Slice selection, cycling and quorum voting are a trait
//          (`CognitiveScheduler`) instead of hard-coded heuristics. Policies plug in two ways:
//            - Rust plugins: any type implementing the trait, registered by name;
//            - WASM plugins: a WebAssembly module exporting
//                `score(slice: i32, step: i32, task: i32, router_milli: i32) -> i32`
//              run in the wasmi interpreter with no imports at all, a fuel cap per call and a
//              memory cap; the runtime picks the top-k slices by the returned scores.
//          Every plugin's output is validated by the registry before use.
//
// Inputs:  scheduler context (router scores, k, step, task hash), plugin code (UNTRUSTED for
//          WASM), votes for quorum.
// Outputs: selected slice indices; quorum answer.
// Security controls:
//   - WASM sandbox (NIST CM-7, CWE-94): modules with ANY import are refused (no host functions, no
//     WASI, no memory/table imports), so a plugin cannot touch files, network or the host; wasmi
//     validates the module; fuel per call (CWE-835 infinite loops end with OutOfFuel); store
//     limits (1 MiB memory, 1 instance) (CWE-400); module size <= 256 KiB.
//   - Output validation (CWE-20, CWE-129): indices must be < slices, unique, at most k; anything
//     else is refused (fail closed), never silently clamped.
// Dependencies: wasmi =2.0.5 (already pinned in the workspace for nexus-proxy; OSV 2026-12-08: no
//   advisories), serde.
// =============================================================================

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{Result, RuntimeError};

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("cognitive scheduler: {m}"))
}

/// Largest WASM plugin.
pub const MAX_MODULE_BYTES: usize = 256 * 1024;
/// Fuel per `score` call.
pub const FUEL_PER_CALL: u64 = 100_000;

/// What a scheduler sees for one decision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SchedContext {
    /// Router score per slice (finite).
    pub router_scores: Vec<f32>,
    /// Slices to run (1..=slices).
    pub k: usize,
    /// Decision counter (for cycling policies).
    pub step: u32,
    /// Hash of the task (for task-aware policies).
    pub task: u32,
}

/// A slice-selection / cycling / quorum policy.
pub trait CognitiveScheduler: Send {
    /// Slices to run for this step.
    fn select(&mut self, ctx: &SchedContext) -> Result<Vec<usize>>;
    /// Quorum over slice answers; default: strict majority, else None.
    fn quorum(&self, votes: &[(usize, String)]) -> Option<String> {
        let mut c: BTreeMap<&str, usize> = BTreeMap::new();
        for (_, v) in votes {
            *c.entry(v.as_str()).or_default() += 1;
        }
        c.into_iter()
            .find(|(_, n)| *n * 2 > votes.len())
            .map(|(v, _)| v.to_string())
    }
}

/// Built-in: the k best router scores (ties by index).
pub struct TopK;

impl CognitiveScheduler for TopK {
    fn select(&mut self, ctx: &SchedContext) -> Result<Vec<usize>> {
        Ok(top_k(
            &ctx.router_scores
                .iter()
                .map(|s| *s as f64)
                .collect::<Vec<_>>(),
            ctx.k,
        ))
    }
}

/// Built-in: cycles through all slices k at a time (step-driven rotation).
pub struct RoundRobin;

impl CognitiveScheduler for RoundRobin {
    fn select(&mut self, ctx: &SchedContext) -> Result<Vec<usize>> {
        let n = ctx.router_scores.len();
        Ok((0..ctx.k)
            .map(|i| (ctx.step as usize * ctx.k + i) % n)
            .collect())
    }
}

fn top_k(scores: &[f64], k: usize) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..scores.len()).collect();
    idx.sort_by(|a, b| scores[*b].total_cmp(&scores[*a]).then(a.cmp(b)));
    idx.truncate(k);
    idx
}

/// A WASM scheduler plugin (sandboxed, see the file header).
pub struct WasmScheduler {
    engine: wasmi::Engine,
    module: wasmi::Module,
}

struct Limits(wasmi::StoreLimits);

impl WasmScheduler {
    /// Validates and compiles `wasm`. Refuses modules with any import or without
    /// `score(i32, i32, i32, i32) -> i32`.
    pub fn compile(wasm: &[u8]) -> Result<Self> {
        if wasm.len() > MAX_MODULE_BYTES {
            return Err(bad("module above 256 KiB"));
        }
        let mut cfg = wasmi::Config::default();
        cfg.consume_fuel(true);
        let engine = wasmi::Engine::new(&cfg);
        // SECURITY: wasmi validates the module before use (CWE-20).
        let module =
            wasmi::Module::new(&engine, wasm).map_err(|_| bad("module failed validation"))?;
        // SECURITY: no imports at all: the plugin has no way to reach the host (NIST CM-7).
        if module.imports().next().is_some() {
            return Err(bad("scheduler plugins may not import anything"));
        }
        let s = Self { engine, module };
        // Type check the export once.
        s.call_score(0, 0, 0, 0)?;
        Ok(s)
    }

    fn call_score(&self, slice: i32, step: i32, task: i32, router_milli: i32) -> Result<i32> {
        let limits = wasmi::StoreLimitsBuilder::new()
            .memory_size(1 << 20)
            .instances(1)
            .tables(1)
            .table_elements(1024)
            .build();
        // SECURITY: fresh store per call: no state carried between decisions.
        let mut store = wasmi::Store::new(&self.engine, Limits(limits));
        store.limiter(|h| &mut h.0);
        store.set_fuel(FUEL_PER_CALL).map_err(|_| bad("fuel"))?;
        let linker: wasmi::Linker<Limits> = wasmi::Linker::new(&self.engine);
        let inst = linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|_| bad("instantiation failed"))?;
        let f = inst
            .get_typed_func::<(i32, i32, i32, i32), i32>(&store, "score")
            .map_err(|_| bad("missing export score(i32,i32,i32,i32)->i32"))?;
        f.call(&mut store, (slice, step, task, router_milli))
            .map_err(|e| {
                if matches!(e.as_trap_code(), Some(wasmi::TrapCode::OutOfFuel)) {
                    bad("plugin ran out of fuel")
                } else {
                    bad("plugin trapped")
                }
            })
    }
}

impl CognitiveScheduler for WasmScheduler {
    fn select(&mut self, ctx: &SchedContext) -> Result<Vec<usize>> {
        let mut scores = Vec::with_capacity(ctx.router_scores.len());
        for (i, s) in ctx.router_scores.iter().enumerate() {
            let milli = (s * 1000.0).clamp(i32::MIN as f32, i32::MAX as f32) as i32;
            scores.push(f64::from(self.call_score(
                i as i32,
                ctx.step as i32,
                ctx.task as i32,
                milli,
            )?));
        }
        Ok(top_k(&scores, ctx.k))
    }
}

/// Environment variable naming the folder of the operator's WASM schedulers (`<name>.wasm`).
pub const SCHEDULER_DIR_VAR: &str = "NEXUS_SCHEDULER_DIR";

/// The order in which a data sweep visits its slices when a request names a scheduler: the scheduler is asked for up
/// to `k` of the slices not yet visited, step by step, until all are taken. `scores` are the router scores (the
/// slices' BM25 scores). `name` is `top_k`, `round_robin` or a `<name>.wasm` in [`SCHEDULER_DIR_VAR`]; a plugin
/// sees each slice as its position among those not yet visited. SECURITY: a request can only name a plugin, never
/// send one, and the name cannot leave the folder (CWE-22, CWE-94).
pub fn sweep_order(name: &str, scores: &[f32], k: usize, task: u32) -> Result<Vec<u32>> {
    let mut registry = SchedulerRegistry::with_builtins();
    if !registry.plugins.contains_key(name) {
        let plain = !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        if !plain {
            return Err(bad("a scheduler name is a-z, 0-9, _ or -"));
        }
        let dir = std::env::var_os(SCHEDULER_DIR_VAR).ok_or_else(|| bad("unknown scheduler"))?;
        let path = std::path::Path::new(&dir).join(format!("{name}.wasm"));
        let mut wasm = Vec::new();
        std::fs::File::open(path)
            .and_then(|f| {
                use std::io::Read;
                f.take(MAX_MODULE_BYTES as u64 + 1).read_to_end(&mut wasm)
            })
            .map_err(|_| bad("unknown scheduler"))?;
        registry.register(name, Box::new(WasmScheduler::compile(&wasm)?))?;
    }
    let mut left: Vec<usize> = (0..scores.len()).collect();
    let mut order = Vec::with_capacity(left.len());
    let mut step = 0;
    while !left.is_empty() {
        let ctx = SchedContext {
            router_scores: left.iter().map(|&i| scores[i]).collect(),
            k: k.clamp(1, left.len()),
            step,
            task,
        };
        let chosen = registry.select(name, &ctx)?;
        order.extend(chosen.iter().map(|&j| left[j] as u32));
        let mut taken = chosen;
        taken.sort_unstable_by(|a, b| b.cmp(a));
        for j in taken {
            left.remove(j);
        }
        step += 1;
    }
    Ok(order)
}

/// Named schedulers; validates every decision.
#[derive(Default)]
pub struct SchedulerRegistry {
    plugins: BTreeMap<String, Box<dyn CognitiveScheduler>>,
}

impl SchedulerRegistry {
    /// Registry with the built-ins `top_k` and `round_robin`.
    pub fn with_builtins() -> Self {
        let mut r = Self::default();
        r.plugins.insert("top_k".into(), Box::new(TopK));
        r.plugins.insert("round_robin".into(), Box::new(RoundRobin));
        r
    }

    /// Registers a plugin under `name` (`[a-z0-9_.:-]{1,64}`, at most 64 plugins).
    pub fn register(&mut self, name: &str, p: Box<dyn CognitiveScheduler>) -> Result<()> {
        if !crate::telemetry_bus::valid_name(name)
            || (self.plugins.len() >= 64 && !self.plugins.contains_key(name))
        {
            return Err(bad("bad plugin name or too many plugins"));
        }
        self.plugins.insert(name.into(), p);
        Ok(())
    }

    /// Runs plugin `name` and validates its choice.
    pub fn select(&mut self, name: &str, ctx: &SchedContext) -> Result<Vec<usize>> {
        let n = ctx.router_scores.len();
        if n == 0
            || n > 4096
            || ctx.k == 0
            || ctx.k > n
            || ctx.router_scores.iter().any(|s| !s.is_finite())
        {
            return Err(bad("1..=4096 finite router scores and 1 <= k <= slices"));
        }
        let p = self
            .plugins
            .get_mut(name)
            .ok_or_else(|| bad("unknown scheduler"))?;
        let sel = p.select(ctx)?;
        // SECURITY: validate plugin output (CWE-20, CWE-129).
        let mut seen = std::collections::BTreeSet::new();
        if sel.is_empty() || sel.len() > ctx.k || sel.iter().any(|i| *i >= n || !seen.insert(*i)) {
            return Err(bad("plugin returned an invalid slice set"));
        }
        Ok(sel)
    }

    /// Quorum through plugin `name`.
    pub fn quorum(&self, name: &str, votes: &[(usize, String)]) -> Result<Option<String>> {
        Ok(self
            .plugins
            .get(name)
            .ok_or_else(|| bad("unknown scheduler"))?
            .quorum(votes))
    }
}
