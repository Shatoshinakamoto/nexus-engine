// =============================================================================
// Security references in this file: NIST AC-3, CWE-345, CWE-20, CWE-400, CWE-94 (cited in the comments below).
//
// File: crates/nexus-proxy/src/mcp_nx/macros.rs
// Purpose: CAP-320 workflow recorder: turn a verified interactive tool session into a
//          parameterized, replayable DAG macro (`nxmacro/1`). The same JSON format is
//          produced and read by NEXUS Desktop (claude-ui/src/shared/macros.ts), which
//          shows the macro as a task DAG with a parameter form and a one-click Run.
//            - `Recorder` keeps only calls that passed the gate AND succeeded; a call
//              whose arguments `$ref` an earlier call's output artifact is rewritten to
//              `step:<id>#...` and gets a dependency edge.
//            - `Recorder::finish` replaces chosen literal values with `{{param}}`
//              placeholders, pins every tool's schema fingerprint and seals the body
//              with SHA-256.
//            - `Macro::parse` refuses a broken seal, unknown format, bad ids,
//              references to later/unknown steps (so the graph is acyclic), undefined
//              parameters and oversized macros.
//            - `Macro::run` instantiates parameters and replays the steps in order.
//              Every step goes through the full pre-execution gate again and the tool's
//              current schema must still match the recorded pin, so a macro is never a
//              way around policy or a rug-pulled tool.
// Inputs:  recorded tool calls; macro JSON from disk or the desktop (untrusted).
// Outputs: Macro JSON; step results.
// Security controls: NIST AC-3 / SI-10 (re-gated replay), CWE-345 (seal + schema pins),
//   CWE-20 (strict parse), CWE-400 (step/param/size caps), CWE-94 (placeholders are
//   substituted as JSON values, never evaluated).
// Dependencies: serde_json, sibling gate/pipe/pinning/catalog modules.
// =============================================================================

use super::catalog::ToolRegistry;
use super::gate::{self, GateCtx, GateVerdict, ToolCall};
use super::pinning::fingerprint;
use super::pipe::PipeBroker;
use super::{sha256_hex, valid_ident, McpNxError, Result};
use crate::cache::canonicalize_json_value;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Format tag.
pub const FORMAT: &str = "nxmacro/1";
/// Most steps.
pub const MAX_STEPS: usize = 256;
/// Most parameters.
pub const MAX_PARAMS: usize = 32;
/// Largest macro JSON.
pub const MAX_MACRO_BYTES: usize = 1024 * 1024;

/// One recorded step.
#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    /// `s1`, `s2`, ...
    pub id: String,
    /// `server:tool`.
    pub tool: String,
    /// Arguments with `{{param}}` placeholders and `step:` refs.
    pub args: Value,
    /// Steps this one needs first.
    pub after: Vec<String>,
}

/// A parameterized macro.
#[derive(Debug, Clone, PartialEq)]
pub struct Macro {
    /// Name.
    pub name: String,
    /// Parameter names, with defaults (Null = required).
    pub params: BTreeMap<String, Value>,
    /// Steps in recorded order (a valid topological order).
    pub steps: Vec<Step>,
    /// Tool id -> schema fingerprint at record time.
    pub pins: BTreeMap<String, String>,
}

/// Records verified calls.
#[derive(Default)]
pub struct Recorder {
    steps: Vec<Step>,
    outputs: BTreeMap<String, String>,
}

fn rewrite_refs(v: &mut Value, outputs: &BTreeMap<String, String>, after: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            if m.len() == 1 {
                if let Some(Value::String(r)) = m.get("$ref") {
                    let (handle, rest) =
                        r.split_once('#').map_or((r.as_str(), ""), |(h, x)| (h, x));
                    if let Some(step) = outputs.get(handle) {
                        after.insert(step.clone());
                        let new = if rest.is_empty() {
                            format!("step:{step}")
                        } else {
                            format!("step:{step}#{rest}")
                        };
                        m.insert("$ref".into(), Value::String(new));
                    }
                    return;
                }
            }
            for x in m.values_mut() {
                rewrite_refs(x, outputs, after);
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| rewrite_refs(x, outputs, after)),
        _ => {}
    }
}

fn parameterize(v: &mut Value, lits: &[(String, Value)]) {
    for (name, lit) in lits {
        if v == lit {
            *v = Value::String(format!("{{{{{name}}}}}"));
            return;
        }
    }
    match v {
        Value::Object(m) => m.values_mut().for_each(|x| parameterize(x, lits)),
        Value::Array(a) => a.iter_mut().for_each(|x| parameterize(x, lits)),
        _ => {}
    }
}

impl Recorder {
    /// New, empty recorder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one call. Only gate-admitted calls that succeeded are kept (`verdict` is
    /// the gate's verdict; `ok` the tool result; `output_handle` the staged output).
    pub fn record(
        &mut self,
        verdict: &GateVerdict,
        original_args: &Value,
        ok: bool,
        output_handle: Option<&str>,
    ) -> Result<Option<String>> {
        if !ok {
            return Ok(None);
        }
        if self.steps.len() >= MAX_STEPS {
            return Err(McpNxError::Limit("macro steps".into()));
        }
        let id = format!("s{}", self.steps.len() + 1);
        let mut args = original_args.clone();
        let mut after = BTreeSet::new();
        rewrite_refs(&mut args, &self.outputs, &mut after);
        self.steps.push(Step {
            id: id.clone(),
            tool: verdict.tool_id.clone(),
            args,
            after: after.into_iter().collect(),
        });
        if let Some(h) = output_handle {
            self.outputs.insert(h.to_string(), id.clone());
        }
        Ok(Some(id))
    }

    /// Finishes the recording: literals become parameters, tools are pinned.
    pub fn finish(
        self,
        name: &str,
        params: &[(String, Value)],
        registry: &ToolRegistry,
    ) -> Result<Macro> {
        if !valid_ident(name)
            || params.len() > MAX_PARAMS
            || params.iter().any(|(p, _)| !valid_ident(p))
        {
            return Err(McpNxError::Invalid("macro or parameter name".into()));
        }
        let mut steps = self.steps;
        for s in &mut steps {
            parameterize(&mut s.args, params);
        }
        let mut pins = BTreeMap::new();
        for s in &steps {
            let spec = registry
                .get(&s.tool)
                .ok_or_else(|| McpNxError::NotFound(s.tool.clone()))?;
            pins.insert(s.tool.clone(), fingerprint(spec));
        }
        Ok(Macro {
            name: name.into(),
            params: params
                .iter()
                .map(|(p, _)| (p.clone(), Value::Null))
                .collect(),
            steps,
            pins,
        })
    }
}

fn placeholders(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::String(s) => {
            let mut rest = s.as_str();
            while let Some(i) = rest.find("{{") {
                let Some(j) = rest[i..].find("}}") else { break };
                out.insert(rest[i + 2..i + j].to_string());
                rest = &rest[i + j + 2..];
            }
        }
        Value::Object(m) => m.values().for_each(|x| placeholders(x, out)),
        Value::Array(a) => a.iter().for_each(|x| placeholders(x, out)),
        _ => {}
    }
}

fn substitute(v: &Value, params: &BTreeMap<String, Value>) -> Result<Value> {
    Ok(match v {
        Value::String(s) => {
            // A whole-string placeholder takes the parameter's JSON value as is.
            if let Some(name) = s
                .strip_prefix("{{")
                .and_then(|x| x.strip_suffix("}}"))
                .filter(|n| !n.contains("{{"))
            {
                return params
                    .get(name)
                    .cloned()
                    .ok_or_else(|| McpNxError::Invalid(format!("parameter {name} missing")));
            }
            let mut out = String::new();
            let mut rest = s.as_str();
            while let Some(i) = rest.find("{{") {
                let Some(j) = rest[i..].find("}}") else { break };
                out.push_str(&rest[..i]);
                let name = &rest[i + 2..i + j];
                match params.get(name) {
                    Some(Value::String(x)) => out.push_str(x),
                    Some(Value::Number(n)) => out.push_str(&n.to_string()),
                    Some(Value::Bool(b)) => out.push_str(&b.to_string()),
                    _ => {
                        return Err(McpNxError::Invalid(format!(
                            "parameter {name} cannot be inlined"
                        )))
                    }
                }
                rest = &rest[i + j + 2..];
            }
            out.push_str(rest);
            Value::String(out)
        }
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, x)| Ok((k.clone(), substitute(x, params)?)))
                .collect::<Result<Map<_, _>>>()?,
        ),
        Value::Array(a) => Value::Array(
            a.iter()
                .map(|x| substitute(x, params))
                .collect::<Result<_>>()?,
        ),
        other => other.clone(),
    })
}

fn bind_steps(v: &Value, outputs: &BTreeMap<String, String>) -> Result<Value> {
    Ok(match v {
        Value::Object(m)
            if m.len() == 1
                && m.get("$ref")
                    .and_then(Value::as_str)
                    .is_some_and(|r| r.starts_with("step:")) =>
        {
            let r = m["$ref"].as_str().unwrap_or("");
            let body = &r[5..];
            let (step, rest) = body.split_once('#').map_or((body, ""), |(s, x)| (s, x));
            let h = outputs
                .get(step)
                .ok_or_else(|| McpNxError::Invalid(format!("step {step} has no output")))?;
            json!({"$ref": if rest.is_empty() { h.clone() } else { format!("{h}#{rest}") }})
        }
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, x)| Ok((k.clone(), bind_steps(x, outputs)?)))
                .collect::<Result<Map<_, _>>>()?,
        ),
        Value::Array(a) => Value::Array(
            a.iter()
                .map(|x| bind_steps(x, outputs))
                .collect::<Result<_>>()?,
        ),
        other => other.clone(),
    })
}

/// Result of one replayed step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepRun {
    /// Step id.
    pub id: String,
    /// Tool.
    pub tool: String,
    /// Output artifact handle.
    pub output: String,
}

impl Macro {
    fn body(&self) -> Value {
        let steps: Vec<Value> = self
            .steps
            .iter()
            .map(|s| json!({"id": s.id, "tool": s.tool, "args": s.args, "after": s.after}))
            .collect();
        canonicalize_json_value(
            &json!({"format": FORMAT, "name": self.name, "params": self.params, "steps": steps, "pins": self.pins}),
        )
    }

    /// Sealed JSON form (the desktop reads and writes the same shape).
    pub fn to_json(&self) -> Value {
        let body = self.body();
        let seal = sha256_hex(body.to_string().as_bytes());
        json!({"macro": body, "sha256": seal})
    }

    /// Parses and validates sealed macro JSON.
    ///
    /// # Errors
    /// `Limit`, `Integrity` (seal), `Invalid` (shape, ids, refs, params).
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MACRO_BYTES {
            return Err(McpNxError::Limit("macro size".into()));
        }
        let v: Value = serde_json::from_slice(bytes)
            .map_err(|_| McpNxError::Invalid("macro is not JSON".into()))?;
        let body = v
            .get("macro")
            .ok_or_else(|| McpNxError::Invalid("macro body".into()))?;
        // SECURITY: integrity seal before any field is trusted (CWE-345).
        if v.get("sha256").and_then(Value::as_str)
            != Some(sha256_hex(canonicalize_json_value(body).to_string().as_bytes()).as_str())
        {
            return Err(McpNxError::Integrity("macro seal mismatch".into()));
        }
        let bad = |m: &str| McpNxError::Invalid(m.to_string());
        if body.get("format").and_then(Value::as_str) != Some(FORMAT) {
            return Err(bad("macro format"));
        }
        let name = body
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| valid_ident(n))
            .ok_or_else(|| bad("macro name"))?;
        let params: BTreeMap<String, Value> = body
            .get("params")
            .and_then(Value::as_object)
            .ok_or_else(|| bad("params"))?
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if params.len() > MAX_PARAMS || params.keys().any(|k| !valid_ident(k)) {
            return Err(bad("params"));
        }
        let pins: BTreeMap<String, String> = body
            .get("pins")
            .and_then(Value::as_object)
            .ok_or_else(|| bad("pins"))?
            .iter()
            .map(|(k, v)| Ok((k.clone(), v.as_str().ok_or_else(|| bad("pin"))?.to_string())))
            .collect::<Result<_>>()?;
        let raw = body
            .get("steps")
            .and_then(Value::as_array)
            .ok_or_else(|| bad("steps"))?;
        if raw.is_empty() || raw.len() > MAX_STEPS {
            return Err(bad("step count"));
        }
        let mut seen = BTreeSet::new();
        let mut used = BTreeSet::new();
        let mut steps = Vec::new();
        for s in raw {
            let id = s
                .get("id")
                .and_then(Value::as_str)
                .filter(|i| valid_ident(i))
                .ok_or_else(|| bad("step id"))?;
            let tool = s
                .get("tool")
                .and_then(Value::as_str)
                .filter(|t| super::catalog::valid_tool_id(t))
                .ok_or_else(|| bad("step tool"))?;
            if !pins.contains_key(tool) {
                return Err(bad("step tool is not pinned"));
            }
            let after: Vec<String> = s
                .get("after")
                .and_then(Value::as_array)
                .ok_or_else(|| bad("after"))?
                .iter()
                .map(|x| x.as_str().map(str::to_string).ok_or_else(|| bad("after")))
                .collect::<Result<_>>()?;
            // SECURITY: a step may only depend on EARLIER steps, so the graph is acyclic.
            if after.iter().any(|a| !seen.contains(a)) {
                return Err(bad("step depends on an unknown or later step"));
            }
            let args = s.get("args").cloned().ok_or_else(|| bad("args"))?;
            let mut refs = BTreeSet::new();
            collect_step_refs(&args, &mut refs);
            if refs.iter().any(|r| !after.contains(r)) {
                return Err(bad("step: reference without a dependency"));
            }
            placeholders(&args, &mut used);
            if !seen.insert(id.to_string()) {
                return Err(bad("duplicate step id"));
            }
            steps.push(Step {
                id: id.into(),
                tool: tool.into(),
                args,
                after,
            });
        }
        if let Some(u) = used.iter().find(|u| !params.contains_key(*u)) {
            return Err(McpNxError::Invalid(format!("undefined parameter {u}")));
        }
        Ok(Self {
            name: name.into(),
            params,
            steps,
            pins,
        })
    }

    /// Replays the macro: every step is re-gated, pins must match, outputs are staged.
    ///
    /// `ctx_for` builds the gate context around the broker for each step (the broker
    /// is handed back mutably to stage outputs); `exec` runs an admitted call.
    pub fn run(
        &self,
        params: &BTreeMap<String, Value>,
        registry: &ToolRegistry,
        broker: &mut PipeBroker,
        gate_ctx: &dyn Fn(
            &ToolRegistry,
            &PipeBroker,
            &ToolCall,
        ) -> std::result::Result<GateVerdict, gate::GateRefusal>,
        exec: &mut dyn FnMut(&GateVerdict) -> Result<Vec<u8>>,
    ) -> Result<Vec<StepRun>> {
        let mut full = self.params.clone();
        for (k, v) in params {
            if !full.contains_key(k) {
                return Err(McpNxError::Invalid(format!("unknown parameter {k}")));
            }
            full.insert(k.clone(), v.clone());
        }
        if let Some((k, _)) = full.iter().find(|(_, v)| v.is_null()) {
            return Err(McpNxError::Invalid(format!("parameter {k} missing")));
        }
        let mut outputs = BTreeMap::new();
        let mut runs = Vec::new();
        for s in &self.steps {
            let spec = registry
                .get(&s.tool)
                .ok_or_else(|| McpNxError::NotFound(s.tool.clone()))?;
            // SECURITY: the tool must be exactly the one that was recorded (rug-pull defence).
            if self.pins.get(&s.tool) != Some(&fingerprint(spec)) {
                return Err(McpNxError::Refused(format!(
                    "{} changed since the macro was recorded",
                    s.tool
                )));
            }
            let args = bind_steps(&substitute(&s.args, &full)?, &outputs)?;
            let call = ToolCall {
                name: s.tool.clone(),
                args,
                binary_handles: vec![],
            };
            let v = gate_ctx(registry, broker, &call).map_err(|r| {
                McpNxError::Refused(format!("step {} refused at {}", s.id, r.stage))
            })?;
            let out = exec(&v)?;
            let h = broker.stage(&s.tool, out, true)?;
            outputs.insert(s.id.clone(), h.clone());
            runs.push(StepRun {
                id: s.id.clone(),
                tool: s.tool.clone(),
                output: h,
            });
        }
        Ok(runs)
    }
}

fn collect_step_refs(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            if let Some(r) = m
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|r| r.strip_prefix("step:"))
            {
                out.insert(r.split('#').next().unwrap_or("").to_string());
            }
            m.values().for_each(|x| collect_step_refs(x, out));
        }
        Value::Array(a) => a.iter().for_each(|x| collect_step_refs(x, out)),
        _ => {}
    }
}

/// Convenience for `Macro::run`: the standard gate over a session's state.
pub fn standard_gate<'a>(
    allow: &'a super::catalog::AllowPolicy,
    lazy: &'a super::catalog::LazyExpansion,
    pins: &'a super::pinning::PinStore,
    taint: &'a super::pipe::TaintGuard,
) -> impl Fn(
    &ToolRegistry,
    &PipeBroker,
    &ToolCall,
) -> std::result::Result<GateVerdict, gate::GateRefusal>
       + 'a {
    move |registry, broker, call| {
        gate::check(
            &GateCtx {
                registry,
                allow,
                lazy,
                pins,
                broker,
                taint,
            },
            call,
        )
    }
}
