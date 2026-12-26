// =============================================================================
// File: crates/nexus-runtime/src/answer_check.rs
// @security NIST SP 800-53 SI-10 / SI-15 / AU-10, OWASP ASVS L2 V5.1, OWASP API4 (resource consumption),
//           CWE-20 / CWE-306 / CWE-400 / CWE-1333
// Purpose: One route a person (or a script, or the desktop app) can call on a FINISHED answer to run the
//          answer-checking features of fourth mode Domains IX, X and XI that used to run only inside tests:
//            POST /v1/nexus/answer/check
//          Request: {"answer": "...", "checks": {"<name>": {...inputs...}, ...}}
//          Only the checks that are named run; nothing is run by default and the route never rewrites the
//          answer, so it changes no answer by default. Response: one {ok, ...} entry per check plus an
//          overall `ok` (true only when every requested check is ok).
//          Checks (CAP ids in brackets):
//            diagrams (355)             Mermaid / Graphviz / Vega-Lite fences verified, repaired text returned
//            citations (348)            every "quote" [art_x] is a byte-exact substring of artifact art_x
//            copy_spans (327)           <COPY_SPAN ...> pointers resolve inside the supplied artifacts
//            quote_limit (379)          no unattributed verbatim run longer than max_words from a reference
//            numeric_consistency (386)  a number stated earlier is not contradicted by this answer
//            contradictions (364)       claims on the same subject and attribute with different values
//            requirements (373)         "all done" is not claimed while a requirement is still open
//            chain_confidence (375)     product of hop probabilities against a threshold
//            circular (389)             justification cycles among claims
//            calibration (380)          Brier score, ECE and fitted temperature of past confidence
//            uncertainty (361)          aleatoric vs epistemic split over ensemble probabilities
//            request_load (416)         the request holds too many separate asks and should be split
//            dependencies (387)         a package the answer proposes is in the lock file (no invented package names)
//            duplicates (366)           near-duplicate chunks that would flood memory or recall
//            stale_citations (367)      the answer cites an artifact that a newer one supersedes
//            assumptions (394)          unverified assumptions behind a plan and the steps at risk
//            policy (400)               host policy decision that a model proposal cannot override
//            dangling_edges (398)       task-graph edges whose endpoint no longer exists
//            root_cause (371)           the earliest unverified step behind a failed step
//            patch (329)                the answer's unified diff applies cleanly to the given old text
//            constant_time (347)        timing side-channel lint of code in the answer (or `code`)
//            shapes (351)               matrix shape check of ML code in the answer (or `program`)
//            secrets (354)              a key, token, password or private key in the answer (nexus-redact scanner)
//            declassification (390)     a summary may not carry material above the target workspace's clearance
//            stability (393)            the constant-time verdict on code does not flip under harmless rewrites
//            out_of_distribution (397)  an input embedding is far from the reference set (confidence is capped)
//            retry_loop (392)           repeated identical failures trip the retry circuit breaker
//            log_seal (388)             a Markdown log (the answer) still matches an earlier hash-chain seal
//            rule_ablation (369)        a memory rule is promoted only if canaries gain with no loss
//            paths (350)                every file path the answer names exists in the known workspace paths
//            hidden_characters (X)      Trojan-Unicode: invisible or bidirectional control characters in the answer
//            deep_op (IX-X deep rows)   runs one record {op, input} of the deep-expansion engines (mux, deriv, sat,
//                                       regex, copy, contrast, split, ledger, cycles, bisect, sanitize, slop, ports,
//                                       rat_units, hoare, copy_ast, type_trap, gate, unlearn) on the real primitive
//                                       and checks it with its independent verifier. Each of the 8 copies of a deep
//                                       topic differs only in the seed and settings inside its record, so every copy
//                                       is reachable through this one check by sending its record.
// Inputs:  JSON from local clients (UNTRUSTED). Every check has its own size caps (below).
// Outputs: JSON verdicts. No file, network or model access; pure functions of the request.
// Security controls:
//   - CWE-306: the route is a POST that is not on the open-writes list in server.rs, so with a management
//     token configured it needs the token (the local gate also refuses foreign Host and Origin headers).
//   - CWE-400: body caps (answer 256 KiB, at most 16 checks, at most 64 artifacts / references, 10,000 list
//     entries), and the underlying checks cap their own work (quote limit 20,000 words, diagrams 256 KiB).
//   - CWE-20: unknown check names are refused (allow-list), not ignored, so a typo cannot pass as "ok".
// Dependencies: fourth_mode_typed_output, fourth_mode_provenance, fourth_mode_assurance, overload (all in
//          this crate), serde_json. No new third-party crates.
// =============================================================================

use crate::fourth_mode_assurance::DiagramFenceGate;
use crate::fourth_mode_provenance as prov;
use crate::fourth_mode_typed_output as typed;
use axum::Json;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

type ApiResult = std::result::Result<Json<Value>, crate::server::ApiError>;

/// Largest answer text accepted (CWE-400).
const MAX_ANSWER: usize = 256 * 1024;
/// Most checks in one call (CWE-400).
const MAX_CHECKS: usize = 16;
/// Most map entries (artifacts, references) per check (CWE-400).
const MAX_MAP: usize = 64;
/// Most list entries per check (CWE-400).
const MAX_LIST: usize = 10_000;

/// The allow-list of check names (CWE-20).
pub const CHECKS: &[&str] = &[
    "diagrams",
    "citations",
    "copy_spans",
    "quote_limit",
    "numeric_consistency",
    "contradictions",
    "requirements",
    "chain_confidence",
    "circular",
    "calibration",
    "uncertainty",
    "request_load",
    "hidden_characters",
    "deep_op",
    "dependencies",
    "duplicates",
    "stale_citations",
    "assumptions",
    "policy",
    "dangling_edges",
    "root_cause",
    "patch",
    "constant_time",
    "shapes",
    "secrets",
    "declassification",
    "stability",
    "out_of_distribution",
    "retry_loop",
    "log_seal",
    "rule_ablation",
    "paths",
];

fn bad(msg: impl Into<String>) -> crate::server::ApiError {
    crate::server::ApiError(crate::error::RuntimeError::InvalidInput(msg.into()))
}

/// String map `{name: text}` from `v[key]`, capped at `MAX_MAP` entries.
fn text_map(v: &Value, key: &str) -> BTreeMap<String, String> {
    v.get(key)
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .take(MAX_MAP)
                .filter_map(|(k, x)| x.as_str().map(|t| (k.clone(), t.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn str_list(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(MAX_LIST)
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn f64_list(v: &Value, key: &str) -> Vec<f64> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter().take(MAX_LIST).filter_map(Value::as_f64).collect())
        .unwrap_or_default()
}

/// Runs one named check on `answer`; returns `(ok, details)`.
///
/// Security: pure computation on bounded input; every error is an `InvalidInput` the caller
/// sees as a 400 with no internals (CWE-209).
fn run_check(
    name: &str,
    answer: &str,
    input: &Value,
) -> Result<(bool, Value), crate::server::ApiError> {
    let e = crate::server::ApiError;
    Ok(match name {
        "diagrams" => {
            let mut gate = DiagramFenceGate::new();
            // The gate works on whole lines; give the last line its newline.
            let mut text = answer.to_string();
            if !text.ends_with('\n') {
                text.push('\n');
            }
            let mut out = gate.push(&text).map_err(e)?;
            out.push_str(&gate.finish());
            let bad_ones = gate
                .events
                .iter()
                .filter(|x| x.verdict == "invalid")
                .count();
            let fixed = gate.events.iter().filter(|x| x.verdict == "fixed").count();
            (
                bad_ones == 0,
                json!({"blocks": gate.events, "invalid": bad_ones, "repaired": fixed, "checked_text": out}),
            )
        }
        "citations" => {
            let arts: BTreeMap<String, Vec<u8>> = text_map(input, "artifacts")
                .into_iter()
                .map(|(k, v)| (k, v.into_bytes()))
                .collect();
            let r = typed::verify_citation_spans(answer, &arts).map_err(e)?;
            (
                r.iter().all(|q| q.exact),
                json!({"quotes": r.len(), "results": r}),
            )
        }
        "copy_spans" => {
            let arts: BTreeMap<String, Vec<u8>> = text_map(input, "artifacts")
                .into_iter()
                .map(|(k, v)| (k, v.into_bytes()))
                .collect();
            match typed::splice_copy_spans(answer, &arts) {
                Ok(t) => (true, json!({"spliced_text": t})),
                Err(err) => (false, json!({"error": err.to_string()})),
            }
        }
        "quote_limit" => {
            let refs = text_map(input, "references");
            let max = input
                .get("max_words")
                .and_then(Value::as_u64)
                .unwrap_or(25)
                .clamp(1, 10_000) as usize;
            let v = prov::quote_limit_violations(answer, &refs, max).map_err(e)?;
            (v.is_empty(), json!({"max_words": max, "violations": v}))
        }
        "numeric_consistency" => {
            let tol = input
                .get("rel_tol")
                .and_then(Value::as_f64)
                .filter(|t| t.is_finite() && *t >= 0.0)
                .unwrap_or(0.01);
            let mut ledger = prov::NumericLedger::new();
            let earlier = str_list(input, "earlier_turns");
            for (i, t) in earlier.iter().enumerate() {
                ledger.observe_turn(i, t, tol);
            }
            let c = ledger.observe_turn(earlier.len(), answer, tol);
            (c.is_empty(), json!({"conflicts": c}))
        }
        "contradictions" => {
            let claims: Vec<prov::Claim> = serde_json::from_value(
                input.get("claims").cloned().unwrap_or(Value::Array(vec![])),
            )
            .map_err(|_| bad("claims must be [{subject, attribute, value, citation}]"))?;
            if claims.len() > MAX_LIST {
                return Err(bad("too many claims"));
            }
            let mut l = prov::ContradictionLedger::new();
            for c in claims {
                l.add(c).map_err(e)?;
            }
            let c = l.contradictions();
            (c.is_empty(), json!({"contradictions": c}))
        }
        "requirements" => {
            let reqs = str_list(input, "requirements");
            let refs: Vec<&str> = reqs.iter().map(String::as_str).collect();
            let mut l = prov::RequirementLedger::from_requirements(&refs);
            for (k, id) in text_map(input, "done") {
                l.set(&k, prov::ReqState::Done { provenance_id: id })
                    .map_err(e)?;
            }
            for (k, why) in text_map(input, "blocked") {
                l.set(&k, prov::ReqState::Blocked { why }).map_err(e)?;
            }
            for (k, why) in text_map(input, "deferred") {
                l.set(&k, prov::ReqState::Deferred { why }).map_err(e)?;
            }
            let (done, total, line) = l.summary();
            let a = answer.to_lowercase();
            let claims_complete = [
                "all done",
                "everything is done",
                "fully complete",
                "100% complete",
                "all requirements",
            ]
            .iter()
            .any(|k| a.contains(k));
            (
                done == total || !claims_complete,
                json!({"done": done, "total": total, "summary": line, "answer_claims_complete": claims_complete}),
            )
        }
        "chain_confidence" => {
            let p = f64_list(input, "p_hops");
            let tau = input.get("tau").and_then(Value::as_f64).unwrap_or(0.5);
            let (stop, chain) = prov::chain_confidence(&p, tau).map_err(e)?;
            (
                stop.is_none(),
                json!({"chain_probability": chain, "verify_after_hop": stop, "tau": tau}),
            )
        }
        "circular" => {
            let edges: Vec<(String, String)> =
                serde_json::from_value(input.get("edges").cloned().unwrap_or(Value::Array(vec![])))
                    .map_err(|_| bad("edges must be [[a, b], ...]"))?;
            if edges.len() > MAX_LIST {
                return Err(bad("too many edges"));
            }
            let c = prov::circular_justifications(&edges);
            (c.is_empty(), json!({"cycles": c}))
        }
        "calibration" => {
            let rows: Vec<(f64, bool)> =
                serde_json::from_value(input.get("rows").cloned().unwrap_or(Value::Array(vec![])))
                    .map_err(|_| bad("rows must be [[probability, outcome], ...]"))?;
            if rows.len() > MAX_LIST {
                return Err(bad("too many rows"));
            }
            let mut l = prov::CalibrationLedger::default();
            for (p, o) in rows {
                l.record(p, o).map_err(e)?;
            }
            let max_ece = input.get("max_ece").and_then(Value::as_f64).unwrap_or(0.1);
            let ece = l.ece(10, 1.0);
            (
                ece <= max_ece,
                json!({"brier": l.brier(), "ece": ece, "temperature": l.fit_temperature(), "max_ece": max_ece}),
            )
        }
        "uncertainty" => {
            let members: Vec<Vec<f64>> = serde_json::from_value(
                input
                    .get("members")
                    .cloned()
                    .unwrap_or(Value::Array(vec![])),
            )
            .map_err(|_| bad("members must be [[probability, ...], ...]"))?;
            let s = typed::decompose_uncertainty(&members).map_err(e)?;
            let max_ep = input
                .get("max_epistemic")
                .and_then(Value::as_f64)
                .unwrap_or(0.5);
            (
                s.epistemic <= max_ep,
                json!({"total": s.total, "aleatoric": s.aleatoric, "epistemic": s.epistemic, "max_epistemic": max_ep}),
            )
        }
        "request_load" => {
            // The text checked is the REQUEST the person sent, not the answer.
            let req = input
                .get("request")
                .and_then(Value::as_str)
                .ok_or_else(|| bad("request_load needs a request string"))?;
            let tau = input
                .get("tau_bits")
                .and_then(Value::as_f64)
                .unwrap_or(crate::overload::TAU_OVERLOAD_BITS);
            let r =
                crate::overload::assess(req, &mut crate::overload::SizeProbe, tau).map_err(e)?;
            (
                !r.overloaded,
                json!({"asks": r.asks, "entropy_bits": r.entropy_bits, "overloaded": r.overloaded, "tau_bits": tau}),
            )
        }
        "dependencies" => {
            let lock: std::collections::BTreeSet<String> =
                str_list(input, "lock").into_iter().collect();
            let proposed = str_list(input, "proposed");
            let rows: Vec<Value> = proposed
                .iter()
                .map(|p| {
                    json!({"package": p, "known": crate::fourth_mode_domains::verify_dependency_not_slopsquatted(p, &lock)})
                })
                .collect();
            let all = rows.iter().all(|r| r["known"] == json!(true));
            (all, json!({"packages": rows}))
        }
        "duplicates" => {
            let chunks = str_list(input, "chunks");
            let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
            let min_j = input
                .get("min_jaccard")
                .and_then(Value::as_f64)
                .unwrap_or(0.8);
            let kept = prov::damp_near_duplicates(&refs, min_j);
            (
                kept.len() == chunks.len(),
                json!({"kept": kept, "dropped": chunks.len() - kept.len()}),
            )
        }
        "stale_citations" => {
            let mut idx = prov::SupersessionIndex::new();
            for (newer, older) in input
                .get("supersessions")
                .and_then(Value::as_array)
                .map(|a| a.iter().take(MAX_LIST).collect::<Vec<_>>())
                .unwrap_or_default()
                .iter()
                .filter_map(|p| Some((p.get(0)?.as_str()?, p.get(1)?.as_str()?)))
            {
                idx.supersede(newer, older).map_err(e)?;
            }
            // Every `art_<hex>` id the answer cites.
            let mut stale = Vec::new();
            for (at, _) in answer.match_indices("art_") {
                let id: String = answer[at..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if let Some(w) = idx.check_citation(&id) {
                    if !stale.contains(&w) {
                        stale.push(w);
                    }
                }
            }
            (stale.is_empty(), json!({"stale": stale}))
        }
        "assumptions" => {
            let mut l = prov::AssumptionLedger::default();
            let items = input
                .get("items")
                .and_then(Value::as_array)
                .ok_or_else(|| bad("items must be [{id, text, step, verified_by?}]"))?;
            for it in items.iter().take(MAX_LIST) {
                let f = |k: &str| it.get(k).and_then(Value::as_str).unwrap_or("");
                l.add(f("id"), f("text"), f("step")).map_err(e)?;
                if let Some(ev) = it.get("verified_by").and_then(Value::as_str) {
                    l.verify(f("id"), ev).map_err(e)?;
                }
            }
            let un: Vec<&str> = l.unverified().iter().map(|a| a.id.as_str()).collect();
            (
                un.is_empty(),
                json!({"unverified": un, "steps_at_risk": l.steps_at_risk(), "ledger": l.render()}),
            )
        }
        "policy" => {
            let rules: Vec<prov::PolicyRule> =
                serde_json::from_value(input.get("rules").cloned().unwrap_or(Value::Array(vec![])))
                    .map_err(|_| bad("rules must be [{action, effect: allow|deny}]"))?;
            let proposal: prov::Effect =
                serde_json::from_value(input.get("proposal").cloned().unwrap_or(json!("deny")))
                    .map_err(|_| bad("proposal must be allow or deny"))?;
            let action = input
                .get("action")
                .and_then(Value::as_str)
                .ok_or_else(|| bad("policy needs an action"))?;
            let mut k = prov::PolicyKernel::new();
            for r in rules.into_iter().take(MAX_LIST) {
                k.add_rule(r).map_err(e)?;
            }
            k.seal();
            let d = k.decide(action, proposal);
            (d == prov::Effect::Allow, json!({"decision": d}))
        }
        "dangling_edges" => {
            let nodes: std::collections::BTreeSet<String> =
                str_list(input, "nodes").into_iter().collect();
            let edges: Vec<(String, String)> =
                serde_json::from_value(input.get("edges").cloned().unwrap_or(Value::Array(vec![])))
                    .map_err(|_| bad("edges must be [[a, b], ...]"))?;
            if edges.len() > MAX_LIST {
                return Err(bad("too many edges"));
            }
            let (kept, removed) = prov::prune_dangling_edges(&nodes, &edges);
            (
                removed.is_empty(),
                json!({"kept": kept, "removed": removed}),
            )
        }
        "root_cause" => {
            let nodes: Vec<prov::StepNode> =
                serde_json::from_value(input.get("steps").cloned().unwrap_or(Value::Array(vec![])))
                    .map_err(|_| bad("steps must be [{id, depends_on, verified}]"))?;
            if nodes.len() > MAX_LIST {
                return Err(bad("too many steps"));
            }
            let failed = input
                .get("failed")
                .and_then(Value::as_str)
                .ok_or_else(|| bad("root_cause needs a failed step id"))?;
            let r = prov::root_cause(&nodes, failed).map_err(e)?;
            (!r.is_empty(), json!({"unverified_ancestors": r}))
        }
        "patch" => {
            let old = input
                .get("old")
                .and_then(Value::as_str)
                .ok_or_else(|| bad("patch needs the old text"))?;
            match typed::apply_unified_diff(old, answer) {
                Ok(t) => (true, json!({"patched_text": t})),
                Err(err) => (false, json!({"error": err.to_string()})),
            }
        }
        "constant_time" => {
            let code = input.get("code").and_then(Value::as_str).unwrap_or(answer);
            let f = crate::fourth_mode_traps::lint_constant_time(code).map_err(e)?;
            (f.is_empty(), json!({"findings": f}))
        }
        "shapes" => {
            let prog = input
                .get("program")
                .and_then(Value::as_str)
                .unwrap_or(answer);
            match crate::fourth_mode_traps::check_shapes(prog) {
                Ok(m) => (
                    true,
                    json!({"shapes": m.iter().map(|(k, v)| (k.clone(), format!("{v:?}"))).collect::<BTreeMap<_, _>>()}),
                ),
                Err(err) => (false, json!({"error": err})),
            }
        }
        "secrets" => {
            // SECURITY: only the NAME of the matched rule is returned, never the secret (CWE-532);
            // the redacted copy is returned so the caller can show a safe version.
            let rule = nexus_redact::find_secret(answer);
            let (clean, n) = nexus_redact::redact_counted(answer);
            (
                rule.is_none(),
                json!({"rule": rule, "redacted_spans": n, "redacted_text": clean}),
            )
        }
        "declassification" => {
            let sources: Vec<(String, prov::Level)> = serde_json::from_value(
                input
                    .get("sources")
                    .cloned()
                    .unwrap_or(Value::Array(vec![])),
            )
            .map_err(|_| bad("sources must be [[id, public|internal|confidential|secret], ...]"))?;
            let grants: Vec<prov::DeclassGrant> = serde_json::from_value(
                input.get("grants").cloned().unwrap_or(Value::Array(vec![])),
            )
            .map_err(|_| bad("grants must be [{source_id, to_workspace, max_level}]"))?;
            let clearance: prov::Level =
                serde_json::from_value(input.get("clearance").cloned().unwrap_or(json!("public")))
                    .map_err(|_| bad("clearance must be public|internal|confidential|secret"))?;
            let target = input.get("target").and_then(Value::as_str).unwrap_or("");
            if sources.len() > MAX_LIST || grants.len() > MAX_LIST {
                return Err(bad("too many sources or grants"));
            }
            match prov::may_share_summary(&sources, target, clearance, &grants) {
                Ok(()) => (true, json!({"blocked": []})),
                Err(b) => (false, json!({"blocked": b})),
            }
        }
        "stability" => {
            let code = input.get("code").and_then(Value::as_str).unwrap_or(answer);
            let (stable, flips) = prov::verdict_is_stable(code, &|c| {
                crate::fourth_mode_traps::lint_constant_time(c)
                    .map(|f| f.is_empty())
                    .unwrap_or(false)
            });
            (
                stable,
                json!({"verdict": "constant_time_lint", "flips": flips}),
            )
        }
        "out_of_distribution" => {
            let refs: Vec<Vec<f32>> = serde_json::from_value(
                input
                    .get("references")
                    .cloned()
                    .unwrap_or(Value::Array(vec![])),
            )
            .map_err(|_| bad("references must be [[number, ...], ...]"))?;
            let x: Vec<f32> =
                serde_json::from_value(input.get("x").cloned().unwrap_or(Value::Null))
                    .map_err(|_| bad("x must be [number, ...]"))?;
            let k = input
                .get("k")
                .and_then(Value::as_u64)
                .unwrap_or(3)
                .clamp(1, 64) as usize;
            let q = input
                .get("quantile")
                .and_then(Value::as_f64)
                .unwrap_or(0.95);
            let conf = input
                .get("confidence")
                .and_then(Value::as_f64)
                .unwrap_or(1.0);
            let g = prov::OodGuard::fit(refs, k, q).map_err(e)?;
            let (ood, d, c) = g.assess(&x, conf).map_err(e)?;
            (
                !ood,
                json!({"distance": d, "threshold": g.threshold, "capped_confidence": c}),
            )
        }
        "retry_loop" => {
            let fps = str_list(input, "failures");
            let max = input
                .get("max_attempts")
                .and_then(Value::as_u64)
                .unwrap_or(5) as u32;
            let mut b = prov::RetryBreaker::new(max, 100, 10_000);
            let mut backoffs = Vec::new();
            let mut tripped = None;
            for (i, f) in fps.iter().enumerate() {
                match b.on_failure(f) {
                    Some(ms) => backoffs.push(ms),
                    None => {
                        tripped = Some(i);
                        break;
                    }
                }
            }
            (
                tripped.is_none(),
                json!({"backoff_ms": backoffs, "tripped_at_failure": tripped}),
            )
        }
        "log_seal" => {
            let seal: Option<Vec<prov::SealEntry>> = match input.get("seal") {
                Some(v) => Some(
                    serde_json::from_value(v.clone())
                        .map_err(|_| bad("seal must be a list of entries"))?,
                ),
                None => None,
            };
            match seal {
                // No earlier seal: return one to keep and compare against later.
                None => (true, json!({"seal": prov::seal_markdown_log(answer)})),
                Some(sl) => match prov::verify_markdown_seal(answer, &sl) {
                    Ok(n) => (true, json!({"new_entries": n})),
                    Err(m) => (false, json!({"broken": m})),
                },
            }
        }
        "rule_ablation" => {
            let rows = input
                .get("canaries")
                .and_then(Value::as_array)
                .ok_or_else(|| bad("canaries must be [{task, active, masked}]"))?;
            let mut table: BTreeMap<String, (f64, f64)> = BTreeMap::new();
            for r in rows.iter().take(1000) {
                let f = |k: &str| r.get(k).and_then(Value::as_f64).unwrap_or(f64::NAN);
                let t = r
                    .get("task")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                table.insert(t, (f("active"), f("masked")));
            }
            let names: Vec<String> = table.keys().cloned().collect();
            let refs: Vec<&str> = names.iter().map(String::as_str).collect();
            let tol = input
                .get("tolerance")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let d = prov::ablation_gate(
                &refs,
                &|t, on| {
                    table
                        .get(t)
                        .map(|v| if on { v.0 } else { v.1 })
                        .unwrap_or(f64::NAN)
                },
                tol,
            )
            .map_err(e)?;
            (d == prov::RulePromotion::Promote, json!({"decision": d}))
        }
        "paths" => {
            let known = crate::fourth_mode_traps::CompletionTrie::new(str_list(input, "known"))
                .map_err(e)?;
            // Path-like words: contain a '/' and only path characters.
            let mut missing = Vec::new();
            let mut seen = 0usize;
            for w in answer.split(|c: char| !(c.is_ascii_alphanumeric() || "/._-".contains(c))) {
                if w.contains('/') && w.len() > 2 {
                    seen += 1;
                    let w = w.trim_matches('.');
                    if !known.is_complete(w) && !missing.contains(&w.to_string()) {
                        missing.push(w.to_string());
                    }
                }
            }
            (
                missing.is_empty(),
                json!({"paths_seen": seen, "unknown_paths": missing}),
            )
        }
        "hidden_characters" => {
            let (clean, stripped) = crate::fourth_mode_domains::sanitize_trojan_unicode(answer);
            (
                stripped == 0,
                json!({"stripped": stripped, "clean_text": clean}),
            )
        }
        "deep_op" => {
            let op = input
                .get("op")
                .and_then(Value::as_str)
                .ok_or_else(|| bad("deep_op needs an op string"))?;
            let rec = input
                .get("input")
                .ok_or_else(|| bad("deep_op needs an input"))?;
            // SECURITY: run_op only runs allow-listed ops (CWE-94) and caps each record's fields (CWE-400).
            let out = crate::fourth_mode_ix_x_deep::run_op(op, rec).map_err(e)?;
            match crate::fourth_mode_ix_x_deep::verify_op(op, rec, &out) {
                Ok(()) => (true, json!({"op": op, "output": out})),
                Err(err) => (
                    false,
                    json!({"op": op, "output": out, "verify_error": err.to_string()}),
                ),
            }
        }
        _ => return Err(bad(format!("unknown check {name}"))),
    })
}

/// `POST /v1/nexus/answer/check`
///
/// Body: `{"answer": string, "checks": {name: inputs}}`. Preconditions: caller holds the management
/// token when one is configured. Security: allow-listed names, capped sizes, no side effects.
pub(crate) async fn handle_answer_check(Json(b): Json<Value>) -> ApiResult {
    let answer = b.get("answer").and_then(Value::as_str).unwrap_or("");
    if answer.len() > MAX_ANSWER {
        return Err(bad("answer above 256 KiB"));
    }
    let checks = b
        .get("checks")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("checks must be an object {name: inputs}"))?;
    if checks.is_empty() || checks.len() > MAX_CHECKS {
        return Err(bad("name between 1 and 16 checks"));
    }
    // SECURITY: refuse every unknown name before running any check, so a typo cannot pass silently.
    if let Some(k) = checks.keys().find(|k| !CHECKS.contains(&k.as_str())) {
        return Err(bad(format!("unknown check {k}")));
    }
    let mut results = Map::new();
    let mut all_ok = true;
    for (name, input) in checks {
        let (ok, mut detail) = run_check(name, answer, input)?;
        all_ok &= ok;
        if let Some(o) = detail.as_object_mut() {
            o.insert("ok".into(), Value::Bool(ok));
        }
        results.insert(name.clone(), detail);
    }
    Ok(Json(
        json!({"ok": all_ok, "results": Value::Object(results)}),
    ))
}
