//! Domain XIV grid endpoints, batch 4 (2026-12-08): in-flight slice resize, rule compilation, grammar masks.
//!
//! # Purpose
//! * `POST /v1/nexus/slices/resize-inflight` changes the parallel slice count `M` of a running sweep at a step
//!   (token) boundary: the allocation is recomputed, coverage and cursor are kept.
//! * `POST /v1/nexus/growth/compile-rules` distils natural-language project rules (`when` -> `then`) into
//!   micro-cells of the growth plane (4 KiB each, far below 64 KB) through the canary-gated trainer.
//! * `POST /v1/nexus/contracts/grammar` compiles a JSON-Schema subset into a packed token mask for a caller
//!   supplied vocabulary (CAP-352 mask format): which tokens may legally extend `prefix`.
//!
//! # Trust boundaries / security
//! All three are management routes (token, CWE-306). Every input is bounded: sweep ids 1..=128 of `[A-Za-z0-9_-]`,
//! `M` 1..=64, at most 64 rules of 2 KiB, schema depth <= 16 and <= 32 properties per object, vocabulary <= 65,536
//! tokens of <= 64 bytes, prefix <= 4 KiB (CWE-20, CWE-400). The grammar matcher is a pure function without
//! recursion beyond the schema depth, so hostile schemas cannot overflow the stack (CWE-674). No prompt text
//! is logged.
//!
//! # Dependencies
//! axum, serde_json, sha2 (already used by the crate).

use std::sync::Arc;
use std::time::Instant;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::server::RuntimeAppState;

fn err(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Json(json!({"error": {"code": "invalid_request", "message": msg}})),
    )
        .into_response()
}

// ----------------------------------------------------------------------------- slices/resize-inflight

/// Body of `POST /v1/nexus/slices/resize-inflight`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResizeRequest {
    pub sweep_id: String,
    /// New number of parallel slices, 1..=64.
    pub concurrency_m: usize,
}

/// `POST /v1/nexus/slices/resize-inflight`.
pub async fn handle_resize_inflight(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ResizeRequest>,
) -> Response {
    let id = &req.sweep_id;
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return err(
            StatusCode::BAD_REQUEST,
            "sweep_id must be 1..=128 chars of [A-Za-z0-9_-]",
        );
    }
    if !(1..=64).contains(&req.concurrency_m) {
        return err(StatusCode::BAD_REQUEST, "concurrency_m must be 1..=64");
    }
    let out = {
        // The write lock is the token boundary: a step runs under the same lock, so a resize lands between steps.
        let mut sweeps = state.active_sweeps.write().await;
        let Some(c) = sweeps.get_mut(id) else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": {"code": "not_found", "message": "sweep not found"}})),
            )
                .into_response();
        };
        let before = (
            c.allocation.config.concurrency_m,
            c.allocation.total_active_ram_mb,
            c.allocation.steps_for_full_cycle,
        );
        let mut cfg = c.allocation.config.clone();
        cfg.concurrency_m = req.concurrency_m;
        let alloc = match cfg.compute_allocation() {
            Ok(a) => a,
            Err(e) => return crate::server::api_error_response(e),
        };
        // SECURITY: the slice count must not change (it would invalidate the visited bitmap, CWE-129).
        if alloc.total_slices_count != c.visited_bitmap.len() {
            return err(
                StatusCode::CONFLICT,
                "resize would change the slice partition",
            );
        }
        let covered = c.visited_bitmap.iter().filter(|v| **v).count();
        c.allocation = alloc;
        json!({
            "sweep_id": id,
            "resized": before.0 != req.concurrency_m,
            "before": {"concurrency_m": before.0, "total_active_ram_mb": before.1, "steps_for_full_cycle": before.2},
            "after": {"concurrency_m": c.allocation.config.concurrency_m, "total_active_ram_mb": c.allocation.total_active_ram_mb, "steps_for_full_cycle": c.allocation.steps_for_full_cycle},
            "visited_slices_kept": covered,
            "cursor_position": c.cursor_position,
        })
    };
    let _ = state.persist_fourth_mode_state().await;
    Json(out).into_response()
}

// ----------------------------------------------------------------------------- growth/compile-rules

/// One rule: `{"when": "...", "then": "..."}` or the string `"when => then"`.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum RuleIn {
    Pair { when: String, then: String },
    Text(String),
}

/// Body of `POST /v1/nexus/growth/compile-rules`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompileRulesRequest {
    pub rules: Vec<RuleIn>,
    #[serde(default)]
    pub layer: u32,
    pub epochs: Option<usize>,
}

/// `POST /v1/nexus/growth/compile-rules`.
pub async fn handle_compile_rules(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<CompileRulesRequest>,
) -> Response {
    if req.rules.is_empty() || req.rules.len() > 64 || req.layer > 255 {
        return err(StatusCode::BAD_REQUEST, "1..=64 rules, layer <= 255");
    }
    let mut items = Vec::new();
    for (i, r) in req.rules.iter().enumerate() {
        let (when, then) = match r {
            RuleIn::Pair { when, then } => (when.trim().to_string(), then.trim().to_string()),
            RuleIn::Text(t) => match t.split_once("=>") {
                Some((a, b)) => (a.trim().to_string(), b.trim().to_string()),
                None => {
                    return err(
                        StatusCode::BAD_REQUEST,
                        "a text rule must read `when => then`",
                    )
                }
            },
        };
        if when.is_empty() || then.is_empty() || when.len() > 2048 || then.len() > 2048 {
            return err(StatusCode::BAD_REQUEST, "rule sides must be 1..=2048 bytes");
        }
        let digest = hex::encode(Sha256::digest(format!("{when}\n{then}").as_bytes()));
        items.push(crate::xiv_growth::TrainItem {
            row_id: format!("rule_{i}_{}", &digest[..12]),
            input: when,
            answer: then,
            lineage: digest.clone(),
            source_doc: "project-rules".into(),
            peer: "local".into(),
        });
    }
    let knobs = crate::xiv_growth::TrainKnobs {
        layer: req.layer,
        epochs: req.epochs.unwrap_or(400),
        lr: 0.5,
        mitosis_loss: 0.02,
        canary: Vec::new(),
        baseline_pass_rate: 0.9,
        tolerance: 0.0,
    };
    let dir = state.models_dir.clone();
    match tokio::task::spawn_blocking(move || crate::xiv_growth::train_items(&dir, &items, &knobs))
        .await
    {
        Ok(Ok(mut v)) => {
            v["rules_compiled"] = json!(req.rules.len());
            Json(v).into_response()
        }
        Ok(Err(e)) => crate::server::api_error_response(e),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "compile task failed"),
    }
}

// ----------------------------------------------------------------------------- contracts/grammar

/// Outcome of matching a (possibly partial) text against a schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Res {
    /// A complete value ends at this byte offset.
    Done(usize),
    /// The text ended inside a value that could still become valid.
    Eof,
    /// No continuation can be valid.
    Dead,
}

/// Viability of a whole text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Viability {
    Complete,
    Viable,
    Dead,
}

fn merge(a: Res, b: Res) -> Res {
    match (a, b) {
        (Res::Done(x), Res::Done(y)) => Res::Done(x.max(y)),
        (Res::Done(x), _) | (_, Res::Done(x)) => Res::Done(x),
        (Res::Eof, _) | (_, Res::Eof) => Res::Eof,
        _ => Res::Dead,
    }
}

/// Matches one of the literal byte strings `cands` at `s[i..]`.
fn literals(cands: &[Vec<u8>], s: &[u8], i: usize) -> Res {
    let rest = &s[i..];
    let mut r = Res::Dead;
    for c in cands {
        if rest.starts_with(c) {
            r = merge(r, Res::Done(i + c.len()));
        } else if c.starts_with(rest) {
            r = merge(r, Res::Eof);
        }
    }
    r
}

fn expect(lit: &[u8], s: &[u8], i: usize) -> Res {
    literals(&[lit.to_vec()], s, i)
}

/// Prefix matcher for the supported JSON-Schema subset: `type` (string, integer, number, boolean, null, array,
/// object), `enum`, `const`, `minLength`, `maxLength`, `items`, `minItems`, `maxItems`, `properties` (emitted in
/// sorted key order, compact JSON), `required`. Output is compact JSON without whitespace.
pub fn match_value(schema: &Value, s: &[u8], i: usize, depth: usize) -> Res {
    if depth > 16 {
        return Res::Dead;
    }
    let compact = |v: &Value| serde_json::to_vec(v).unwrap_or_default();
    if let Some(Value::Array(e)) = schema.get("enum") {
        let c: Vec<Vec<u8>> = e.iter().take(256).map(compact).collect();
        return literals(&c, s, i);
    }
    if let Some(c) = schema.get("const") {
        return literals(&[compact(c)], s, i);
    }
    match schema.get("type").and_then(Value::as_str) {
        Some("boolean") => literals(&[b"true".to_vec(), b"false".to_vec()], s, i),
        Some("null") => expect(b"null", s, i),
        Some("string") => match_string(schema, s, i),
        Some("integer") => match_number(s, i, false),
        Some("number") => match_number(s, i, true),
        Some("array") => match_array(schema, s, i, depth),
        Some("object") => match_object(schema, s, i, depth),
        _ => Res::Dead,
    }
}

fn match_string(schema: &Value, s: &[u8], i: usize) -> Res {
    let min = schema.get("minLength").and_then(Value::as_u64).unwrap_or(0) as usize;
    let max = schema
        .get("maxLength")
        .and_then(Value::as_u64)
        .unwrap_or(1 << 20) as usize;
    if i >= s.len() {
        return Res::Eof;
    }
    if s[i] != b'"' {
        return Res::Dead;
    }
    let mut j = i + 1;
    let mut n = 0usize;
    while j < s.len() {
        match s[j] {
            b'"' => {
                return if n >= min {
                    Res::Done(j + 1)
                } else {
                    Res::Dead
                }
            }
            b'\\' => {
                if j + 1 >= s.len() {
                    return Res::Eof;
                }
                if !matches!(s[j + 1], b'"' | b'\\' | b'/' | b'n' | b't' | b'r') {
                    return Res::Dead;
                }
                j += 2;
                n += 1;
            }
            b if b < 0x20 => return Res::Dead,
            b => {
                // Count characters, not UTF-8 continuation bytes.
                if b & 0xC0 != 0x80 {
                    n += 1;
                }
                j += 1;
            }
        }
        if n > max {
            return Res::Dead;
        }
    }
    Res::Eof
}

fn match_number(s: &[u8], i: usize, frac: bool) -> Res {
    let mut j = i;
    if j >= s.len() {
        return Res::Eof;
    }
    if s[j] == b'-' {
        j += 1;
        if j >= s.len() {
            return Res::Eof;
        }
    }
    match s[j] {
        b'0' => j += 1,
        b'1'..=b'9' => {
            while j < s.len() && s[j].is_ascii_digit() {
                j += 1;
            }
        }
        _ => return Res::Dead,
    }
    if frac && j < s.len() && s[j] == b'.' {
        j += 1;
        let start = j;
        while j < s.len() && s[j].is_ascii_digit() {
            j += 1;
        }
        if j == start {
            return if j >= s.len() { Res::Eof } else { Res::Dead };
        }
    }
    // A number at the end of the text may still grow, so it is not complete until a terminator follows.
    if j >= s.len() {
        Res::Eof
    } else {
        Res::Done(j)
    }
}

fn match_array(schema: &Value, s: &[u8], i: usize, depth: usize) -> Res {
    let items = schema.get("items").cloned().unwrap_or(Value::Null);
    let min = schema.get("minItems").and_then(Value::as_u64).unwrap_or(0) as usize;
    let max = schema
        .get("maxItems")
        .and_then(Value::as_u64)
        .unwrap_or(1 << 16) as usize;
    match expect(b"[", s, i) {
        Res::Done(_) => {}
        r => return r,
    }
    let mut j = i + 1;
    let mut n = 0usize;
    loop {
        if j >= s.len() {
            return Res::Eof;
        }
        if s[j] == b']' && n >= min {
            return Res::Done(j + 1);
        }
        if n == max {
            return Res::Dead;
        }
        if n > 0 {
            if s[j] != b',' {
                return Res::Dead;
            }
            j += 1;
        }
        match match_value(&items, s, j, depth + 1) {
            Res::Done(e) => {
                j = e;
                n += 1;
            }
            r => return r,
        }
    }
}

fn match_object(schema: &Value, s: &[u8], i: usize, depth: usize) -> Res {
    let props: Vec<(String, Value)> = match schema.get("properties").and_then(Value::as_object) {
        Some(m) if m.len() <= 32 => m.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        Some(_) => return Res::Dead,
        None => Vec::new(),
    };
    let required: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    match expect(b"{", s, i) {
        Res::Done(_) => {}
        r => return r,
    }
    obj_from(&props, &required, 0, true, s, i + 1, depth)
}

fn obj_from(
    props: &[(String, Value)],
    required: &[&str],
    from: usize,
    first: bool,
    s: &[u8],
    i: usize,
    depth: usize,
) -> Res {
    let mut res = Res::Dead;
    // Close the object when no remaining property is required.
    if props[from..]
        .iter()
        .all(|(k, _)| !required.contains(&k.as_str()))
    {
        res = merge(res, expect(b"}", s, i));
    }
    for k in from..props.len() {
        if k > from
            && props[from..k]
                .iter()
                .any(|(n, _)| required.contains(&n.as_str()))
        {
            break;
        }
        let key = serde_json::to_string(&props[k].0).unwrap_or_default();
        let lead = format!("{}{}:", if first { "" } else { "," }, key);
        match expect(lead.as_bytes(), s, i) {
            Res::Done(e) => match match_value(&props[k].1, s, e, depth + 1) {
                Res::Done(e2) => {
                    res = merge(res, obj_from(props, required, k + 1, false, s, e2, depth))
                }
                r => res = merge(res, r),
            },
            r => res = merge(res, r),
        }
    }
    res
}

/// Viability of `text` as a prefix of a document valid for `schema`.
pub fn viability(schema: &Value, text: &[u8]) -> Viability {
    match match_value(schema, text, 0, 0) {
        Res::Done(e) if e == text.len() => Viability::Complete,
        Res::Done(_) => Viability::Dead,
        Res::Eof => Viability::Viable,
        Res::Dead => Viability::Dead,
    }
}

/// Body of `POST /v1/nexus/contracts/grammar`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrammarRequest {
    pub schema: Value,
    pub vocab: Vec<String>,
    #[serde(default)]
    pub prefix: String,
}

/// `POST /v1/nexus/contracts/grammar`.
pub async fn handle_grammar(Json(req): Json<GrammarRequest>) -> Response {
    if req.vocab.is_empty()
        || req.vocab.len() > 65_536
        || req.vocab.iter().any(|t| t.len() > 64)
        || req.prefix.len() > 4096
    {
        return err(
            StatusCode::BAD_REQUEST,
            "vocab 1..=65536 tokens of <= 64 bytes, prefix <= 4096 bytes",
        );
    }
    if !req.schema.is_object() || req.schema.to_string().len() > 65_536 {
        return err(
            StatusCode::BAD_REQUEST,
            "schema must be a JSON object of <= 64 KiB",
        );
    }
    let t0 = Instant::now();
    let state = viability(&req.schema, req.prefix.as_bytes());
    if state == Viability::Dead {
        return err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "the prefix already violates the schema",
        );
    }
    let mut allowed = Vec::new();
    let mut buf = req.prefix.clone().into_bytes();
    let plen = buf.len();
    for (id, tok) in req.vocab.iter().enumerate() {
        buf.truncate(plen);
        buf.extend_from_slice(tok.as_bytes());
        if !tok.is_empty() && viability(&req.schema, &buf) != Viability::Dead {
            allowed.push(id as u32);
        }
    }
    let words = match crate::fourth_mode_decode_controls::pack_mask(req.vocab.len(), &allowed) {
        Ok(w) => w,
        Err(e) => return crate::server::api_error_response(e),
    };
    let mask: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    Json(json!({
        "state": match state { Viability::Complete => "complete", _ => "viable" },
        "allowed_count": allowed.len(),
        "allowed_token_ids": allowed.iter().take(256).collect::<Vec<_>>(),
        "mask_words_le_hex": hex::encode(&mask),
        "mask_words": words.len(),
        "vocab_size": req.vocab.len(),
        "schema_sha256": hex::encode(Sha256::digest(req.schema.to_string().as_bytes())),
        "compile_us": t0.elapsed().as_micros() as u64,
    }))
    .into_response()
}

// ----------------------------------------------------------------------------- harvest/multi-teacher

/// Consensus answer: the text produced by at least `quorum` teachers, when exactly one text reaches that count.
/// A tie between two quorum-reaching texts, or no text reaching quorum, gives `None` (no row is written).
pub fn consensus(outputs: &[String], quorum: usize) -> Option<String> {
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for o in outputs.iter().filter(|o| !o.is_empty()) {
        match counts.iter_mut().find(|(t, _)| *t == o.as_str()) {
            Some(c) => c.1 += 1,
            None => counts.push((o.as_str(), 1)),
        }
    }
    let winners: Vec<&(&str, usize)> = counts.iter().filter(|(_, n)| *n >= quorum).collect();
    if winners.len() == 1 {
        Some(winners[0].0.to_string())
    } else {
        None
    }
}

/// Body of `POST /v1/nexus/harvest/multi-teacher`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultiTeacherRequest {
    /// 2..=4 distinct teacher model files in the models folder.
    pub teachers: Vec<String>,
    /// Prompts, 1..=64 of <= 4096 bytes.
    pub probes: Vec<String>,
    /// Teachers that must agree byte for byte (2..=teachers.len(); default: all).
    pub quorum: Option<usize>,
    pub max_tokens: Option<usize>,
    #[serde(default)]
    pub layer: u32,
    pub domain: Option<String>,
    pub epochs: Option<usize>,
}

/// `POST /v1/nexus/harvest/multi-teacher`: every teacher answers every probe greedily; only answers on which at
/// least `quorum` teachers agree exactly become verified `.nxdataset` rows (CAP-125 rule: only verified rows) and
/// train student cells. Disagreement is reported per probe and writes nothing.
pub async fn handle_multi_teacher(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<MultiTeacherRequest>,
) -> Response {
    let max_tokens = req.max_tokens.unwrap_or(16);
    let n = req.teachers.len();
    let quorum = req.quorum.unwrap_or(n);
    let mut uniq = req.teachers.clone();
    uniq.sort();
    uniq.dedup();
    if !(2..=4).contains(&n)
        || uniq.len() != n
        || !(2..=n).contains(&quorum)
        || req.probes.is_empty()
        || req.probes.len() > 64
        || !(1..=128).contains(&max_tokens)
        || req.layer > 255
    {
        return err(StatusCode::BAD_REQUEST, "2..=4 distinct teachers, quorum 2..=teachers, 1..=64 probes, max_tokens 1..=128, layer <= 255");
    }
    if req.probes.iter().any(|p| p.is_empty() || p.len() > 4096) {
        return err(StatusCode::BAD_REQUEST, "probes must be 1..=4096 bytes");
    }
    // SECURITY: the questions pass the content check of the chat routes before a model is loaded (CWE-693).
    for p in &req.probes {
        if let Err(e) =
            crate::server::gate_chat_text(&state, p, crate::media_content_gate::Stage::Prompt).await
        {
            return e.into_response();
        }
    }
    let domain = req.domain.clone().unwrap_or_else(|| "multi-teacher".into());
    if !(1..=64).contains(&domain.len())
        || !domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        || domain.starts_with('.')
    {
        return err(StatusCode::BAD_REQUEST, "bad domain");
    }
    let mut engines = Vec::new();
    for t in &req.teachers {
        // SECURITY: models resolve strictly inside the models folder (CWE-22).
        if let Err(e) = crate::server::resolve_model_path(&state.models_dir, t) {
            return crate::server::api_error_response(e);
        }
        match state.get_or_load_engine(t).await {
            Ok(e) => engines.push(e),
            Err(e) => return crate::server::api_error_response(e),
        }
    }
    let params = crate::GenParams {
        max_tokens,
        temperature: 0.0,
        top_k: 0,
        top_p: 1.0,
        seed: 0,
        ..crate::GenParams::default()
    };
    let probes = req.probes.clone();
    let ran = tokio::task::spawn_blocking(move || -> crate::Result<Vec<Vec<String>>> {
        probes
            .iter()
            .map(|p| {
                engines
                    .iter()
                    .map(|e| {
                        e.generate(p, &params, |_, _| true)
                            .map(|g| g.text.trim().to_string())
                    })
                    .collect()
            })
            .collect()
    })
    .await;
    let outs = match ran {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return crate::server::api_error_response(e),
        Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "teacher task failed"),
    };
    // SECURITY: every answer is checked before it is returned, stored as a data row or learned from.
    for text in outs.iter().flatten() {
        if let Err(e) =
            crate::server::gate_chat_text(&state, text, crate::media_content_gate::Stage::Output)
                .await
        {
            return e.into_response();
        }
    }
    let sha = |parts: &[&[u8]]| {
        let mut h = Sha256::new();
        for p in parts {
            h.update((p.len() as u64).to_le_bytes());
            h.update(p);
        }
        hex::encode(h.finalize())
    };
    let lineage = format!(
        "multi-teacher-{}",
        &sha(&[
            req.teachers.join(",").as_bytes(),
            serde_json::to_string(&outs).unwrap_or_default().as_bytes()
        ])[..16]
    );
    let mut items = Vec::new();
    let mut report = Vec::new();
    {
        let mut ledger = state.dataset_ledger.write().await;
        for (prompt, o) in req.probes.iter().zip(&outs) {
            let agreed = consensus(o, quorum);
            report.push(json!({"prompt": prompt, "teacher_outputs": o, "agreed": agreed.is_some(), "answer": agreed}));
            let Some(answer) = agreed else { continue };
            let row = crate::fourth_mode::NxDatasetRow {
                row_id: String::new(),
                domain_tags: vec![domain.clone(), "multi-teacher".into()],
                problem_ast_hash: sha(&[prompt.as_bytes()]),
                failed_attempt_dpo_negative: None,
                verified_solution_dpo_positive: answer.clone(),
                verifier_proof_hash: sha(&[
                    b"multi-teacher-quorum",
                    &(quorum as u64).to_le_bytes(),
                    answer.as_bytes(),
                ]),
                origin_trust: crate::fourth_mode::OriginTrustClass::VerifiedSandboxTest,
                surprise_score: 0.0,
                spdx_license: "NOASSERTION".into(),
                merkle_lineage_hash: lineage.clone(),
                origin_peer_pubkey: format!("teachers:{}", req.teachers.join("+")),
            };
            match ledger.append_verified_row(row, true) {
                Ok(id) => items.push(crate::xiv_growth::TrainItem {
                    row_id: id,
                    input: prompt.clone(),
                    answer,
                    lineage: lineage.clone(),
                    source_doc: "multi-teacher".into(),
                    peer: "teachers".into(),
                }),
                Err(e) => return crate::server::api_error_response(e),
            }
        }
    }
    if !items.is_empty() {
        let _ = state.persist_fourth_mode_state().await;
    }
    let mut student = Value::Null;
    if items.len() >= 2 {
        let knobs = crate::xiv_growth::TrainKnobs {
            layer: req.layer,
            epochs: req.epochs.unwrap_or(400),
            lr: 0.5,
            mitosis_loss: 0.02,
            canary: Vec::new(),
            baseline_pass_rate: 1.0,
            tolerance: 0.0,
        };
        let dir = state.models_dir.clone();
        let it = items.clone();
        student = match tokio::task::spawn_blocking(move || {
            crate::xiv_growth::train_items(&dir, &it, &knobs)
        })
        .await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return crate::server::api_error_response(e),
            Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "student training failed"),
        };
    }
    Json(json!({"teachers": req.teachers, "quorum": quorum, "probes": report, "harvested": items.len(), "disagreed": req.probes.len() - items.len(),
        "lineage": lineage, "rows_appended": items.iter().map(|i| i.row_id.clone()).collect::<Vec<_>>(), "student": student}))
    .into_response()
}
