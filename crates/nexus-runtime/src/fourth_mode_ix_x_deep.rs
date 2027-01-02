//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
//!
//! Fourth mode Domains IX-X deep-expansion engines (CAP-9861..CAP-11860) on the shared harness.
//!
//! Security references in this file: CWE-20, CWE-400, CWE-94, CWE-209 (cited in the comments below).
//!
//! Purpose: the encyclopedia's deep blocks for Domain IX (typed output ports, compute traps, copy
//! pointers) and Domain X (calibration, provenance, anti-degradation, unlearning) are 5 topics x 8
//! copies x 25 quality columns each. This module gives each of the 10 topics a `RecordTopic` whose
//! records run the REAL IX/X primitive (the same functions the base CAP ids are verified on), so the
//! generic `RecordEngine` (`fourth_mode_deep_record`) can drive every harness column
//! (`fourth_mode_deep_grid`) over a stream of them.
//!
//! Topics (deep topic index -> primitive):
//! * IX-0 6-port typed output head multiplexer -> `mux_sse` / `demux_sse` (CAP-337) and
//!   `TypedOutputPorts::evaluate_step` (six heads + COMPUTE_TRAP + proof receipt, CAP-321/322/334)
//! * IX-1 mid-pass COMPUTE_TRAP math solver -> `Expr::parse` / `eval` / `derivative` (CAP-339 family),
//!   exact `BigRat64` sums (CAP-324) and `DimensionalUnitVector` unit algebra (CAP-325)
//! * IX-2 SAT / regex DFA verifier trap -> `solve_cdcl` (CAP-399 solver), `synthesize_regex` (CAP-341),
//!   bit-vector Hoare proofs `fourth_mode_hoare::verify_fn` (CAP-399)
//! * IX-3 COPY_SPAN byte / AST-subtree pointer -> `CopySpanTag` + `splice_copy_spans` (CAP-327),
//!   `copy_item_with_renames` (token-tree item copy)
//! * IX-4 type trap & contrastive decoder -> `contrastive_scores` (CAP-340), `type_traps_for` (CAP-330)
//! * X-0 aleatoric / epistemic split + abstain gate -> `decompose_uncertainty` (CAP-361 family)
//! * X-1 EC-05 provenance & contradiction graph -> `ContradictionLedger` + `ec05_accepts`
//! * X-2 self-contamination / echo-chamber firewall -> `circular_justifications` (CAP-389),
//!   `NxDatasetLedger::append_verified_row` origin gate (CAP-125/365), `damp_near_duplicates`
//! * X-3 `.nxdelta` bisect & unlearner -> `bisect_generations` (CAP-384), `surgical_unlearn` (CAP-368)
//! * X-4 slopsquatting guard & Trojan-Unicode sanitizer -> `sanitize_trojan_unicode`,
//!   `nexus_airlock::strip_invisible_controls`, `verify_dependency_not_slopsquatted`
//!
//! Every output has an independent `verify` (re-derives the answer a different way: brute force,
//! a numeric derivative, the `regex` crate, direct slicing, f64 recomputation, reachability).
//!
//! Trust boundaries: records come from a byte stream (untrusted). Security controls: every input
//! field is type- and size-checked before use (CWE-20, CWE-400); only allow-listed ops run
//! (CWE-94, enforced by `RecordEngine`); errors become error lines, never panics (CWE-209).
//! Dependencies: crates already used by the runtime (serde_json, sha2, regex, nexus-airlock).

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_deep_grid::DeepConfig;
use crate::fourth_mode_deep_record::{param, RecordTopic};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

fn bad(m: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(m.into())
}

/// Most items in any list field of a record (clauses, members, claims, edges, chunks).
pub const MAX_ITEMS: usize = 512;
/// Longest text field of a record (bytes).
pub const MAX_TEXT: usize = 64 * 1024;

/// The 10 IX-X deep topics, in id order (IX 0..4, then X 0..4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IxXDeepTopic {
    TypedHeads,
    MathTrap,
    SatRegex,
    CopySpan,
    Contrast,
    Uncertainty,
    Ec05Ledger,
    EchoFirewall,
    BisectUnlearn,
    SlopTrojan,
}

/// All 10, in id order.
pub const IX_X_DEEP_TOPICS: [IxXDeepTopic; 10] = [
    IxXDeepTopic::TypedHeads,
    IxXDeepTopic::MathTrap,
    IxXDeepTopic::SatRegex,
    IxXDeepTopic::CopySpan,
    IxXDeepTopic::Contrast,
    IxXDeepTopic::Uncertainty,
    IxXDeepTopic::Ec05Ledger,
    IxXDeepTopic::EchoFirewall,
    IxXDeepTopic::BisectUnlearn,
    IxXDeepTopic::SlopTrojan,
];

/// Engine type for the IX-X deep rows.
pub type IxXDeepEngine = crate::fourth_mode_deep_record::RecordEngine<IxXDeepTopic>;

fn mix(a: u64, b: u64) -> u64 {
    let mut z = a ^ b.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// `n` deterministic floats in [-scale, scale].
fn seeded(s: u64, n: usize, scale: f64) -> Vec<f64> {
    (0..n)
        .map(|i| ((mix(s, i as u64) >> 11) as f64 / (1u64 << 53) as f64 * 2.0 - 1.0) * scale)
        .collect()
}

fn get<'a>(v: &'a Value, k: &str) -> Result<&'a Value> {
    v.get(k)
        .ok_or_else(|| bad(format!("record input has no `{k}`")))
}
fn arr<'a>(v: &'a Value, k: &str) -> Result<&'a Vec<Value>> {
    let a = get(v, k)?
        .as_array()
        .ok_or_else(|| bad(format!("`{k}` must be an array")))?;
    // SECURITY: bounded list sizes (CWE-400).
    if a.len() > MAX_ITEMS {
        return Err(bad(format!("`{k}` has more than {MAX_ITEMS} items")));
    }
    Ok(a)
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    let s = get(v, k)?
        .as_str()
        .ok_or_else(|| bad(format!("`{k}` must be a string")))?;
    if s.len() > MAX_TEXT {
        return Err(bad(format!("`{k}` is longer than {MAX_TEXT} bytes")));
    }
    Ok(s)
}
fn num(v: &Value, k: &str) -> Result<f64> {
    get(v, k)?
        .as_f64()
        .filter(|x| x.is_finite())
        .ok_or_else(|| bad(format!("`{k}` must be a finite number")))
}
fn uint(v: &Value, k: &str, max: u64) -> Result<u64> {
    get(v, k)?
        .as_u64()
        .filter(|x| *x <= max)
        .ok_or_else(|| bad(format!("`{k}` must be a whole number <= {max}")))
}
fn f64s(v: &Value, k: &str) -> Result<Vec<f64>> {
    arr(v, k)?
        .iter()
        .map(|x| {
            x.as_f64()
                .filter(|f| f.is_finite())
                .ok_or_else(|| bad(format!("`{k}` holds a non-number")))
        })
        .collect()
}
fn strs(v: &Value, k: &str) -> Result<Vec<String>> {
    arr(v, k)?
        .iter()
        .map(|x| {
            x.as_str()
                .filter(|s| s.len() <= 4096)
                .map(str::to_string)
                .ok_or_else(|| bad(format!("`{k}` holds a non-string or long string")))
        })
        .collect()
}
fn close(a: f64, b: f64, tol: f64) -> bool {
    (a - b).abs() <= tol * (1.0 + a.abs().max(b.abs()))
}
fn check(ok: bool, m: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(bad(format!("verify: {m}")))
    }
}

/// Runs one record's op on the real primitive.
pub fn run_op(op: &str, input: &Value) -> Result<Value> {
    use crate::fourth_mode_typed_output as to;
    match op {
        "mux" => {
            let mut chunks = Vec::new();
            for c in arr(input, "chunks")? {
                let ch: to::OutputChannel = serde_json::from_value(get(c, "channel")?.clone())
                    .map_err(|_| bad("unknown channel"))?;
                chunks.push(to::MuxChunk {
                    seq: uint(c, "seq", u32::MAX as u64)?,
                    channel: ch,
                    payload: get(c, "payload")?.clone(),
                });
            }
            let sse = to::mux_sse(&chunks);
            let back = to::demux_sse(&sse)?;
            let per: BTreeMap<String, Vec<u64>> = back
                .iter()
                .map(|(k, v)| {
                    (
                        serde_json::to_value(k)
                            .ok()
                            .and_then(|x| x.as_str().map(str::to_string))
                            .unwrap_or_default(),
                        v.iter().map(|c| c.seq).collect(),
                    )
                })
                .collect();
            Ok(
                json!({"sse_bytes": sse.len(), "sse_sha256": hex::encode(Sha256::digest(sse.as_bytes())), "channels": per}),
            )
        }
        "deriv" => {
            let e = crate::fourth_mode_traps::Expr::parse(text(input, "expr")?)?;
            let var = text(input, "var")?.to_string();
            let at = num(input, "at")?;
            let mut env = BTreeMap::new();
            env.insert(var.clone(), at);
            let value = e.eval(&env)?;
            let d = e.derivative(&var).eval(&env)?;
            Ok(json!({"value": value, "derivative": d}))
        }
        "sat" => {
            let n = uint(input, "n", 64)? as usize;
            let mut clauses = Vec::new();
            for c in arr(input, "clauses")? {
                let lits: Vec<i32> = c
                    .as_array()
                    .ok_or_else(|| bad("clause must be an array"))?
                    .iter()
                    .map(|l| {
                        l.as_i64()
                            .filter(|x| *x != 0 && x.unsigned_abs() as usize <= n)
                            .map(|x| x as i32)
                            .ok_or_else(|| bad("literal out of range"))
                    })
                    .collect::<Result<_>>()?;
                clauses.push(lits);
            }
            match crate::fourth_mode_hoare::solve_cdcl(n, &clauses, 100_000)? {
                crate::fourth_mode_hoare::SatAnswer::Sat(m) => Ok(json!({"sat": true, "model": m})),
                crate::fourth_mode_hoare::SatAnswer::Unsat => Ok(json!({"sat": false})),
                crate::fourth_mode_hoare::SatAnswer::Unknown => Err(bad("SAT budget exhausted")),
            }
        }
        "regex" => {
            let pos = strs(input, "pos")?;
            let neg = strs(input, "neg")?;
            let p: Vec<&str> = pos.iter().map(String::as_str).collect();
            let n: Vec<&str> = neg.iter().map(String::as_str).collect();
            Ok(json!({"pattern": crate::fourth_mode_traps::synthesize_regex(&p, &n)?}))
        }
        "copy" => {
            let artifact = text(input, "artifact")?.as_bytes().to_vec();
            let id = format!("art_{}", &hex::encode(Sha256::digest(&artifact))[..16]);
            let mut doc = String::new();
            for s in arr(input, "spans")? {
                let t = to::CopySpanTag {
                    artifact_id: id.clone(),
                    start: uint(s, "start", u32::MAX as u64)? as usize,
                    len: uint(s, "len", u32::MAX as u64)? as usize,
                };
                doc.push_str(&t.render());
                doc.push('|');
            }
            let mut arts = BTreeMap::new();
            arts.insert(id.clone(), artifact);
            Ok(json!({"artifact_id": id, "text": to::splice_copy_spans(&doc, &arts)?}))
        }
        "contrast" => {
            let e: Vec<f32> = f64s(input, "expert")?
                .into_iter()
                .map(|x| x as f32)
                .collect();
            let a: Vec<f32> = f64s(input, "amateur")?
                .into_iter()
                .map(|x| x as f32)
                .collect();
            let cfg = crate::fourth_mode_audit_slices::ContrastConfig {
                alpha: num(input, "alpha")? as f32,
                beta: num(input, "beta")? as f32,
            };
            let s = crate::fourth_mode_audit_slices::contrastive_scores(&e, &a, cfg)?;
            let plausible: Vec<usize> = s
                .iter()
                .enumerate()
                .filter(|(_, v)| v.is_finite())
                .map(|(i, _)| i)
                .collect();
            Ok(
                json!({"choice": crate::fourth_mode_audit_slices::argmax(&s), "plausible": plausible}),
            )
        }
        "split" => {
            let mut members = Vec::new();
            for m in arr(input, "members")? {
                let v: Vec<f64> = m
                    .as_array()
                    .ok_or_else(|| bad("member must be an array"))?
                    .iter()
                    .map(|x| x.as_f64().unwrap_or(f64::NAN))
                    .collect();
                members.push(v);
            }
            let u = to::decompose_uncertainty(&members)?;
            let tau = num(input, "tau")?;
            Ok(
                json!({"total": u.total, "aleatoric": u.aleatoric, "epistemic": u.epistemic, "abstain": u.epistemic > tau}),
            )
        }
        "ledger" => {
            let mut l = crate::fourth_mode_provenance::ContradictionLedger::new();
            for c in arr(input, "claims")? {
                l.add(crate::fourth_mode_provenance::Claim {
                    subject: text(c, "subject")?.into(),
                    attribute: text(c, "attribute")?.into(),
                    value: text(c, "value")?.into(),
                    citation: text(c, "citation")?.into(),
                })?;
            }
            let pairs: Vec<Value> = l
                .contradictions()
                .iter()
                .map(|c| json!([c.subject, c.attribute, c.a.value, c.b.value]))
                .collect();
            let known = strs(input, "known")?;
            let prov = input.get("prov").and_then(Value::as_str);
            Ok(
                json!({"contradictions": pairs, "ec05_accepted": crate::fourth_mode_profiles::ec05_accepts(text(input, "status")?, prov, &known)}),
            )
        }
        "cycles" => {
            let mut edges = Vec::new();
            for e in arr(input, "edges")? {
                let p = e
                    .as_array()
                    .filter(|p| p.len() == 2)
                    .ok_or_else(|| bad("edge must be [a, b]"))?;
                let s = |x: &Value| {
                    x.as_str()
                        .filter(|s| s.len() <= 256)
                        .map(str::to_string)
                        .ok_or_else(|| bad("edge ends must be short strings"))
                };
                edges.push((s(&p[0])?, s(&p[1])?));
            }
            Ok(json!({"cycles": crate::fourth_mode_provenance::circular_justifications(&edges)}))
        }
        "bisect" => {
            let n = uint(input, "generations", 4096)? as usize;
            let bad_from = uint(input, "bad_from", 4096)? as usize;
            if bad_from == 0 || bad_from >= n {
                return Err(bad("bad_from must be in 1..generations"));
            }
            let gens: Vec<String> = (0..n).map(|i| format!("gen{i:04}")).collect();
            let mut probes = 0usize;
            let mut is_good = |g: &str| {
                probes += 1;
                g[3..]
                    .parse::<usize>()
                    .map(|i| i < bad_from)
                    .unwrap_or(false)
            };
            let (first_bad, calls) =
                crate::fourth_mode_provenance::bisect_generations(&gens, &mut is_good)?;
            Ok(json!({"first_bad": first_bad, "calls": calls, "unlearn_from": gens[first_bad]}))
        }
        "sanitize" => {
            let t = text(input, "text")?;
            let (clean, stripped) = crate::fourth_mode_domains::sanitize_trojan_unicode(t);
            let airlock = nexus_airlock::strip_invisible_controls(t);
            Ok(json!({"clean": clean, "stripped": stripped, "airlock": airlock}))
        }
        "slop" => {
            let lock: BTreeSet<String> = strs(input, "lock")?.into_iter().collect();
            let pkgs = strs(input, "proposed")?;
            let verdicts: Vec<bool> = pkgs
                .iter()
                .map(|p| crate::fourth_mode_domains::verify_dependency_not_slopsquatted(p, &lock))
                .collect();
            Ok(json!({"allowed": verdicts}))
        }
        "ports" => {
            // The six typed heads in one step (CAP-321/322/334): epistemic split, halt depth,
            // mid-pass COMPUTE_TRAP, state delta, COPY_SPAN pointer and the proof receipt.
            let h: Vec<f32> = f64s(input, "hidden")?
                .into_iter()
                .map(|x| x as f32)
                .collect();
            let trap = match input.get("trap") {
                None | Some(Value::Null) => None,
                Some(_) => Some(text(input, "trap")?),
            };
            let artifact = text(input, "artifact")?;
            let ptr = crate::fourth_mode::CopySpanPointer {
                artifact_id: "art_deep".into(),
                byte_start: uint(input, "ptr_start", u32::MAX as u64)? as usize,
                byte_len: uint(input, "ptr_len", u32::MAX as u64)? as usize,
            };
            let pointed =
                String::from_utf8_lossy(ptr.resolve_exact(artifact.as_bytes())?).into_owned();
            let patch: BTreeMap<String, String> =
                serde_json::from_value(get(input, "patch")?.clone())
                    .map_err(|_| bad("`patch` must map strings to strings"))?;
            if patch.len() > MAX_ITEMS {
                return Err(bad("`patch` is too large"));
            }
            let ports = crate::fourth_mode::TypedOutputPorts::evaluate_step(
                &h,
                text(input, "candidate")?,
                trap,
                patch,
                Some(ptr),
                num(input, "abstain_tau")? as f32,
            )?;
            let mut v = serde_json::to_value(&ports).map_err(|_| bad("ports do not serialize"))?;
            v["pointer_text"] = json!(pointed);
            Ok(v)
        }
        "rat_units" => {
            // Exact rational sum (CAP-324) and SI unit algebra (CAP-325).
            let mut acc = crate::fourth_mode_domains::BigRat64::new(0, 1)?;
            for f in arr(input, "fracs")? {
                let p = f
                    .as_array()
                    .filter(|p| p.len() == 2)
                    .ok_or_else(|| bad("fraction must be [num, den]"))?;
                let n = p[0].as_i64().ok_or_else(|| bad("numerator"))?;
                let d = p[1].as_i64().ok_or_else(|| bad("denominator"))?;
                acc = acc.checked_add(crate::fourth_mode_domains::BigRat64::new(n, d)?)?;
            }
            let unit = |k: &str| -> Result<crate::fourth_mode_domains::DimensionalUnitVector> {
                let v: [i8; 8] = serde_json::from_value(get(input, k)?.clone())
                    .map_err(|_| bad("unit must be 8 small integers"))?;
                Ok(crate::fourth_mode_domains::DimensionalUnitVector(v))
            };
            let (a, b) = (unit("unit_a")?, unit("unit_b")?);
            Ok(
                json!({"num": acc.num, "den": acc.den, "can_add": a.can_add(b), "product": a.multiply(b).0}),
            )
        }
        "hoare" => {
            // {requires} fn {ensures} proof over u8 arithmetic (CAP-399 bit-vector prover).
            let body = text(input, "body")?;
            let post = text(input, "post")?;
            check(
                hoare_body(body).is_some() && hoare_post(post).is_some(),
                "body / post not in the fixture allow-list",
            )?;
            let (ra, rb) = (uint(input, "ra", 255)?, uint(input, "rb", 255)?);
            let src = format!("/// requires: a <= {ra} && b <= {rb}\n/// ensures: {post}\nfn f(a: u8, b: u8) -> u8 {{ {body} }}\n");
            let prog = crate::fourth_mode_hoare::parse_program(&src)?;
            match crate::fourth_mode_hoare::verify_fn(&prog, "f", 2_000_000)? {
                crate::fourth_mode_hoare::Verdict::Proved => Ok(json!({"verdict": "proved"})),
                crate::fourth_mode_hoare::Verdict::Violated {
                    inputs, replayed, ..
                } => Ok(
                    json!({"verdict": "violated", "a": inputs.get("a"), "b": inputs.get("b"), "replayed": replayed}),
                ),
                // SECURITY: fail closed — "unsupported" and "unknown" are never reported as a result.
                _ => Err(bad("prover gave no verdict")),
            }
        }
        "copy_ast" => {
            // AST-subtree pointer: copy one item as a token tree with identifier renames (CAP-327 family).
            let renames: BTreeMap<String, String> =
                serde_json::from_value(get(input, "renames")?.clone())
                    .map_err(|_| bad("`renames` must map strings to strings"))?;
            if renames.len() > MAX_ITEMS {
                return Err(bad("`renames` is too large"));
            }
            Ok(
                json!({"item": crate::fourth_mode_typed_output::copy_item_with_renames(text(input, "src")?, text(input, "symbol")?, &renames)?}),
            )
        }
        "type_trap" => {
            // Type trap (CAP-330): calls to members the project twin does not define.
            let twin = vec![("src/store.rs".to_string(), text(input, "twin")?.to_string())];
            let traps = crate::fourth_mode_profiles::type_traps_for(&twin, text(input, "code")?)?;
            Ok(
                json!({"traps": traps.into_iter().map(|(l, t, n)| json!([l, t, n])).collect::<Vec<_>>()}),
            )
        }
        "gate" => {
            // Self-contamination firewall (CAP-125/CAP-365): only verified, non-model-hypothesis rows
            // enter the .nxdataset ledger; near-duplicate chunks are damped before recall.
            let mut ledger = crate::fourth_mode::NxDatasetLedger::new();
            let mut accepted = Vec::new();
            for (i, r) in arr(input, "rows")?.iter().enumerate() {
                let origin: crate::fourth_mode::OriginTrustClass =
                    serde_json::from_value(get(r, "origin")?.clone())
                        .map_err(|_| bad("unknown origin class"))?;
                let row = ledger_row(i, origin, text(r, "proof")?, "lin", "peer");
                let passed = get(r, "passed")?
                    .as_bool()
                    .ok_or_else(|| bad("`passed` must be a bool"))?;
                accepted.push(ledger.append_verified_row(row, passed).is_ok());
            }
            let chunks = strs(input, "chunks")?;
            let refs: Vec<&str> = chunks.iter().map(String::as_str).collect();
            Ok(
                json!({"accepted": accepted, "rows": ledger.rows.len(), "kept": crate::fourth_mode_provenance::damp_near_duplicates(&refs, 0.8)}),
            )
        }
        "unlearn" => {
            // Surgical unlearning (CAP-210/CAP-368): drop every row of one lineage or peer.
            let mut ledger = crate::fourth_mode::NxDatasetLedger::new();
            for (i, r) in arr(input, "rows")?.iter().enumerate() {
                let row = ledger_row(
                    i,
                    crate::fourth_mode::OriginTrustClass::VerifiedSandboxTest,
                    "proof",
                    text(r, "lineage")?,
                    text(r, "peer")?,
                );
                ledger.append_verified_row(row, true)?;
            }
            let removed = ledger.surgical_unlearn(text(input, "target")?);
            let left: Vec<[String; 2]> = ledger
                .rows
                .values()
                .map(|r| [r.merkle_lineage_hash.clone(), r.origin_peer_pubkey.clone()])
                .collect();
            Ok(json!({"removed": removed, "left": left}))
        }
        _ => Err(bad(format!("unknown op `{op}`"))),
    }
}

/// The u8 function bodies the `hoare` op accepts, each with its native (checked) meaning, used by
/// the independent exhaustive check. `None` from the closure = the body panics (overflow).
fn hoare_body(b: &str) -> Option<fn(u8, u8) -> Option<u8>> {
    Some(match b {
        "a & b" => |a, b| Some(a & b),
        "a ^ b" => |a, b| Some(a ^ b),
        "a | b" => |a, b| Some(a | b),
        "(a & b) + ((a ^ b) >> 1)" => |a, b| (a & b).checked_add((a ^ b) >> 1),
        "a + b" => |a, b| a.checked_add(b),
        "a - b" => |a, b| a.checked_sub(b),
        "(a + b) >> 1" => |a, b| a.checked_add(b).map(|x| x >> 1),
        _ => return None,
    })
}

/// The post-conditions the `hoare` op accepts, with their native meaning.
fn hoare_post(p: &str) -> Option<fn(u8, u8, u8) -> bool> {
    Some(match p {
        "result <= a.max(b)" => |a, b, r| r <= a.max(b),
        "result >= a.min(b)" => |a, b, r| r >= a.min(b),
        "result <= a" => |a, _, r| r <= a,
        _ => return None,
    })
}

/// One `.nxdataset` row for the gate / unlearn ops (row ids differ by `i`).
fn ledger_row(
    i: usize,
    origin: crate::fourth_mode::OriginTrustClass,
    proof: &str,
    lineage: &str,
    peer: &str,
) -> crate::fourth_mode::NxDatasetRow {
    crate::fourth_mode::NxDatasetRow {
        row_id: String::new(),
        domain_tags: vec!["deep".into()],
        problem_ast_hash: format!("p{i}"),
        failed_attempt_dpo_negative: None,
        verified_solution_dpo_positive: format!("solution {i}"),
        verifier_proof_hash: proof.to_string(),
        origin_trust: origin,
        surprise_score: 0.5,
        spdx_license: "Apache-2.0".into(),
        merkle_lineage_hash: lineage.to_string(),
        origin_peer_pubkey: peer.to_string(),
    }
}

/// Code points the Trojan-Unicode filter must remove (bidi overrides / isolates, tag block, ZWSP, LRM/RLM,
/// ALM, BOM), written out independently of the filters under test.
fn forbidden(c: char) -> bool {
    let u = c as u32;
    (0x202A..=0x202E).contains(&u)
        || (0x2066..=0x2069).contains(&u)
        || (0xE0000..=0xE007F).contains(&u)
        || [0x200B, 0x200E, 0x200F, 0x061C, 0xFEFF].contains(&u)
}

/// Independent check of one output.
pub fn verify_op(op: &str, input: &Value, out: &Value) -> Result<()> {
    match op {
        "mux" => {
            // Each channel's seqs, in input order, equal the demuxed lists.
            let mut want: BTreeMap<String, Vec<u64>> = BTreeMap::new();
            for c in arr(input, "chunks")? {
                want.entry(text(c, "channel")?.to_string())
                    .or_default()
                    .push(uint(c, "seq", u32::MAX as u64)?);
            }
            let got: BTreeMap<String, Vec<u64>> =
                serde_json::from_value(get(out, "channels")?.clone())
                    .map_err(|_| bad("channels"))?;
            check(got == want, "demux lost, reordered or moved a chunk")?;
            check(out["sse_bytes"].as_u64().unwrap_or(0) > 0, "empty stream")
        }
        "deriv" => {
            let e = crate::fourth_mode_traps::Expr::parse(text(input, "expr")?)?;
            let var = text(input, "var")?;
            let at = num(input, "at")?;
            let f = |x: f64| {
                let mut env = BTreeMap::new();
                env.insert(var.to_string(), x);
                e.eval(&env)
            };
            let h = 1e-5 * (1.0 + at.abs());
            let numeric = (f(at + h)? - f(at - h)?) / (2.0 * h);
            check(close(num(out, "value")?, f(at)?, 1e-10), "value")?; // output floats are canonical to 12 digits
            check(
                close(num(out, "derivative")?, numeric, 1e-5),
                "derivative differs from the central difference",
            )
        }
        "sat" => {
            let n = uint(input, "n", 64)? as usize;
            let clauses: Vec<Vec<i64>> = arr(input, "clauses")?
                .iter()
                .map(|c| {
                    c.as_array()
                        .map(|l| l.iter().filter_map(Value::as_i64).collect())
                        .unwrap_or_default()
                })
                .collect();
            let sat_under = |m: &dyn Fn(usize) -> bool| {
                clauses.iter().all(|c| {
                    c.iter()
                        .any(|&l| m(l.unsigned_abs() as usize - 1) == (l > 0))
                })
            };
            if out["sat"] == true {
                let model: Vec<bool> =
                    serde_json::from_value(get(out, "model")?.clone()).map_err(|_| bad("model"))?;
                check(
                    model.len() == n && sat_under(&|i| model[i]),
                    "model does not satisfy every clause",
                )
            } else {
                // Brute force over every assignment (fixtures keep n <= 16).
                check(n <= 16, "unsat claim on a formula too large to brute-force")?;
                check(
                    (0u32..1 << n).all(|a| !sat_under(&|i| a >> i & 1 == 1)),
                    "an assignment satisfies the 'unsat' formula",
                )
            }
        }
        "regex" => {
            let re = regex::Regex::new(&format!("^(?:{})$", text(out, "pattern")?))
                .map_err(|_| bad("pattern does not compile"))?;
            check(
                strs(input, "pos")?.iter().all(|p| re.is_match(p)),
                "a positive is rejected",
            )?;
            check(
                !strs(input, "neg")?.iter().any(|p| re.is_match(p)),
                "a negative is accepted",
            )
        }
        "copy" => {
            let a = text(input, "artifact")?;
            let mut want = String::new();
            for s in arr(input, "spans")? {
                let (st, ln) = (
                    uint(s, "start", u32::MAX as u64)? as usize,
                    uint(s, "len", u32::MAX as u64)? as usize,
                );
                want.push_str(a.get(st..st + ln).ok_or_else(|| bad("span"))?);
                want.push('|');
            }
            check(
                text(out, "text")? == want,
                "spliced text differs from the artifact bytes",
            )
        }
        "contrast" => {
            let e = f64s(input, "expert")?;
            let a = f64s(input, "amateur")?;
            let (alpha, beta) = (num(input, "alpha")?, num(input, "beta")?);
            let lsm = |v: &[f64]| {
                let m = v.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
                let z = v.iter().map(|x| (x - m).exp()).sum::<f64>().ln() + m;
                v.iter().map(|x| x - z).collect::<Vec<f64>>()
            };
            let (le, la) = (lsm(&e), lsm(&a));
            let cut = le.iter().cloned().fold(f64::NEG_INFINITY, f64::max) + alpha.ln();
            let plaus: Vec<usize> = (0..le.len()).filter(|&i| le[i] >= cut - 1e-5).collect();
            let got: Vec<usize> = serde_json::from_value(get(out, "plausible")?.clone())
                .map_err(|_| bad("plausible"))?;
            // The plausible set may differ only on f32 ties at the cut.
            check(
                got.iter().all(|i| le[*i] >= cut - 1e-4)
                    && plaus.iter().all(|i| got.contains(i) || le[*i] < cut + 1e-4),
                "plausible set",
            )?;
            let choice = out["choice"].as_u64().ok_or_else(|| bad("choice"))? as usize;
            let score = |i: usize| (1.0 + beta) * le[i] - beta * la[i]; // CAP-340 contrastive objective
            let best = got
                .iter()
                .map(|&i| score(i))
                .fold(f64::NEG_INFINITY, f64::max);
            check(
                got.contains(&choice) && score(choice) >= best - 1e-4,
                "choice is not the best plausible contrastive score",
            )
        }
        "split" => {
            let ms: Vec<Vec<f64>> = arr(input, "members")?
                .iter()
                .map(|m| {
                    m.as_array()
                        .map(|v| v.iter().filter_map(Value::as_f64).collect())
                        .unwrap_or_default()
                })
                .collect();
            let k = ms.len() as f64;
            let h = |p: &[f64]| {
                -p.iter()
                    .filter(|x| **x > 0.0)
                    .map(|x| x * x.ln())
                    .sum::<f64>()
            };
            let mean: Vec<f64> = (0..ms[0].len())
                .map(|i| ms.iter().map(|m| m[i]).sum::<f64>() / k)
                .collect();
            let total = h(&mean);
            let alea = ms.iter().map(|m| h(m)).sum::<f64>() / k;
            let epi = (total - alea).max(0.0);
            check(
                close(num(out, "total")?, total, 1e-9)
                    && close(num(out, "aleatoric")?, alea, 1e-9)
                    && (num(out, "epistemic")? - epi).abs() < 1e-9,
                "entropy split",
            )?;
            check(
                out["abstain"] == json!(epi > num(input, "tau")?),
                "abstain decision",
            )
        }
        "ledger" => {
            let cs = arr(input, "claims")?;
            let key = |c: &Value| {
                (
                    c["subject"].as_str().unwrap_or("").trim().to_lowercase(),
                    c["attribute"].as_str().unwrap_or("").trim().to_lowercase(),
                )
            };
            let mut want = 0usize;
            let mut seen: Vec<&Value> = Vec::new();
            for c in cs {
                if seen.contains(&c) {
                    continue; // exact duplicates are stored once
                }
                want += seen
                    .iter()
                    .filter(|s| {
                        key(s) == key(c)
                            && s["value"].as_str().map(str::trim)
                                != c["value"].as_str().map(str::trim)
                    })
                    .count();
                seen.push(c);
            }
            check(
                out["contradictions"].as_array().map(Vec::len) == Some(want),
                "contradiction pair count",
            )?;
            let known = strs(input, "known")?;
            let prov = input.get("prov").and_then(Value::as_str);
            let status = text(input, "status")?;
            // EC-05: a "completed" update needs a provenance id that is known; other statuses pass.
            let ok = status != "completed"
                || prov
                    .map(|p| known.iter().any(|k| k == p.trim()))
                    .unwrap_or(false);
            check(out["ec05_accepted"] == json!(ok), "completion decision")
        }
        "cycles" => {
            let edges: Vec<(String, String)> = arr(input, "edges")?
                .iter()
                .map(|e| {
                    (
                        e[0].as_str().unwrap_or("").into(),
                        e[1].as_str().unwrap_or("").into(),
                    )
                })
                .collect();
            let reach = |a: &str, b: &str| {
                let mut st = vec![a.to_string()];
                let mut vis = BTreeSet::new();
                while let Some(x) = st.pop() {
                    for (p, q) in &edges {
                        if *p == x && vis.insert(q.clone()) {
                            if q == b {
                                return true;
                            }
                            st.push(q.clone());
                        }
                    }
                }
                false
            };
            let cycles: Vec<Vec<String>> =
                serde_json::from_value(get(out, "cycles")?.clone()).map_err(|_| bad("cycles"))?;
            for c in &cycles {
                for a in c {
                    check(reach(a, a), "a reported claim is not on a cycle")?;
                    check(
                        c.iter().all(|b| reach(a, b)),
                        "a reported group is not strongly connected",
                    )?;
                }
            }
            let nodes: BTreeSet<&String> = edges.iter().flat_map(|(a, b)| [a, b]).collect();
            for n in nodes {
                if reach(n, n) {
                    check(
                        cycles.iter().any(|c| c.contains(n)),
                        "a claim on a cycle was not reported",
                    )?;
                }
            }
            Ok(())
        }
        "bisect" => {
            let n = uint(input, "generations", 4096)? as f64;
            check(
                out["first_bad"].as_u64() == Some(uint(input, "bad_from", 4096)?),
                "first bad generation",
            )?;
            check(
                out["calls"].as_u64().unwrap_or(u64::MAX) as f64 <= n.log2().ceil() + 1.0,
                "too many probes",
            )
        }
        "sanitize" => {
            let t = text(input, "text")?;
            // The airlock keeps ZWJ / ZWNJ (emoji, scripts); the source-code sanitizer removes them too.
            let visible: String = t.chars().filter(|c| !forbidden(*c)).collect();
            let code_bad = |c: char| forbidden(c) || c == '\u{200C}' || c == '\u{200D}';
            let code_clean: String = t.chars().filter(|c| !code_bad(*c)).collect();
            let removed = t.chars().filter(|c| code_bad(*c)).count();
            check(
                text(out, "airlock")? == visible,
                "airlock output differs from the text minus hidden controls",
            )?;
            check(
                text(out, "clean")? == code_clean,
                "sanitizer output differs from the text minus hidden controls",
            )?;
            check(
                out["stripped"].as_u64() == Some(removed as u64),
                "sanitizer count",
            )
        }
        "slop" => {
            let lock: BTreeSet<String> = strs(input, "lock")?.into_iter().collect();
            let want: Vec<bool> = strs(input, "proposed")?
                .iter()
                .map(|p| lock.contains(p))
                .collect();
            check(out["allowed"] == json!(want), "slopsquat verdicts")
        }
        "ports" => {
            let h = f64s(input, "hidden")?;
            let (h32, n): (Vec<f64>, f64) =
                (h.iter().map(|x| *x as f32 as f64).collect(), h.len() as f64);
            let mean = h32.iter().sum::<f64>() / n;
            let sd = (h32.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n).sqrt();
            let sa = (sd * 0.5).clamp(0.0, 1.0);
            let se = (sd / (1.0 + 4.0 * mean.abs())).clamp(0.0, 1.0);
            let ep = get(out, "h_epistemic")?;
            let (osa, ose) = (num(ep, "sigma_aleatoric")?, num(ep, "sigma_epistemic")?);
            check(
                close(osa, sa, 1e-4) && close(ose, se, 1e-4),
                "epistemic split differs from the f64 moments",
            )?;
            let tau = num(input, "abstain_tau")? as f32;
            let abstain = (ose as f32) > tau;
            check(
                ep["should_abstain_and_ask"] == json!(abstain),
                "abstain decision",
            )?;
            let want_halt = if ose < 0.10 {
                json!({"early_exit": {"exit_layer": 6}})
            } else if ose > 0.45 {
                json!({"deep_ponder_coconut": {"continuous_thought_steps": 4}})
            } else {
                json!("standard_pass")
            };
            check(out["h_halt"] == want_halt, "halt depth")?;
            // COMPUTE_TRAP: fixtures are dyadic, so an independent parser must agree exactly.
            let trap_v = match input.get("trap").and_then(Value::as_str) {
                Some(t) => {
                    let v = crate::fourth_mode_traps::Expr::parse(t)?.eval(&BTreeMap::new())?;
                    check(
                        out["h_compute_trap_exact_result"].as_f64() == Some(v),
                        "COMPUTE_TRAP value",
                    )?;
                    Some(v)
                }
                None => {
                    check(
                        out["h_compute_trap_exact_result"].is_null(),
                        "trap fired without an expression",
                    )?;
                    None
                }
            };
            let cand = text(input, "candidate")?;
            let want_text = if abstain {
                format!(
                    "<ABSTAIN_AND_ASK sigma_epistemic={:.3}: insufficient grounded evidence>",
                    ose as f32
                )
            } else if let Some(v) = trap_v {
                format!("{cand} [COMPUTE_TRAP_EXACT={v}]")
            } else {
                cand.to_string()
            };
            check(text(out, "h_text")? == want_text, "text head")?;
            let mut d = Sha256::new();
            d.update(b"NEXUS_PROOF_RECEIPT_V1:");
            d.update(want_text.as_bytes());
            d.update((ose as f32).to_bits().to_le_bytes());
            if let Some(v) = trap_v {
                d.update(v.to_bits().to_le_bytes());
            }
            check(
                text(out, "proof_receipt_sha256")?
                    == format!("nxproof_{}", hex::encode(d.finalize())),
                "proof receipt",
            )?;
            let (st, ln) = (
                uint(input, "ptr_start", u32::MAX as u64)? as usize,
                uint(input, "ptr_len", u32::MAX as u64)? as usize,
            );
            check(
                text(out, "pointer_text")?
                    == text(input, "artifact")?.get(st..st + ln).unwrap_or("\u{0}"),
                "pointer bytes",
            )?;
            check(out["h_state_delta"] == input["patch"], "state delta")
        }
        "rat_units" => {
            // Exact i128 sum over the common denominator, reduced by gcd.
            let (mut n, mut d) = (0i128, 1i128);
            for f in arr(input, "fracs")? {
                let (a, b) = (
                    f[0].as_i64().unwrap_or(0) as i128,
                    f[1].as_i64().unwrap_or(1) as i128,
                );
                n = n * b + a * d;
                d *= b;
            }
            let g = {
                let (mut x, mut y) = (n.abs(), d.abs());
                while y != 0 {
                    (x, y) = (y, x % y);
                }
                x.max(1)
            };
            let (n, d) = if d < 0 {
                (-n / g, -d / g)
            } else {
                (n / g, d / g)
            };
            check(
                out["num"].as_i64().map(i128::from) == Some(n)
                    && out["den"].as_i64().map(i128::from) == Some(d),
                "rational sum",
            )?;
            let ua: Vec<i64> =
                serde_json::from_value(get(input, "unit_a")?.clone()).map_err(|_| bad("unit"))?;
            let ub: Vec<i64> =
                serde_json::from_value(get(input, "unit_b")?.clone()).map_err(|_| bad("unit"))?;
            check(out["can_add"] == json!(ua == ub), "unit addability")?;
            let prod: Vec<i64> = ua
                .iter()
                .zip(&ub)
                .map(|(x, y)| (x + y).clamp(-128, 127))
                .collect();
            check(out["product"] == json!(prod), "unit product")
        }
        "hoare" => {
            let body = hoare_body(text(input, "body")?).ok_or_else(|| bad("body"))?;
            let post = hoare_post(text(input, "post")?).ok_or_else(|| bad("post"))?;
            let (ra, rb) = (uint(input, "ra", 255)? as u8, uint(input, "rb", 255)? as u8);
            let fails = |a: u8, b: u8| body(a, b).map(|r| !post(a, b, r)).unwrap_or(true);
            // Exhaustive native evaluation of every input inside the pre-condition.
            let any_fail = (0..=ra).any(|a| (0..=rb).any(|b| fails(a, b)));
            match text(out, "verdict")? {
                "proved" => check(!any_fail, "proved, but an input inside Pre fails natively"),
                "violated" => {
                    let (a, b) = (uint(out, "a", 255)? as u8, uint(out, "b", 255)? as u8);
                    check(
                        out["replayed"] == true && a <= ra && b <= rb && fails(a, b),
                        "counterexample is not a real failure inside Pre",
                    )
                }
                _ => Err(bad("verify: verdict")),
            }
        }
        "copy_ast" => {
            // Slice the item by brace matching (fixtures keep braces out of strings), then rename
            // whole identifiers outside string literals.
            let src = text(input, "src")?;
            let sym = text(input, "symbol")?;
            let start = src
                .find(&format!("pub fn {sym}("))
                .ok_or_else(|| bad("symbol"))?;
            let open = start + src[start..].find('{').ok_or_else(|| bad("brace"))?;
            let mut depth = 0i32;
            let mut end = open;
            for (i, c) in src[open..].char_indices() {
                depth += (c == '{') as i32 - (c == '}') as i32;
                if depth == 0 {
                    end = open + i + 1;
                    break;
                }
            }
            let renames: BTreeMap<String, String> =
                serde_json::from_value(get(input, "renames")?.clone())
                    .map_err(|_| bad("renames"))?;
            let mut want = String::new();
            for (k, part) in src[start..end].split('"').enumerate() {
                if k > 0 {
                    want.push('"');
                }
                if k % 2 == 1 {
                    want.push_str(part); // inside a string literal: untouched
                    continue;
                }
                // Small test-harness loop (a few string segments); compiling here keeps the error path local.
                #[allow(clippy::regex_creation_in_loops)]
                let words =
                    regex::Regex::new(r"[A-Za-z_][A-Za-z0-9_]*").map_err(|_| bad("regex"))?;
                want.push_str(&words.replace_all(part, |c: &regex::Captures| {
                    renames
                        .get(&c[0])
                        .cloned()
                        .unwrap_or_else(|| c[0].to_string())
                }));
            }
            check(
                text(out, "item")? == want,
                "copied item differs from the brace-matched, renamed slice",
            )
        }
        "type_trap" => {
            let methods: BTreeSet<String> = regex::Regex::new(r"fn ([a-z_][a-z0-9_]*)\(")
                .map_err(|_| bad("regex"))?
                .captures_iter(text(input, "twin")?)
                .map(|c| c[1].to_string())
                .collect();
            let call = regex::Regex::new(r"\bs\.([a-z_][a-z0-9_]*)\(").map_err(|_| bad("regex"))?;
            let mut want = Vec::new();
            for (i, line) in text(input, "code")?.lines().enumerate() {
                for c in call.captures_iter(line) {
                    if !methods.contains(&c[1]) {
                        want.push(json!([i + 1, "Store", c[1].to_string()]));
                    }
                }
            }
            check(
                out["traps"] == json!(want),
                "type traps differ from the twin's member list",
            )
        }
        "gate" => {
            let want: Vec<bool> = arr(input, "rows")?
                .iter()
                .map(|r| {
                    r["passed"] == true
                        && r["origin"] != "UNVERIFIED_MODEL_HYPOTHESIS"
                        && !r["proof"].as_str().unwrap_or("").trim().is_empty()
                })
                .collect();
            check(
                out["accepted"] == json!(want),
                "firewall admitted an unverified or model-hypothesis row",
            )?;
            check(
                out["rows"].as_u64() == Some(want.iter().filter(|x| **x).count() as u64),
                "ledger row count",
            )?;
            // Fixture chunks are either exact repeats or share no words: keep exactly the first copies.
            let chunks = strs(input, "chunks")?;
            let first: Vec<usize> = (0..chunks.len())
                .filter(|&i| !chunks[..i].contains(&chunks[i]))
                .collect();
            check(out["kept"] == json!(first), "near-duplicate damping")
        }
        "unlearn" => {
            let target = text(input, "target")?;
            let rows = arr(input, "rows")?;
            let hit = |r: &Value| r["lineage"] == target || r["peer"] == target;
            check(
                out["removed"].as_u64() == Some(rows.iter().filter(|r| hit(r)).count() as u64),
                "removed row count",
            )?;
            let left = arr(out, "left")?;
            check(
                left.len() == rows.len() - rows.iter().filter(|r| hit(r)).count(),
                "rows left",
            )?;
            check(
                left.iter().all(|l| l[0] != target && l[1] != target),
                "a row of the unlearned lineage / peer survived",
            )
        }
        _ => Err(bad(format!("unknown op `{op}`"))),
    }
}

impl RecordTopic for IxXDeepTopic {
    fn domain_topic(self) -> (u8, u8) {
        let i = IX_X_DEEP_TOPICS
            .iter()
            .position(|t| *t == self)
            .unwrap_or(0) as u8;
        (9 + i / 5, i % 5)
    }
    fn slug(self) -> &'static str {
        match self {
            Self::TypedHeads => "ix_0_typed_heads",
            Self::MathTrap => "ix_1_math_trap",
            Self::SatRegex => "ix_2_sat_regex",
            Self::CopySpan => "ix_3_copy_span",
            Self::Contrast => "ix_4_contrast",
            Self::Uncertainty => "x_0_uncertainty",
            Self::Ec05Ledger => "x_1_ec05_ledger",
            Self::EchoFirewall => "x_2_echo_firewall",
            Self::BisectUnlearn => "x_3_bisect_unlearn",
            Self::SlopTrojan => "x_4_slop_trojan",
        }
    }
    fn ops(self) -> &'static [&'static str] {
        match self {
            Self::TypedHeads => &["mux", "ports"],
            Self::MathTrap => &["deriv", "rat_units"],
            Self::SatRegex => &["sat", "regex", "hoare"],
            Self::CopySpan => &["copy", "copy_ast"],
            Self::Contrast => &["contrast", "type_trap"],
            Self::Uncertainty => &["split"],
            Self::Ec05Ledger => &["ledger"],
            Self::EchoFirewall => &["cycles", "gate"],
            Self::BisectUnlearn => &["bisect", "unlearn"],
            Self::SlopTrojan => &["sanitize", "slop"],
        }
    }
    fn config(self, copy: u8) -> Result<DeepConfig> {
        if !(1..=8).contains(&copy) {
            return Err(bad("deep: copy must be 1..=8"));
        }
        let c = copy as f64;
        let mut p = BTreeMap::new();
        p.insert("gain".to_string(), 0.5 + 0.02 * c);
        p.insert("size".to_string(), 3.0 + c);
        p.insert("scale".to_string(), 0.5 + 0.25 * c);
        p.insert("tau".to_string(), 0.05 * c);
        let (d, t) = self.domain_topic();
        Ok(DeepConfig {
            copy,
            seed: (d as u64) << 32 | (t as u64) << 16 | copy as u64,
            params: p,
        })
    }
    fn run_op(self, op: &str, input: &Value) -> Result<Value> {
        run_op(op, input)
    }
    fn record(self, cfg: &DeepConfig, k: u64) -> Result<Value> {
        let ops = self.ops();
        let op = ops[(k as usize) % ops.len()];
        let s = mix(cfg.seed, k + 1);
        let size = param(cfg, "size")? as usize;
        let scale = param(cfg, "scale")?;
        let pick = |i: u64, n: u64| mix(s, i) % n;
        let v = match op {
            "mux" => {
                let chans = ["text", "state_delta", "citation", "epistemic"];
                let chunks: Vec<Value> = (0..size as u64 + 2)
                    .map(|i| json!({"seq": i, "channel": chans[pick(i, 4) as usize], "payload": {"t": format!("part {i}\nline \"{}\"", pick(100 + i, 1000))}}))
                    .collect();
                json!({"chunks": chunks})
            }
            "deriv" => {
                let forms = [
                    "sin(x)*x^2 + 3*x",
                    "exp(x/4) - ln(x^2 + 1)",
                    "sqrt(x^2 + 2) * cos(x)",
                    "tanh(x) / (x^2 + 1) + x^3",
                ];
                json!({"expr": forms[pick(1, 4) as usize], "var": "x", "at": seeded(s, 1, scale * 2.0)[0]})
            }
            "sat" => {
                let n = (size + 4).min(16);
                let clauses: Vec<Vec<i64>> = (0..(n as u64 * 4))
                    .map(|i| {
                        (0..3)
                            .map(|j| {
                                let v = pick(i * 3 + j, n as u64) as i64 + 1;
                                if pick(1000 + i * 3 + j, 2) == 0 {
                                    v
                                } else {
                                    -v
                                }
                            })
                            .collect()
                    })
                    .collect();
                json!({"n": n, "clauses": clauses})
            }
            "regex" => {
                let stem = ["id", "ab", "nx"][pick(2, 3) as usize];
                let pos: Vec<String> = (0..3)
                    .map(|i| format!("{stem}-{}", 10 + pick(10 + i, 89)))
                    .collect();
                let neg: Vec<String> = vec![
                    format!("{stem}_{}", pick(20, 9)),
                    format!("x{stem}-1"),
                    format!("{stem}-"),
                ];
                json!({"pos": pos, "neg": neg})
            }
            "copy" => {
                let artifact: String = (0..(40 + size * 8))
                    .map(|i| (b'a' + (pick(i as u64, 26) as u8)) as char)
                    .collect();
                let spans: Vec<Value> = (0..3u64)
                    .map(|i| {
                        let st = pick(50 + i, (artifact.len() - 8) as u64);
                        json!({"start": st, "len": 1 + pick(60 + i, 7)})
                    })
                    .collect();
                json!({"artifact": artifact, "spans": spans})
            }
            "contrast" => {
                let v = 6 + size;
                json!({"expert": seeded(s, v, 3.0 * scale), "amateur": seeded(mix(s, 7), v, 3.0 * scale), "alpha": 0.1, "beta": 0.5})
            }
            "split" => {
                let v = 3 + size % 4;
                let members: Vec<Vec<f64>> = (0..3u64)
                    .map(|m| {
                        let raw: Vec<f64> = seeded(mix(s, m), v, scale)
                            .into_iter()
                            .map(|x| x.exp())
                            .collect();
                        let z: f64 = raw.iter().sum();
                        let mut p: Vec<f64> = raw.iter().map(|x| x / z).collect();
                        // Exact sum 1 within the primitive's 1e-6 check.
                        let rest: f64 = p[1..].iter().sum();
                        p[0] = 1.0 - rest;
                        p
                    })
                    .collect();
                json!({"members": members, "tau": param(cfg, "tau")?})
            }
            "ledger" => {
                let subs = ["Rhine", "Danube", "Elbe"];
                let claims: Vec<Value> = (0..size as u64 + 2)
                    .map(|i| json!({"subject": subs[pick(i, 3) as usize], "attribute": "length_km", "value": format!("{}", 1000 + 100 * pick(30 + i, 3)), "citation": format!("doc{i}#L{}", pick(40 + i, 90) + 1)}))
                    .collect();
                let known: Vec<String> = (0..3).map(|i| format!("prov-{i}")).collect();
                let status = ["completed", "in_progress", "completed"][pick(5, 3) as usize];
                json!({"claims": claims, "status": status, "prov": format!("prov-{}", pick(6, 5)), "known": known})
            }
            "cycles" => {
                let nodes = size + 3;
                let edges: Vec<Value> = (0..nodes as u64 + 2)
                    .map(|i| {
                        json!([
                            format!("c{}", pick(i, nodes as u64)),
                            format!("c{}", pick(70 + i, nodes as u64))
                        ])
                    })
                    .collect();
                json!({"edges": edges})
            }
            "bisect" => {
                let n = 8 * size + pick(3, 17) as usize + 2;
                json!({"generations": n, "bad_from": 1 + pick(4, (n - 1) as u64)})
            }
            "sanitize" => {
                let hidden = [
                    '\u{202E}',
                    '\u{2066}',
                    '\u{200B}',
                    '\u{E0041}',
                    '\u{FEFF}',
                    '\u{200D}',
                ];
                let mut t = String::from("let ok = check(user);");
                for i in 0..(size as u64) {
                    t.insert(
                        ((pick(80 + i, t.len() as u64) as usize)..=t.len())
                            .find(|p| t.is_char_boundary(*p))
                            .unwrap_or(t.len()),
                        hidden[pick(90 + i, hidden.len() as u64) as usize],
                    );
                }
                json!({"text": t + " // done"})
            }
            "slop" => {
                // Record k carries its own crate name so no two records of a stream are byte-identical
                // (the harness tombstone column refuses re-entry of identical input).
                let own = format!("nx-crate-{k}");
                let lock = vec!["serde", "tokio", "ring", "regex", own.as_str()];
                let proposed = vec![
                    "serde",
                    "tokio-utils-pro",
                    "ring",
                    ["regexx", "regex"][pick(9, 2) as usize],
                    own.as_str(),
                ];
                json!({"lock": lock, "proposed": proposed})
            }
            "ports" => {
                let traps = [
                    "(17 + 25) * 3 - 8 / 2",
                    "1024 / 16 + 7 * (3 - 5)",
                    "(2.5 + 0.25) * 4",
                ];
                let artifact = format!(
                    "sha256:{} uuid:{}",
                    hex::encode(Sha256::digest(s.to_le_bytes())),
                    pick(7, 1_000_000)
                );
                let st = pick(8, 20);
                let trap = if pick(9, 3) == 0 {
                    Value::Null
                } else {
                    json!(traps[pick(10, 3) as usize])
                };
                json!({
                    "hidden": seeded(s, 4 + size, scale),
                    "candidate": format!("answer {k}"),
                    "trap": trap,
                    "artifact": artifact,
                    "ptr_start": st,
                    "ptr_len": 1 + pick(11, 30),
                    "patch": {"step": format!("{k}"), "phase": (["plan", "act", "check"][pick(12, 3) as usize])},
                    "abstain_tau": ([0.05, 0.2, 0.4][pick(13, 3) as usize]),
                })
            }
            "rat_units" => {
                let fracs: Vec<[i64; 2]> = (0..3u64)
                    .map(|i| [pick(20 + i, 41) as i64 - 20, 1 + pick(30 + i, 12) as i64])
                    .collect();
                let unit = |i: u64| -> Vec<i64> {
                    (0..8u64).map(|j| pick(i * 10 + j, 5) as i64 - 2).collect()
                };
                let a = unit(40);
                let b = if pick(41, 2) == 0 {
                    a.clone()
                } else {
                    unit(50)
                };
                json!({"fracs": fracs, "unit_a": a, "unit_b": b})
            }
            "hoare" => {
                let bodies = [
                    "a & b",
                    "a ^ b",
                    "a | b",
                    "(a & b) + ((a ^ b) >> 1)",
                    "a + b",
                    "a - b",
                    "(a + b) >> 1",
                ];
                let posts = ["result <= a.max(b)", "result >= a.min(b)", "result <= a"];
                json!({"body": bodies[pick(60, 7) as usize], "post": posts[pick(61, 3) as usize], "ra": pick(62, 256), "rb": pick(63, 256)})
            }
            "copy_ast" => {
                let src = format!(
                    "use std::fmt;\npub fn helper_{k}(x: u32) -> u32 {{ x + {} }}\npub fn target_{k}(count: u32) -> u32 {{\n    let label = \"count_total\";\n    let total = helper_{k}(count) * {};\n    if label.len() > 3 {{ total + count }} else {{ total }}\n}}\nstruct Other {{ count: u32 }}\n",
                    pick(70, 9) + 1,
                    pick(71, 9) + 2
                );
                json!({"src": src, "symbol": format!("target_{k}"), "renames": {"count": "n", format!("helper_{k}"): "h2"}})
            }
            "type_trap" => {
                let twin = "pub struct Store { items: u32 }\nimpl Store {\n    pub fn new() -> Self { Store { items: 0 } }\n    pub fn artifact_exists(&self, id: u32) -> bool { id < self.items }\n    pub fn item_count(&self) -> u32 { self.items }\n}\n";
                let names = [
                    "artifact_exists",
                    "artefact_exists",
                    "item_count",
                    "items_len",
                    "item_cnt",
                ];
                let (m1, m2) = (names[pick(80, 5) as usize], names[pick(81, 5) as usize]);
                json!({"twin": twin, "code": format!("fn check_{k}() {{\n    let s = Store::new();\n    let a = s.{m1}(3);\n    let b = s.{m2}(4);\n}}\n")})
            }
            "gate" => {
                let origins = [
                    "EXTERNAL_SOURCE",
                    "DETERMINISTIC_TOOL",
                    "VERIFIED_SANDBOX_TEST",
                    "UNVERIFIED_MODEL_HYPOTHESIS",
                ];
                let rows: Vec<Value> = (0..size as u64 + 2)
                    .map(|i| json!({"origin": origins[pick(90 + i, 4) as usize], "passed": pick(110 + i, 3) != 0, "proof": if pick(130 + i, 5) == 0 { String::new() } else { format!("proof{i}") }}))
                    .collect();
                let base: Vec<String> = (0..4u64)
                    .map(|b| {
                        (0..6)
                            .map(|j| format!("w{b}x{j}k{}", pick(150 + b, 1000)))
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .collect();
                let chunks: Vec<String> = (0..size as u64 + 3)
                    .map(|i| base[pick(160 + i, 4) as usize].clone())
                    .collect();
                json!({"rows": rows, "chunks": chunks})
            }
            "unlearn" => {
                let mut rows: Vec<Value> = (0..size as u64 + 3).map(|i| json!({"lineage": format!("lin{}", pick(170 + i, 3)), "peer": format!("peer{}", pick(190 + i, 3))})).collect();
                rows.push(json!({"lineage": format!("solo{k}"), "peer": "peer-solo"})); // makes each record unique
                let target = if pick(200, 2) == 0 {
                    format!("lin{}", pick(201, 3))
                } else {
                    format!("peer{}", pick(202, 3))
                };
                json!({"rows": rows, "target": target})
            }
            _ => return Err(bad("unknown op")),
        };
        Ok(json!({"op": op, "in": v}))
    }
    fn verify(self, op: &str, input: &Value, output: &Value) -> Result<()> {
        // Re-run equality first (the output is the primitive's), then the independent check.
        let again = crate::fourth_mode_world_swe_profiles::canonical_floats(run_op(op, input)?);
        if &again != output {
            return Err(bad("verify: re-run differs"));
        }
        verify_op(op, input, output)
    }
}
