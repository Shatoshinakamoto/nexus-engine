// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_profiles.rs
// @security NIST SP 800-53 SI-7 / SI-10 / AU-10 / AU-12 / CM-3 / CP-10, NIST SSDF PW.5,
//           OWASP ASVS L2 V5.1, CWE-20 / CWE-125 / CWE-345 / CWE-347 / CWE-400 / CWE-502
// Purpose: Cross-cutting "profiles" for the fourth mode Domain IX / X extended capabilities
//          (CAP-1400..CAP-1553, 2026-12-07, opt-in file). Each extended CAP is a base
//          primitive x a profile; this file builds five profiles once, over one typed event
//          enum that covers the base primitives that exist:
//            P1  64-byte aligned binary frames with zero-copy views (no JSON on the wire)
//            P2  deterministic pre-execution verifier gate (fail closed, no mutation on failure)
//            P3  tamper-evident lineage digest (SHA-256 over inputs, slice ids, output)
//                with an optional ECDSA P-256 signature (owner decision; the titles say Ed25519)
//            P6  live telemetry stream for desktop / CLI, capped at 60 frames per second
//            P8  canary parity check with automatic revert to the last good version
//          Bases covered: 6-port head, math/BigRat/unit trap, SAT + regex trap, COPY_SPAN,
//          proof receipt (Domain IX); uncertainty split, CONTRADICTS pair, self-contamination
//          firewall, weight-generation bisection, slopsquat + Trojan Source guard (Domain X).
// Inputs:  typed events from the output ports (UNTRUSTED until P2 passes), frame bytes
//          from the wire (UNTRUSTED).
// Outputs: frames, verdicts, digests, SSE text, promotion decisions.
// Security controls:
//   - CWE-20 / CWE-125 / CWE-502: frame decode checks magic, version, kind, length,
//     64-byte alignment and the SHA-256 of the payload before CBOR decoding; payloads are
//     capped at 1 MiB; CBOR is decoded into fixed Rust types only (no dynamic objects).
//   - CWE-345: P2 re-derives every claim independently (re-evaluates math, re-checks SAT
//     assignments and regex verdicts, re-hashes copy spans, re-verifies receipts).
//   - NIST AU-10 / CWE-347: P3 signatures are ECDSA P-256 via `ring`.
//   - NIST CP-10 / CM-3: P8 never promotes a candidate that breaks a canary.
// Dependencies: `ciborium` =0.2.2 (CBOR, already in Cargo.lock; OSV query 2026-12-07: no
//          advisories), `sha2`, `hex`, `serde`, `serde_json`, sibling fourth_mode modules.
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::fourth_mode::{eval_deterministic_compute_trap, OriginTrustClass, TypedOutputPorts};
use crate::fourth_mode_domains::{
    sanitize_trojan_unicode, verify_dependency_not_slopsquatted, BigRat64, DimensionalUnitVector,
};
use crate::fourth_mode_provenance::Contradiction;
use crate::fourth_mode_traps::verify_regex;
use crate::fourth_mode_typed_output::{
    sha256_hex, verify_p256_hex, CopySpanTag, NxSigner, ProofReceipt, UncertaintySplit,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

/// One typed output event from a Domain IX / X base primitive.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TypedEvent {
    /// 6-port head step (CAP-321 base).
    Head {
        ports: TypedOutputPorts,
        hidden_state: Vec<f32>,
        candidate_text: String,
        abstain_threshold: f32,
    },
    /// Math / exact rational / unit trap (CAP-323..325 base).
    Math {
        expr: String,
        value: f64,
        rational: Option<BigRat64>,
        unit: Option<DimensionalUnitVector>,
    },
    /// SAT trap (CAP-326 base).
    Sat {
        num_vars: usize,
        clauses: Vec<Vec<i32>>,
        assignment: Option<Vec<bool>>,
    },
    /// Regex linear-DFA verifier (CAP-333 base).
    Regex {
        pattern: String,
        positives: Vec<String>,
        negatives: Vec<String>,
        ok: bool,
    },
    /// COPY_SPAN pointer with the SHA-256 of the bytes it resolved to (CAP-327 base).
    CopySpan {
        tag: CopySpanTag,
        bytes_sha256: String,
    },
    /// Signed proof receipt (CAP-334 base); `trusted_key` is the key it must verify with.
    Proof {
        receipt: ProofReceipt,
        trusted_key: String,
    },
    /// Aleatoric / epistemic split over slice members (CAP-361 base).
    Uncertainty {
        members: Vec<Vec<f64>>,
        split: UncertaintySplit,
    },
    /// A preserved CONTRADICTS pair (CAP-364 base).
    Contradicts(Contradiction),
    /// Self-contamination firewall decision (CAP-365 base).
    Firewall {
        origin: OriginTrustClass,
        verifier_passed: bool,
        admitted: bool,
    },
    /// Bisection result over weight generations with the probe results it used (CAP-384 base).
    Bisect {
        generations: usize,
        first_bad: usize,
        probes: Vec<(usize, bool)>,
    },
    /// Slopsquat + Trojan Source guard result (CAP-381 / CAP-387 base).
    SupplyGuard {
        package: String,
        lockfile: Vec<String>,
        allowed: bool,
        text_in: String,
        text_out: String,
        removed: usize,
    },
    /// Mid-forward-pass compute-trap interrupt (CAP-322 base): the expression a layer raised
    /// and the exact value injected back.
    Interrupt {
        layer: u32,
        expr: String,
        value: f64,
    },
    /// Live type-checker co-loop (CAP-330 base): the twin's source files, the generated code
    /// and the traps raised as (line, receiver type, member name), in order.
    TypeTrap {
        twin: Vec<(String, String)>,
        code: String,
        traps: Vec<(usize, String, String)>,
    },
    /// Contrastive decoding step (CAP-340 base): both models' logits, the settings and the
    /// token chosen.
    Contrastive {
        expert: Vec<f32>,
        amateur: Vec<f32>,
        alpha: f32,
        beta: f32,
        token: u32,
    },
    /// Calibrated abstention decision (CAP-362 base).
    Abstain {
        hidden_state: Vec<f32>,
        candidate_text: String,
        threshold: f32,
        abstained: bool,
    },
    /// EC-05 provenance enforcement on a task update (CAP-363 base): the update's status and
    /// provenance id, the ids the store knows, and whether the update was accepted.
    Ec05 {
        status: String,
        provenance_id: Option<String>,
        known_ids: Vec<String>,
        accepted: bool,
    },
    /// Surgical unlearning by Merkle lineage (CAP-368 base): rows as (row id, lineage) before,
    /// the revoked lineage, and the row ids that remain.
    Unlearn {
        rows: Vec<(String, String)>,
        revoked: String,
        remaining: Vec<String>,
    },
}

/// EC-05 rule as enforced by `Verifier::verify_task_update` in nexus-proxy: a `completed`
/// update needs a non-blank provenance id that resolves to a known record; other statuses
/// pass. Kept in step with nexus-proxy src/verifier.rs by hand (the runtime does not depend on
/// the proxy crate).
pub fn ec05_accepts(status: &str, provenance_id: Option<&str>, known_ids: &[String]) -> bool {
    if status != "completed" {
        return true;
    }
    match provenance_id.map(str::trim) {
        Some(p) if !p.is_empty() => known_ids.iter().any(|k| k == p),
        _ => false,
    }
}

/// Re-runs the CAP-330 type checker over a twin and generated code; returns the traps as
/// (line, receiver type, member name).
pub fn type_traps_for(
    twin: &[(String, String)],
    code: &str,
) -> Result<Vec<(usize, String, String)>> {
    let mut t = crate::fourth_mode_type_trap::ProjectTwin::default();
    for (path, src) in twin {
        t.index_source(path, src)?;
    }
    let mut c = crate::fourth_mode_type_trap::TypeTrapChecker::new(&t);
    // Statements are checked at their terminator; a final unterminated line is not checked.
    Ok(c.push(code)?
        .into_iter()
        .map(|x| (x.line, x.receiver_type, x.name))
        .collect())
}

impl TypedEvent {
    /// Stable numeric kind used in the binary frame header.
    pub fn kind_code(&self) -> u16 {
        match self {
            Self::Head { .. } => 1,
            Self::Math { .. } => 2,
            Self::Sat { .. } => 3,
            Self::Regex { .. } => 4,
            Self::CopySpan { .. } => 5,
            Self::Proof { .. } => 6,
            Self::Uncertainty { .. } => 7,
            Self::Contradicts(_) => 8,
            Self::Firewall { .. } => 9,
            Self::Bisect { .. } => 10,
            Self::SupplyGuard { .. } => 11,
            Self::Interrupt { .. } => 12,
            Self::TypeTrap { .. } => 13,
            Self::Contrastive { .. } => 14,
            Self::Abstain { .. } => 15,
            Self::Ec05 { .. } => 16,
            Self::Unlearn { .. } => 17,
        }
    }

    pub fn kind_name(&self) -> &'static str {
        [
            "",
            "head",
            "math",
            "sat",
            "regex",
            "copy_span",
            "proof",
            "uncertainty",
            "contradicts",
            "firewall",
            "bisect",
            "supply_guard",
            "interrupt",
            "type_trap",
            "contrastive",
            "abstain",
            "ec05",
            "unlearn",
        ][self.kind_code() as usize]
    }
}

// =============================================================================
// P1: 64-byte aligned binary frames
// =============================================================================

/// Frame header size and alignment unit.
pub const FRAME_ALIGN: usize = 64;
/// Largest payload a frame may carry. SECURITY: CWE-400.
pub const MAX_FRAME_PAYLOAD: usize = 1 << 20;
const MAGIC: &[u8; 4] = b"NXEV";
const VERSION: u16 = 1;

/// Zero-copy view of a validated frame: the payload borrows the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameView<'a> {
    pub kind: u16,
    pub payload: &'a [u8],
}

/// Encodes an event: 64-byte header (`NXEV`, version, kind, payload length, payload
/// SHA-256) + CBOR payload, zero-padded to a multiple of 64 bytes.
pub fn encode_frame(ev: &TypedEvent) -> Result<Vec<u8>> {
    let mut payload = Vec::new();
    ciborium::into_writer(ev, &mut payload).map_err(|e| bad(format!("encode: {e}")))?;
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Err(bad("frame payload above 1 MiB"));
    }
    let mut f = vec![0u8; FRAME_ALIGN];
    f[..4].copy_from_slice(MAGIC);
    f[4..6].copy_from_slice(&VERSION.to_le_bytes());
    f[6..8].copy_from_slice(&ev.kind_code().to_le_bytes());
    f[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    f[12..44].copy_from_slice(&hex::decode(sha256_hex(&payload)).unwrap_or_default());
    f.extend_from_slice(&payload);
    f.resize(f.len().div_ceil(FRAME_ALIGN) * FRAME_ALIGN, 0);
    Ok(f)
}

/// Validates a frame without copying: magic, version, alignment, length, padding and
/// payload digest. Returns the borrowed payload.
pub fn view_frame(buf: &[u8]) -> Result<FrameView<'_>> {
    if buf.len() < FRAME_ALIGN || !buf.len().is_multiple_of(FRAME_ALIGN) {
        return Err(bad("frame length is not a positive multiple of 64"));
    }
    if &buf[..4] != MAGIC || u16::from_le_bytes([buf[4], buf[5]]) != VERSION {
        return Err(bad("bad frame magic or version"));
    }
    let kind = u16::from_le_bytes([buf[6], buf[7]]);
    let len = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
    if len > MAX_FRAME_PAYLOAD
        || FRAME_ALIGN + len > buf.len()
        || (FRAME_ALIGN + len).div_ceil(FRAME_ALIGN) * FRAME_ALIGN != buf.len()
    {
        return Err(bad("frame length field does not match the buffer"));
    }
    if buf[44..FRAME_ALIGN].iter().any(|b| *b != 0)
        || buf[FRAME_ALIGN + len..].iter().any(|b| *b != 0)
    {
        return Err(bad("non-zero reserved or padding bytes"));
    }
    let payload = &buf[FRAME_ALIGN..FRAME_ALIGN + len];
    if sha256_hex(payload) != hex::encode(&buf[12..44]) {
        return Err(bad("frame payload digest mismatch"));
    }
    Ok(FrameView { kind, payload })
}

/// Decodes a frame into a typed event; the kind in the header must match the payload.
pub fn decode_frame(buf: &[u8]) -> Result<TypedEvent> {
    let v = view_frame(buf)?;
    let ev: TypedEvent =
        ciborium::from_reader(v.payload).map_err(|e| bad(format!("decode: {e}")))?;
    if ev.kind_code() != v.kind {
        return Err(bad("frame kind does not match payload"));
    }
    Ok(ev)
}

// =============================================================================
// P2: deterministic pre-execution verifier gate
// =============================================================================

/// Independently re-checks what an event claims. `artifacts` resolves COPY_SPAN ids;
/// `lockfile` is the host's verified package list for the supply guard.
pub fn verify_event(
    ev: &TypedEvent,
    artifacts: &BTreeMap<String, Vec<u8>>,
) -> std::result::Result<(), String> {
    match ev {
        TypedEvent::Head {
            ports,
            hidden_state,
            candidate_text,
            abstain_threshold,
        } => {
            let again = TypedOutputPorts::evaluate_step(
                hidden_state,
                candidate_text,
                ports.h_compute_trap_expr.as_deref(),
                ports.h_state_delta.clone(),
                ports.h_pointer.clone(),
                *abstain_threshold,
            )
            .map_err(|e| e.to_string())?;
            if &again != ports {
                return Err("typed ports do not match a re-evaluation of the same step".into());
            }
        }
        TypedEvent::Math {
            expr,
            value,
            rational,
            unit,
        } => {
            let v = eval_deterministic_compute_trap(expr).map_err(|e| e.to_string())?;
            if v.to_bits() != value.to_bits() {
                return Err(format!("math result {value} != re-evaluated {v}"));
            }
            if let Some(r) = rational {
                let red = BigRat64::new(r.num, r.den).map_err(|e| e.to_string())?;
                if red != *r || ((r.num as f64 / r.den as f64) - v).abs() > 1e-9 * v.abs().max(1.0)
                {
                    return Err("rational is not reduced or does not equal the value".into());
                }
            }
            if let Some(u) = unit {
                if u.0.iter().any(|e| e.unsigned_abs() > 16) {
                    return Err("unit exponent out of range".into());
                }
            }
        }
        TypedEvent::Sat {
            num_vars,
            clauses,
            assignment,
        } => match assignment {
            Some(a) => {
                if a.len() != *num_vars
                    || !clauses.iter().all(|c| {
                        c.iter().any(|&l| {
                            l != 0
                                && (l.unsigned_abs() as usize) <= a.len()
                                && a[l.unsigned_abs() as usize - 1] == (l > 0)
                        })
                    })
                {
                    return Err("assignment does not satisfy every clause".into());
                }
            }
            None => {
                if crate::fourth_mode_domains::solve_sat_cnf_checked(*num_vars, clauses)
                    .map_err(|e| e.to_string())?
                    .is_some()
                {
                    return Err("claimed UNSAT but the solver finds an assignment".into());
                }
            }
        },
        TypedEvent::Regex {
            pattern,
            positives,
            negatives,
            ok,
        } => {
            let p: Vec<&str> = positives.iter().map(String::as_str).collect();
            let n: Vec<&str> = negatives.iter().map(String::as_str).collect();
            if verify_regex(pattern, &p, &n).map_err(|e| e.to_string())?.ok != *ok {
                return Err("regex verdict does not match re-verification".into());
            }
        }
        TypedEvent::CopySpan { tag, bytes_sha256 } => {
            let a = artifacts.get(&tag.artifact_id).ok_or("unknown artifact")?;
            if sha256_hex(tag.resolve(a).map_err(|e| e.to_string())?) != *bytes_sha256 {
                return Err("copied bytes do not match the artifact".into());
            }
        }
        TypedEvent::Proof {
            receipt,
            trusted_key,
        } => {
            if !receipt.verify(trusted_key, None) {
                return Err("receipt signature or key invalid".into());
            }
        }
        TypedEvent::Uncertainty { members, split } => {
            let s = crate::fourth_mode_typed_output::decompose_uncertainty(members)
                .map_err(|e| e.to_string())?;
            if (s.total - split.total).abs() > 1e-9
                || (s.aleatoric - split.aleatoric).abs() > 1e-9
                || (s.epistemic - split.epistemic).abs() > 1e-9
            {
                return Err("uncertainty split does not match the members".into());
            }
        }
        TypedEvent::Contradicts(c) => {
            if c.a.value.trim() == c.b.value.trim()
                || c.a.citation.trim().is_empty()
                || c.b.citation.trim().is_empty()
                || c.a.citation == c.b.citation
            {
                return Err(
                    "a CONTRADICTS pair needs two different values from two cited sources".into(),
                );
            }
            if c.a.subject.trim().to_lowercase() != c.b.subject.trim().to_lowercase()
                || c.a.attribute.trim().to_lowercase() != c.b.attribute.trim().to_lowercase()
            {
                return Err("claims are about different facts".into());
            }
        }
        TypedEvent::Firewall {
            origin,
            verifier_passed,
            admitted,
        } => {
            let should = *verifier_passed && *origin != OriginTrustClass::UnverifiedModelHypothesis;
            if should != *admitted {
                return Err("firewall decision contradicts the trust rules".into());
            }
        }
        TypedEvent::Bisect {
            generations,
            first_bad,
            probes,
        } => {
            if *first_bad == 0 || *first_bad >= *generations {
                return Err("first_bad must be inside (0, n)".into());
            }
            let res: BTreeMap<usize, bool> = probes.iter().cloned().collect();
            let good_before = *first_bad == 1 || res.get(&(first_bad - 1)) == Some(&true);
            let bad_at = *first_bad == generations - 1 || res.get(first_bad) == Some(&false);
            if !good_before || !bad_at {
                return Err("probes do not bracket the reported first bad generation".into());
            }
        }
        TypedEvent::SupplyGuard {
            package,
            lockfile,
            allowed,
            text_in,
            text_out,
            removed,
        } => {
            let lf: BTreeSet<String> = lockfile.iter().cloned().collect();
            if verify_dependency_not_slopsquatted(package, &lf) != *allowed {
                return Err("package verdict does not match the lockfile".into());
            }
            let (clean, n) = sanitize_trojan_unicode(text_in);
            if clean != *text_out || n != *removed {
                return Err("sanitised text does not match".into());
            }
        }
        TypedEvent::Interrupt { layer, expr, value } => {
            if *layer > 4096 {
                return Err("layer index out of range".into());
            }
            let v = eval_deterministic_compute_trap(expr).map_err(|e| e.to_string())?;
            if v.to_bits() != value.to_bits() {
                return Err(format!("interrupt injected {value}, exact value is {v}"));
            }
        }
        TypedEvent::TypeTrap { twin, code, traps } => {
            let again = type_traps_for(twin, code).map_err(|e| e.to_string())?;
            if &again != traps {
                return Err("type traps do not match a re-run of the checker".into());
            }
        }
        TypedEvent::Contrastive {
            expert,
            amateur,
            alpha,
            beta,
            token,
        } => {
            let sc = crate::fourth_mode_audit_slices::contrastive_scores(
                expert,
                amateur,
                crate::fourth_mode_audit_slices::ContrastConfig {
                    alpha: *alpha,
                    beta: *beta,
                },
            )
            .map_err(|e| e.to_string())?;
            if crate::fourth_mode_audit_slices::argmax(&sc) != Some(*token as usize) {
                return Err("chosen token is not the contrastive argmax".into());
            }
        }
        TypedEvent::Abstain {
            hidden_state,
            candidate_text,
            threshold,
            abstained,
        } => {
            let p = TypedOutputPorts::evaluate_step(
                hidden_state,
                candidate_text,
                None,
                BTreeMap::new(),
                None,
                *threshold,
            )
            .map_err(|e| e.to_string())?;
            if p.h_epistemic.should_abstain_and_ask != *abstained {
                return Err("abstention decision does not match the epistemic head".into());
            }
        }
        TypedEvent::Ec05 {
            status,
            provenance_id,
            known_ids,
            accepted,
        } => {
            if ec05_accepts(status, provenance_id.as_deref(), known_ids) != *accepted {
                return Err("completion decision contradicts the provenance rule".into());
            }
        }
        TypedEvent::Unlearn {
            rows,
            revoked,
            remaining,
        } => {
            if revoked.trim().is_empty() {
                return Err("revoked lineage is empty".into());
            }
            let want: Vec<String> = rows
                .iter()
                .filter(|(_, l)| l != revoked)
                .map(|(id, _)| id.clone())
                .collect();
            if &want != remaining {
                return Err(
                    "remaining rows do not equal the rows minus the revoked lineage".into(),
                );
            }
        }
    }
    Ok(())
}

/// Fail-closed gate: an event is appended to the committed log only if `verify_event`
/// passes; on failure the log is untouched.
#[derive(Debug, Default, Clone)]
pub struct PreExecGate {
    pub committed: Vec<TypedEvent>,
    pub refused: usize,
}

impl PreExecGate {
    pub fn submit(
        &mut self,
        ev: TypedEvent,
        artifacts: &BTreeMap<String, Vec<u8>>,
    ) -> std::result::Result<usize, String> {
        match verify_event(&ev, artifacts) {
            Ok(()) => {
                // P6: every committed event reaches the desktop / CLI telemetry stream.
                crate::fourth_mode_profile_qualities::publish_event(&ev);
                self.committed.push(ev);
                Ok(self.committed.len())
            }
            Err(e) => {
                self.refused += 1;
                Err(e)
            }
        }
    }
}

// =============================================================================
// P3: lineage digest (SHA-256) with optional ECDSA P-256 signature
// =============================================================================

/// A tamper-evident lineage record for one event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lineage {
    pub digest: String,
    pub public_key: Option<String>,
    pub signature: Option<String>,
}

/// SHA-256 over length-prefixed inputs, the active slice ids and the event's binary frame.
pub fn lineage_digest(inputs: &[&[u8]], slice_ids: &[u32], ev: &TypedEvent) -> Result<String> {
    let mut m = b"NEXUS_LINEAGE_V1".to_vec();
    m.extend_from_slice(&(inputs.len() as u64).to_le_bytes());
    for i in inputs {
        m.extend_from_slice(&(i.len() as u64).to_le_bytes());
        m.extend_from_slice(i);
    }
    m.extend_from_slice(&(slice_ids.len() as u64).to_le_bytes());
    for s in slice_ids {
        m.extend_from_slice(&s.to_le_bytes());
    }
    m.extend_from_slice(&encode_frame(ev)?);
    Ok(sha256_hex(&m))
}

/// Builds the lineage record, signing the digest when a signer is given.
pub fn bind_lineage(
    inputs: &[&[u8]],
    slice_ids: &[u32],
    ev: &TypedEvent,
    signer: Option<&NxSigner>,
) -> Result<Lineage> {
    let digest = lineage_digest(inputs, slice_ids, ev)?;
    Ok(match signer {
        Some(s) => Lineage {
            public_key: Some(s.public_key_hex()),
            signature: Some(s.sign_hex(digest.as_bytes())?),
            digest,
        },
        None => Lineage {
            digest,
            public_key: None,
            signature: None,
        },
    })
}

/// Recomputes the digest and checks the signature against `trusted_key` when signed.
pub fn verify_lineage(
    l: &Lineage,
    inputs: &[&[u8]],
    slice_ids: &[u32],
    ev: &TypedEvent,
    trusted_key: Option<&str>,
) -> bool {
    let Ok(d) = lineage_digest(inputs, slice_ids, ev) else {
        return false;
    };
    if d != l.digest {
        return false;
    }
    match (trusted_key, &l.public_key, &l.signature) {
        (None, _, _) => true,
        (Some(k), Some(pk), Some(sig)) => k == pk && verify_p256_hex(pk, d.as_bytes(), sig),
        _ => false,
    }
}

// =============================================================================
// P6: telemetry stream at most 60 frames per second
// =============================================================================

/// Telemetry summary of an event for dashboards (small, no payload bodies).
pub fn telemetry_summary(ev: &TypedEvent) -> serde_json::Value {
    use serde_json::json;
    match ev {
        TypedEvent::Head { ports, .. } => {
            json!({"sigma_epistemic": ports.h_epistemic.sigma_epistemic, "abstain": ports.h_epistemic.should_abstain_and_ask, "trap": ports.h_compute_trap_expr.is_some()})
        }
        TypedEvent::Math { value, .. } => json!({"value": value}),
        TypedEvent::Sat {
            assignment,
            num_vars,
            ..
        } => json!({"satisfiable": assignment.is_some(), "vars": num_vars}),
        TypedEvent::Regex { ok, .. } => json!({"ok": ok}),
        TypedEvent::CopySpan { tag, .. } => json!({"artifact": tag.artifact_id, "len": tag.len}),
        TypedEvent::Proof { receipt, .. } => {
            json!({"verified": receipt.verified, "oracle": receipt.oracle})
        }
        TypedEvent::Uncertainty { split, .. } => {
            json!({"aleatoric": split.aleatoric, "epistemic": split.epistemic})
        }
        TypedEvent::Contradicts(c) => json!({"subject": c.subject, "attribute": c.attribute}),
        TypedEvent::Firewall { admitted, .. } => json!({"admitted": admitted}),
        TypedEvent::Bisect {
            first_bad, probes, ..
        } => json!({"first_bad": first_bad, "probes": probes.len()}),
        TypedEvent::SupplyGuard {
            allowed, removed, ..
        } => json!({"allowed": allowed, "removed_controls": removed}),
        TypedEvent::Interrupt { layer, value, .. } => json!({"layer": layer, "value": value}),
        TypedEvent::TypeTrap { traps, .. } => json!({"traps": traps.len()}),
        TypedEvent::Contrastive { token, beta, .. } => json!({"token": token, "beta": beta}),
        TypedEvent::Abstain { abstained, .. } => json!({"abstained": abstained}),
        TypedEvent::Ec05 {
            status, accepted, ..
        } => json!({"status": status, "accepted": accepted}),
        TypedEvent::Unlearn {
            rows, remaining, ..
        } => json!({"removed": rows.len() - remaining.len(), "remaining": remaining.len()}),
    }
}

/// Coalescing publisher: emits at most one SSE frame per `1000/60` ms window carrying the
/// latest event and the number of events it stands for; `flush` always emits the last one.
#[derive(Debug, Clone)]
pub struct TelemetryPublisher {
    min_interval_us: u64,
    last_emit_us: Option<u64>,
    pending: Option<(TypedEvent, u64)>,
    coalesced: u64,
    seq: u64,
}

impl Default for TelemetryPublisher {
    fn default() -> Self {
        Self {
            min_interval_us: 1_000_000 / 60,
            last_emit_us: None,
            pending: None,
            coalesced: 0,
            seq: 0,
        }
    }
}

impl TelemetryPublisher {
    pub fn new() -> Self {
        Self::default()
    }

    fn frame(&mut self, ev: &TypedEvent, now_us: u64) -> String {
        self.seq += 1;
        let data = serde_json::json!({"seq": self.seq, "t_us": now_us, "kind": ev.kind_name(), "coalesced": self.coalesced, "summary": telemetry_summary(ev)});
        self.coalesced = 0;
        self.last_emit_us = Some(now_us);
        format!(
            "event: nexus.telemetry.{}\ndata: {}\n\n",
            ev.kind_name(),
            data
        )
    }

    /// Offers an event at time `now_us`; returns an SSE frame when one is due.
    pub fn offer(&mut self, ev: TypedEvent, now_us: u64) -> Option<String> {
        self.coalesced += 1;
        let due = self
            .last_emit_us
            .is_none_or(|t| now_us.saturating_sub(t) >= self.min_interval_us);
        if due {
            self.pending = None;
            Some(self.frame(&ev, now_us))
        } else {
            self.pending = Some((ev, now_us));
            None
        }
    }

    /// Emits the latest held event, if any.
    pub fn flush(&mut self) -> Option<String> {
        let (ev, t) = self.pending.take()?;
        Some(self.frame(&ev, t))
    }
}

// =============================================================================
// P8: canary parity with automatic revert
// =============================================================================

/// Outcome of a canary run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryReport {
    pub promoted: bool,
    pub failed_probes: Vec<usize>,
    pub active_version: String,
}

/// Holds the active version of a primitive and swaps in a candidate only when the
/// candidate reproduces every held-out canary output; otherwise the active version is
/// kept (self-healing: a regressed candidate never serves traffic).
pub struct CanaryGuard<I, O> {
    pub active_name: String,
    active: Box<dyn Fn(&I) -> O + Send + Sync>,
    probes: Vec<(I, O)>,
}

impl<I, O: PartialEq> CanaryGuard<I, O> {
    pub fn new(
        name: &str,
        f: Box<dyn Fn(&I) -> O + Send + Sync>,
        probes: Vec<(I, O)>,
    ) -> Result<Self> {
        if probes.is_empty() || probes.len() > 100_000 {
            return Err(bad("need 1..100000 canary probes"));
        }
        let g = Self {
            active_name: name.into(),
            active: f,
            probes,
        };
        if g.probes.iter().any(|(i, o)| (g.active)(i) != *o) {
            return Err(bad("the initial version fails its own canaries"));
        }
        Ok(g)
    }

    pub fn call(&self, i: &I) -> O {
        (self.active)(i)
    }

    /// Runs the candidate against every probe and promotes it only on full parity.
    pub fn try_promote(
        &mut self,
        name: &str,
        cand: Box<dyn Fn(&I) -> O + Send + Sync>,
    ) -> CanaryReport {
        let failed: Vec<usize> = self
            .probes
            .iter()
            .enumerate()
            .filter(|(_, (i, o))| cand(i) != *o)
            .map(|(k, _)| k)
            .collect();
        if failed.is_empty() {
            self.active = cand;
            self.active_name = name.into();
        }
        CanaryReport {
            promoted: failed.is_empty(),
            failed_probes: failed,
            active_version: self.active_name.clone(),
        }
    }
}
