//! Sealed stage messages (`P2PGPU-STAGE-V1`), activations, and the stage protocol's small bodies.
//!
//! Every stage message is `body || Ed25519 signature` by the sending node over the transcript
//! `str("P2PGPU-STAGE-V1") | dir u8 | type u16 | session u64 | seq u64 | plan_hash[32] | u32 len | body`
//! (big-endian; `str` is `u32` length + bytes). The Open (Hello) is sealed with an all-zero plan hash, because it
//! carries the plan itself.
//!
//! Session flow (two stages; the head is stage 0, the tail stage 1, reference `stage_protocol.cpp`):
//! 1. head -> tail `Hello` seq 0: `seal(encode_plan(plan))`.
//! 2. tail -> head `Ack` seq 0: `seal(session u64)`, or an Error frame (unsigned 1-byte code before the Open
//!    verified, signed `u16` code after).
//! 3. head -> tail `Activation` seq n: `seal(n_past u32 | n_tokens u32 | n_embd u32 | f32 bits...)`;
//!    tail -> head `TokenEvent` seq n: `seal(pos u32 | token u32)` (`pos` = n_past + n_tokens).
//! 4. head -> tail `Cancel` seq n: `seal(empty)` ends the session.
//!
//! Security:
//! - CWE-345 / CWE-347: domain-separated transcript binding direction, type, session, sequence and plan.
//! - CWE-20 / CWE-130 / CWE-770: activation sizes checked against [`StageLimits`] before allocation; non-finite
//!   values refused.
//! - CWE-209: error bodies carry a code only, never text.

use crate::error::{err, ErrorCode, Result};
use crate::frame::MsgType;
use crate::keys::{Identity, Verifier};
use crate::wire::{put_str, put_u16, put_u32, put_u64, put_u8};

/// Domain tag of stage message signatures.
pub const STAGE_DOMAIN: &str = "P2PGPU-STAGE-V1";
/// Signature length.
pub const SIG_LEN: usize = 64;
/// The plan hash used to seal the Open (it carries the plan).
pub const ZERO_HASH: [u8; 32] = [0u8; 32];

/// Direction of a stage message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StageDir {
    /// From stage 0 (head) to stage 1 (tail).
    HeadToTail = 0,
    /// From stage 1 (tail) to stage 0 (head).
    TailToHead = 1,
}

/// Per-session limits (C++ `StageLimits`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageLimits {
    /// Prompt chunk size / activation rows per frame.
    pub max_tokens_per_frame: u32,
    /// `n_past + n_tokens` ceiling per session.
    pub max_ctx: u32,
    /// Sanity bound on the hidden width.
    pub max_embd: u32,
}

impl Default for StageLimits {
    fn default() -> Self {
        Self {
            max_tokens_per_frame: 256,
            max_ctx: 2048,
            max_embd: 16384,
        }
    }
}

/// Channel payload cap for these limits: a full activation frame + header + signature + plan; never the 256 MiB
/// default, so an unauthenticated peer cannot make the receiver buffer more (CWE-770).
pub fn stage_max_payload(l: &StageLimits) -> usize {
    16384 + 12 + 64 + (l.max_tokens_per_frame as usize) * (l.max_embd as usize) * 4
}

fn transcript(
    dir: StageDir,
    t: MsgType,
    session: u64,
    seq: u64,
    phash: &[u8; 32],
    body: &[u8],
) -> Vec<u8> {
    let mut o = Vec::with_capacity(64 + body.len());
    put_str(&mut o, STAGE_DOMAIN.as_bytes()); // SECURITY: domain separation (CWE-347)
    put_u8(&mut o, dir as u8);
    put_u16(&mut o, t as u16);
    put_u64(&mut o, session);
    put_u64(&mut o, seq);
    o.extend_from_slice(phash);
    put_u32(&mut o, body.len() as u32);
    o.extend_from_slice(body);
    o
}

/// `body || signature` by `id`.
pub fn seal(
    id: &Identity,
    dir: StageDir,
    t: MsgType,
    session: u64,
    seq: u64,
    phash: &[u8; 32],
    body: &[u8],
) -> Vec<u8> {
    let sig = id.sign(&transcript(dir, t, session, seq, phash, body));
    let mut o = Vec::with_capacity(body.len() + SIG_LEN);
    o.extend_from_slice(body);
    o.extend_from_slice(&sig);
    o
}

/// Verifies `payload` as sealed by `signer` and returns the body.
///
/// # Errors
/// `Truncated` when shorter than a signature, `BadSignature` when it does not verify.
#[allow(clippy::too_many_arguments)]
pub fn open(
    v: &Verifier,
    signer: &str,
    dir: StageDir,
    t: MsgType,
    session: u64,
    seq: u64,
    phash: &[u8; 32],
    payload: &[u8],
) -> Result<Vec<u8>> {
    if payload.len() < SIG_LEN {
        return err(ErrorCode::Truncated, "message");
    }
    let (body, sig) = payload.split_at(payload.len() - SIG_LEN);
    if !v.verify(&transcript(dir, t, session, seq, phash, body), sig, signer) {
        return err(ErrorCode::BadSignature, "message");
    }
    Ok(body.to_vec())
}

/// Error body: the code as `u16` big-endian (sealed after the Open verified).
pub fn encode_stage_error(c: ErrorCode) -> Vec<u8> {
    c.as_u16().to_be_bytes().to_vec()
}

/// Decodes an error body; exact size and a known code only (peer value, CWE-20).
///
/// # Errors
/// `Truncated` for a wrong size, `InvalidArgument` for an unknown code.
pub fn decode_stage_error(body: &[u8]) -> Result<ErrorCode> {
    if body.len() != 2 {
        return err(ErrorCode::Truncated, "error body size");
    }
    ErrorCode::from_u16(u16::from_be_bytes([body[0], body[1]])).ok_or(crate::P2pgError::new(
        ErrorCode::InvalidArgument,
        "unknown error code",
    ))
}

/// The unsigned one-byte error body sent before the head's Open verified (no signing oracle).
pub fn unsigned_error_body(c: ErrorCode) -> Vec<u8> {
    vec![c.as_u16() as u8]
}

/// Activation body.
pub fn encode_activation(n_past: u32, n_tokens: u32, n_embd: u32, hidden: &[f32]) -> Vec<u8> {
    let mut o = Vec::with_capacity(12 + hidden.len() * 4);
    put_u32(&mut o, n_past);
    put_u32(&mut o, n_tokens);
    put_u32(&mut o, n_embd);
    for f in hidden {
        put_u32(&mut o, f.to_bits());
    }
    o
}

/// A decoded activation.
#[derive(Debug, Clone, PartialEq)]
pub struct Activation {
    /// Position of the first row.
    pub n_past: u32,
    /// Rows.
    pub n_tokens: u32,
    /// Row width.
    pub n_embd: u32,
    /// `n_tokens * n_embd` values, row-major.
    pub hidden: Vec<f32>,
}

/// Decodes an activation body against `lim`.
///
/// # Errors
/// `Truncated`, `InvalidArgument` (rows, width, length, non-finite) or `ResourceExhausted` (context).
///
/// # Security
/// Ranges validated before any allocation sized from peer data (CWE-130, CWE-770); non-finite values refused.
pub fn decode_activation(body: &[u8], lim: &StageLimits) -> Result<Activation> {
    if body.len() < 12 {
        return err(ErrorCode::Truncated, "activation header");
    }
    let rd = |i: usize| u32::from_be_bytes([body[i], body[i + 1], body[i + 2], body[i + 3]]);
    let (n_past, n_tokens, n_embd) = (rd(0), rd(4), rd(8));
    if n_tokens == 0 || n_tokens > lim.max_tokens_per_frame {
        return err(ErrorCode::InvalidArgument, "n_tokens");
    }
    if n_embd == 0 || n_embd > lim.max_embd {
        return err(ErrorCode::InvalidArgument, "n_embd");
    }
    if n_past > lim.max_ctx || n_tokens > lim.max_ctx - n_past {
        return err(ErrorCode::ResourceExhausted, "context");
    }
    let count = n_tokens as usize * n_embd as usize;
    if body.len() != 12 + count * 4 {
        return err(ErrorCode::InvalidArgument, "activation length");
    }
    let mut hidden = Vec::with_capacity(count);
    for i in 0..count {
        let f = f32::from_bits(rd(12 + i * 4));
        if !f.is_finite() {
            return err(ErrorCode::InvalidArgument, "non-finite activation");
        }
        hidden.push(f);
    }
    Ok(Activation {
        n_past,
        n_tokens,
        n_embd,
        hidden,
    })
}

/// Ack body: the session id.
pub fn encode_ack(session: u64) -> Vec<u8> {
    session.to_be_bytes().to_vec()
}

/// TokenEvent body: position after this step and the sampled token.
pub fn encode_token_event(pos: u32, token: u32) -> Vec<u8> {
    let mut o = Vec::with_capacity(8);
    put_u32(&mut o, pos);
    put_u32(&mut o, token);
    o
}

/// Decodes a TokenEvent body (`pos`, `token`).
///
/// # Errors
/// `InvalidArgument` for a wrong size.
pub fn decode_token_event(b: &[u8]) -> Result<(u32, u32)> {
    if b.len() != 8 {
        return err(ErrorCode::InvalidArgument, "reply body");
    }
    Ok((
        u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_binds_every_field() {
        let id = Identity::from_seed(&[1u8; 32]).unwrap();
        let mut v = Verifier::new();
        v.add("h", id.public_key()).unwrap();
        let ph = [9u8; 32];
        let s = seal(
            &id,
            StageDir::HeadToTail,
            MsgType::Activation,
            5,
            2,
            &ph,
            b"xy",
        );
        assert_eq!(
            open(
                &v,
                "h",
                StageDir::HeadToTail,
                MsgType::Activation,
                5,
                2,
                &ph,
                &s
            )
            .unwrap(),
            b"xy"
        );
        for (d, t, sid, seq, h) in [
            (StageDir::TailToHead, MsgType::Activation, 5, 2, ph),
            (StageDir::HeadToTail, MsgType::Cancel, 5, 2, ph),
            (StageDir::HeadToTail, MsgType::Activation, 6, 2, ph),
            (StageDir::HeadToTail, MsgType::Activation, 5, 3, ph),
            (StageDir::HeadToTail, MsgType::Activation, 5, 2, ZERO_HASH),
        ] {
            assert_eq!(
                open(&v, "h", d, t, sid, seq, &h, &s).unwrap_err().code,
                ErrorCode::BadSignature
            );
        }
        assert_eq!(
            open(
                &v,
                "h",
                StageDir::HeadToTail,
                MsgType::Activation,
                5,
                2,
                &ph,
                &s[..10]
            )
            .unwrap_err()
            .code,
            ErrorCode::Truncated
        );
    }

    #[test]
    fn activation_limits() {
        let lim = StageLimits {
            max_tokens_per_frame: 2,
            max_ctx: 4,
            max_embd: 3,
        };
        let b = encode_activation(1, 2, 3, &[0.0, 1.0, 2.0, 3.0, 4.0, 5.0]);
        assert_eq!(decode_activation(&b, &lim).unwrap().hidden.len(), 6);
        assert_eq!(
            decode_activation(&encode_activation(3, 2, 3, &[0.0; 6]), &lim)
                .unwrap_err()
                .code,
            ErrorCode::ResourceExhausted
        );
        assert_eq!(
            decode_activation(&encode_activation(0, 3, 3, &[0.0; 9]), &lim)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            decode_activation(&encode_activation(0, 1, 3, &[0.0, f32::NAN, 0.0]), &lim)
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            decode_activation(&b[..b.len() - 4], &lim).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            decode_stage_error(&encode_stage_error(ErrorCode::PlanReplay)).unwrap(),
            ErrorCode::PlanReplay
        );
        assert!(decode_stage_error(&[0, 23]).is_err());
        assert!(decode_stage_error(&[11]).is_err());
    }
}
