// =============================================================================
// File: crates/nexus-ollama/src/crypto_p256_jcs.rs
// Purpose: Workspace-pinned, zero-external-crypto-crate primitives for `.nxm`
//          v2.1 (`docs/specs/unx-composite-container-v2-1.md`):
//          1. RFC 8785 JSON Canonicalization Scheme (JCS) serializer and strict
//             duplicate-key / depth-bounded canonical parser (`UNX-CON-01`,
//             `UNX-SR-18`).
//          2. RFC 6962 §2.1 Certificate Transparency Merkle Hash Tree (`0x00`
//             leaves, `0x01` interior nodes) + single-chunk inclusion proofs
//             (`UNX-CON-05`, `UNX-SR-06`).
//          3. FIPS 186-5 ECDSA over NIST P-256 (`secp256r1`) with SHA-256,
//             RFC 6979 deterministic nonce generation, SEC1 curve-membership
//             validation, and `.nxm` v2.1 signature envelope encoding/verifying
//             (`UNX-SEC-04`, `UNX-SEC-05`).
// Inputs:  JSON values/bytes, blob byte streams/chunks, SEC1 P-256 keys, and
//          domain-separated `.nxm` v2.1 identity roots.
// Outputs: Canonical UTF-8 JCS bytes, 32-byte SHA-256 Merkle roots & proofs,
//          and 64-byte `(r || s)` ECDSA P-256 signatures / boolean verdicts.
// Trust boundary: Untrusted `.nxm` v2.1 directory JSON, untrusted blob chunks,
//                 and untrusted public keys / signature blocks.
// Security controls:
//   - UNX-SR-18 / CWE-436: Rejects non-canonical JCS bytes, duplicate object
//     keys, and JSON nesting deeper than 32 levels (`CWE-674`).
//   - UNX-SR-06 / CVE-2012-2459: Domain-separated `0x00` leaf / `0x01` node
//     prefixes and RFC 6962 largest-power-of-two splits prevent leaf/node and
//     odd-leaf duplication collisions.
//   - UNX-SEC-04 / FIPS 186-5 / CWE-325 / CWE-347: Validates `1 <= r, s < n`,
//     checks SEC1 uncompressed public key curve membership `y^2 == x^3 - 3x + b
//     (mod p)`, rejects point-at-infinity, and binds `file_uuid` + `generation`
//     + `identity_root_sha256` under `"nxm-composite-signature-v1\x00"`.
// Dependencies: `serde`, `serde_json`, `sha2`, `hex`, `crate::error`.
// =============================================================================

use crate::error::{fmt_err, Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::Read;

/// Maximum JSON nesting depth permitted in `.nxm` v2.1 directories (`CWE-674`).
pub const MAX_JCS_DEPTH: usize = 32;

/// Domain prefix for `.nxm` v2.1 composite signatures (`UNX-SEC-04`).
pub const NXM_COMPOSITE_SIG_DOMAIN: &[u8] = b"nxm-composite-signature-v1\x00";

// =============================================================================
// 1. RFC 8785 JSON Canonicalization Scheme (JCS)
// =============================================================================

/// Serializes `value` into deterministic RFC 8785 JCS UTF-8 bytes (`UNX-CON-01`).
///
/// Object keys are ordered lexicographically by UTF-16 code units (RFC 8785
/// §3.2.3), zero insignificant whitespace is emitted, and non-finite numbers
/// are rejected.
pub fn to_jcs_bytes(value: &serde_json::Value) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(512);
    write_jcs_value(value, 0, &mut out)?;
    Ok(out)
}

fn write_jcs_value(val: &serde_json::Value, depth: usize, out: &mut Vec<u8>) -> Result<()> {
    if depth > MAX_JCS_DEPTH {
        return fmt_err(format!(
            "JSON nesting depth exceeds {MAX_JCS_DEPTH}-level limit"
        ));
    }
    match val {
        serde_json::Value::Null => out.extend_from_slice(b"null"),
        serde_json::Value::Bool(true) => out.extend_from_slice(b"true"),
        serde_json::Value::Bool(false) => out.extend_from_slice(b"false"),
        serde_json::Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else if let Some(u) = num.as_u64() {
                out.extend_from_slice(u.to_string().as_bytes());
            } else if let Some(f) = num.as_f64() {
                if !f.is_finite() {
                    return fmt_err("RFC 8785 JCS forbids non-finite numbers");
                }
                if f == 0.0 {
                    out.push(b'0');
                } else {
                    out.extend_from_slice(serde_json::to_string(&num)?.as_bytes());
                }
            } else {
                return fmt_err("unsupported JSON number representation");
            }
        }
        serde_json::Value::String(s) => write_jcs_string(s, out),
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_value(item, depth + 1, out)?;
            }
            out.push(b']');
        }
        serde_json::Value::Object(map) => {
            // RFC 8785 §3.2.3: sort properties by UTF-16 code units.
            let mut entries: Vec<(Vec<u16>, &String, &serde_json::Value)> = map
                .iter()
                .map(|(k, v)| (k.encode_utf16().collect(), k, v))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));

            out.push(b'{');
            for (idx, (_, k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_string(k, out);
                out.push(b':');
                write_jcs_value(v, depth + 1, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_jcs_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '\u{0008}' => out.extend_from_slice(b"\\b"),
            '\u{0009}' => out.extend_from_slice(b"\\t"),
            '\u{000A}' => out.extend_from_slice(b"\\n"),
            '\u{000C}' => out.extend_from_slice(b"\\f"),
            '\u{000D}' => out.extend_from_slice(b"\\r"),
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let hex = format!("\\u{code:04x}");
                out.extend_from_slice(hex.as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// Strictly parses `bytes` as canonical RFC 8785 JCS JSON, rejecting:
/// - invalid UTF-8,
/// - nesting deeper than [`MAX_JCS_DEPTH`],
/// - duplicate object keys (`UNX-SR-18`, `CWE-436`), and
/// - any byte-level deviation from `to_jcs_bytes(&parsed)` (whitespace,
///   non-sorted keys, or non-minimal escapes).
pub fn parse_strict_jcs_bytes(bytes: &[u8]) -> Result<serde_json::Value> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error::Format("JCS directory is not valid UTF-8".into()))?;
    check_no_duplicate_keys_and_depth(text.as_bytes())?;
    let val: serde_json::Value = serde_json::from_str(text)?;
    let canonical = to_jcs_bytes(&val)?;
    // SECURITY (UNX-SR-18): Require exact canonical JCS byte representation so
    // two parsers can never disagree on signed/hashed fields.
    if canonical.as_slice() != bytes {
        return fmt_err("directory JSON is not in strict RFC 8785 JCS canonical form");
    }
    Ok(val)
}

fn check_no_duplicate_keys_and_depth(src: &[u8]) -> Result<()> {
    let mut pos = 0usize;
    scan_json_value(src, &mut pos, 0)?;
    skip_ws(src, &mut pos);
    if pos != src.len() {
        return fmt_err("trailing bytes after JSON root value");
    }
    Ok(())
}

fn skip_ws(src: &[u8], pos: &mut usize) {
    while let Some(&b) = src.get(*pos) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            *pos += 1;
        } else {
            break;
        }
    }
}

fn scan_json_string(src: &[u8], pos: &mut usize) -> Result<String> {
    if src.get(*pos) != Some(&b'"') {
        return fmt_err("expected JSON string opening quote");
    }
    let start = *pos;
    *pos += 1;
    while *pos < src.len() {
        let b = src[*pos];
        *pos += 1;
        if b == b'\\' {
            if *pos >= src.len() {
                return fmt_err("unterminated JSON escape");
            }
            if src[*pos] == b'u' {
                *pos = (*pos + 5).min(src.len());
            } else {
                *pos += 1;
            }
        } else if b == b'"' {
            let s: String = serde_json::from_slice(&src[start..*pos])?;
            return Ok(s);
        }
    }
    fmt_err("unterminated JSON string")
}

fn scan_json_value(src: &[u8], pos: &mut usize, depth: usize) -> Result<()> {
    if depth > MAX_JCS_DEPTH {
        return fmt_err(format!("JSON depth exceeds {MAX_JCS_DEPTH}"));
    }
    skip_ws(src, pos);
    let Some(&b) = src.get(*pos) else {
        return fmt_err("unexpected end of JSON");
    };
    match b {
        b'"' => {
            let _ = scan_json_string(src, pos)?;
            Ok(())
        }
        b'{' => {
            *pos += 1;
            skip_ws(src, pos);
            if src.get(*pos) == Some(&b'}') {
                *pos += 1;
                return Ok(());
            }
            let mut seen = BTreeSet::new();
            loop {
                skip_ws(src, pos);
                let key = scan_json_string(src, pos)?;
                // SECURITY: Refuse duplicate keys before serde_json silently last-wins (CWE-436).
                if !seen.insert(key.clone()) {
                    return fmt_err(format!("duplicate JSON object key '{key}' refused"));
                }
                skip_ws(src, pos);
                if src.get(*pos) != Some(&b':') {
                    return fmt_err("expected ':' after object key");
                }
                *pos += 1;
                scan_json_value(src, pos, depth + 1)?;
                skip_ws(src, pos);
                match src.get(*pos) {
                    Some(&b',') => *pos += 1,
                    Some(&b'}') => {
                        *pos += 1;
                        return Ok(());
                    }
                    _ => return fmt_err("expected ',' or '}' in JSON object"),
                }
            }
        }
        b'[' => {
            *pos += 1;
            skip_ws(src, pos);
            if src.get(*pos) == Some(&b']') {
                *pos += 1;
                return Ok(());
            }
            loop {
                scan_json_value(src, pos, depth + 1)?;
                skip_ws(src, pos);
                match src.get(*pos) {
                    Some(&b',') => *pos += 1,
                    Some(&b']') => {
                        *pos += 1;
                        return Ok(());
                    }
                    _ => return fmt_err("expected ',' or ']' in JSON array"),
                }
            }
        }
        _ => {
            // Primitive literal (`true`, `false`, `null`, or number)
            while let Some(&c) = src.get(*pos) {
                if matches!(c, b',' | b']' | b'}' | b' ' | b'\t' | b'\r' | b'\n') {
                    break;
                }
                *pos += 1;
            }
            Ok(())
        }
    }
}

// =============================================================================
// 2. RFC 6962 §2.1 Certificate Transparency Merkle Hash Tree (`UNX-CON-05`)
// =============================================================================

/// Inclusion proof for a single chunk inside a blob's RFC 6962 Merkle tree (`UNX-CON-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleChunkProof {
    pub chunk_index: usize,
    pub total_chunks: usize,
    /// Audit path of 32-byte sibling hashes from leaf up to root.
    pub audit_path: Vec<[u8; 32]>,
}

/// Computes `SHA-256(0x00 || chunk)` (`RFC 6962 §2.1` leaf hash).
pub fn rfc6962_leaf_hash(chunk: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(chunk);
    h.finalize().into()
}

/// Computes `SHA-256(0x01 || left || right)` (`RFC 6962 §2.1` interior node hash).
pub fn rfc6962_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn largest_power_of_two_less_than(n: usize) -> usize {
    debug_assert!(n >= 2);
    let p = (n - 1).next_power_of_two();
    if p >= n {
        p >> 1
    } else {
        p
    }
}

/// Computes the RFC 6962 Merkle Tree Hash (`MTH`) from pre-hashed 32-byte leaves.
pub fn rfc6962_root_from_leaf_hashes(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => Sha256::digest(b"").into(),
        1 => leaves[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = rfc6962_root_from_leaf_hashes(&leaves[..k]);
            let right = rfc6962_root_from_leaf_hashes(&leaves[k..]);
            rfc6962_node_hash(&left, &right)
        }
    }
}

#[allow(clippy::type_complexity)] // RRB-071: style lint accepted
/// Streams `reader` in `chunk_size_bytes` blocks, returning `(full_sha256, chunk_tree_root_sha256, leaf_hashes)`.
pub fn hash_blob_and_rfc6962_tree<R: Read>(
    reader: &mut R,
    chunk_size_bytes: usize,
) -> Result<([u8; 32], [u8; 32], Vec<[u8; 32]>)> {
    if !matches!(
        chunk_size_bytes,
        65_536 | 262_144 | 1_048_576 | 4_194_304 | 16_777_216
    ) {
        return fmt_err(format!("invalid v2.1 chunk_size_bytes {chunk_size_bytes}"));
    }
    let mut full_hasher = Sha256::new();
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    let mut chunk_buf = vec![0u8; chunk_size_bytes];

    loop {
        let mut filled = 0usize;
        while filled < chunk_size_bytes {
            let n = reader.read(&mut chunk_buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        full_hasher.update(&chunk_buf[..filled]);
        leaves.push(rfc6962_leaf_hash(&chunk_buf[..filled]));
        if filled < chunk_size_bytes {
            break;
        }
    }

    let full_sha: [u8; 32] = full_hasher.finalize().into();
    let tree_root = rfc6962_root_from_leaf_hashes(&leaves);
    Ok((full_sha, tree_root, leaves))
}

/// Builds an RFC 6962 §2.1.1 audit path (`PATH(m, D[n])`) proving chunk `chunk_index`
/// belongs to `leaves` (`UNX-CON-05`).
pub fn rfc6962_build_inclusion_proof(
    leaves: &[[u8; 32]],
    chunk_index: usize,
) -> Result<MerkleChunkProof> {
    if leaves.is_empty() || chunk_index >= leaves.len() {
        return fmt_err("chunk_index out of bounds for Merkle inclusion proof");
    }
    let mut path = Vec::new();
    build_audit_path_rec(leaves, chunk_index, &mut path);
    Ok(MerkleChunkProof {
        chunk_index,
        total_chunks: leaves.len(),
        audit_path: path,
    })
}

fn build_audit_path_rec(leaves: &[[u8; 32]], m: usize, out: &mut Vec<[u8; 32]>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m < k {
        build_audit_path_rec(&leaves[..k], m, out);
        out.push(rfc6962_root_from_leaf_hashes(&leaves[k..]));
    } else {
        build_audit_path_rec(&leaves[k..], m - k, out);
        out.push(rfc6962_root_from_leaf_hashes(&leaves[..k]));
    }
}

/// Verifies a single chunk's bytes against `expected_root` using its [`MerkleChunkProof`]
/// (`UNX-CON-05` ranged verification without reading the full blob).
pub fn rfc6962_verify_inclusion_proof(
    chunk_bytes: &[u8],
    proof: &MerkleChunkProof,
    expected_root: &[u8; 32],
) -> bool {
    if proof.total_chunks == 0 || proof.chunk_index >= proof.total_chunks {
        return false;
    }
    let Some((calc_root, used)) = verify_audit_rec(
        proof.chunk_index,
        proof.total_chunks,
        rfc6962_leaf_hash(chunk_bytes),
        &proof.audit_path,
    ) else {
        return false;
    };
    used == proof.audit_path.len() && &calc_root == expected_root
}

fn verify_audit_rec(
    m: usize,
    n: usize,
    leaf_hash: [u8; 32],
    siblings: &[[u8; 32]],
) -> Option<([u8; 32], usize)> {
    if n == 1 {
        return Some((leaf_hash, 0));
    }
    let k = largest_power_of_two_less_than(n);
    if m < k {
        let (left_hash, used) = verify_audit_rec(m, k, leaf_hash, siblings)?;
        let right_sib = siblings.get(used)?;
        Some((rfc6962_node_hash(&left_hash, right_sib), used + 1))
    } else {
        let (right_hash, used) = verify_audit_rec(m - k, n - k, leaf_hash, siblings)?;
        let left_sib = siblings.get(used)?;
        Some((rfc6962_node_hash(left_sib, &right_hash), used + 1))
    }
}

// =============================================================================
// 3. FIPS 186-5 ECDSA over NIST P-256 (`secp256r1`) + SHA-256 (`UNX-SEC-04`)
// =============================================================================

type U256 = [u64; 4]; // little-endian limbs: [w0, w1, w2, w3]

const ZERO_256: U256 = [0, 0, 0, 0];
const ONE_256: U256 = [1, 0, 0, 0];

/// NIST P-256 field prime `p = 2^256 - 2^224 + 2^192 + 2^96 - 1`.
const P256_P: U256 = [
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
];

/// NIST P-256 curve order `n`.
const P256_N: U256 = [
    0xF3B9_CAC2_FC63_2551,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
];

/// `n / 2` for low-S canonical signature enforcement (`CWE-347`).
const P256_HALF_N: U256 = [
    0x79DC_E561_7E31_92A8,
    0xDE73_7D56_D38B_CF42,
    0x7FFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_8000_0000,
];

/// Curve constant `b`.
const P256_B: U256 = [
    0x3BCE_3C3E_27D2_604B,
    0x651D_06B0_CC53_B0F6,
    0xB3EB_BD55_7698_86BC,
    0x5AC6_35D8_AA3A_93E7,
];

/// Base point `G = (GX, GY)`.
const P256_GX: U256 = [
    0xF4A1_3945_D898_C296,
    0x7703_7D81_2DEB_33A0,
    0xF8BC_E6E5_63A4_40F2,
    0x6B17_D1F2_E12C_4247,
];
const P256_GY: U256 = [
    0xCBB6_4068_37BF_51F5,
    0x2BCE_3357_6B31_5ECE,
    0x8EE7_EB4A_7C0F_9E16,
    0x4FE3_42E2_FE1A_7F9B,
];

fn u256_from_be_bytes(bytes: &[u8; 32]) -> U256 {
    [
        u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
        u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
        u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
        u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
    ]
}

fn u256_to_be_bytes(a: &U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&a[3].to_be_bytes());
    out[8..16].copy_from_slice(&a[2].to_be_bytes());
    out[16..24].copy_from_slice(&a[1].to_be_bytes());
    out[24..32].copy_from_slice(&a[0].to_be_bytes());
    out
}

fn u256_cmp(a: &U256, b: &U256) -> std::cmp::Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    std::cmp::Ordering::Equal
}

fn u256_is_zero(a: &U256) -> bool {
    *a == ZERO_256
}

fn u256_get_bit(a: &U256, bit: usize) -> bool {
    let limb = bit / 64;
    let shift = bit % 64;
    limb < 4 && ((a[limb] >> shift) & 1) == 1
}

fn u256_add_raw(a: &U256, b: &U256) -> (U256, u64) {
    let mut out = ZERO_256;
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = u128::from(a[i]) + u128::from(b[i]) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    (out, carry as u64)
}

fn u256_sub_raw(a: &U256, b: &U256) -> (U256, u64) {
    let mut out = ZERO_256;
    let mut borrow = 0i128;
    for i in 0..4 {
        let diff = i128::from(a[i]) - i128::from(b[i]) - borrow;
        if diff < 0 {
            out[i] = (diff + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            out[i] = diff as u64;
            borrow = 0;
        }
    }
    (out, borrow as u64)
}

fn mod_add(a: &U256, b: &U256, m: &U256) -> U256 {
    let (sum, carry) = u256_add_raw(a, b);
    if carry != 0 || u256_cmp(&sum, m) != std::cmp::Ordering::Less {
        u256_sub_raw(&sum, m).0
    } else {
        sum
    }
}

fn mod_sub(a: &U256, b: &U256, m: &U256) -> U256 {
    let (diff, borrow) = u256_sub_raw(a, b);
    if borrow != 0 {
        u256_add_raw(&diff, m).0
    } else {
        diff
    }
}

fn mod_double(a: &U256, m: &U256) -> U256 {
    mod_add(a, a, m)
}

/// Exact modular multiplication `(a * b) mod m` for 256-bit integers.
fn mod_mul(a: &U256, b: &U256, m: &U256) -> U256 {
    let mut acc = ZERO_256;
    let a_red = if u256_cmp(a, m) != std::cmp::Ordering::Less {
        u256_sub_raw(a, m).0
    } else {
        *a
    };
    for bit in (0..256).rev() {
        acc = mod_double(&acc, m);
        if u256_get_bit(b, bit) {
            acc = mod_add(&acc, &a_red, m);
        }
    }
    acc
}

fn mod_pow(base: &U256, exp: &U256, m: &U256) -> U256 {
    let mut result = ONE_256;
    for bit in (0..256).rev() {
        result = mod_mul(&result, &result, m);
        if u256_get_bit(exp, bit) {
            result = mod_mul(&result, base, m);
        }
    }
    result
}

/// Fermat modular inverse `a^(m-2) mod m` for prime `m` (`p` or `n`).
fn mod_inv(a: &U256, m: &U256) -> U256 {
    let two: U256 = [2, 0, 0, 0];
    let exp = u256_sub_raw(m, &two).0;
    mod_pow(a, &exp, m)
}

#[derive(Debug, Clone, Copy)]
struct JacobianPoint {
    x: U256,
    y: U256,
    z: U256,
    infinity: bool,
}

impl JacobianPoint {
    fn infinity() -> Self {
        Self {
            x: ZERO_256,
            y: ONE_256,
            z: ZERO_256,
            infinity: true,
        }
    }

    fn from_affine(x: U256, y: U256) -> Self {
        Self {
            x,
            y,
            z: ONE_256,
            infinity: false,
        }
    }

    #[allow(clippy::wrong_self_convention)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    fn to_affine(&self) -> Option<(U256, U256)> {
        if self.infinity || u256_is_zero(&self.z) {
            return None;
        }
        let z_inv = mod_inv(&self.z, &P256_P);
        let z2_inv = mod_mul(&z_inv, &z_inv, &P256_P);
        let z3_inv = mod_mul(&z2_inv, &z_inv, &P256_P);
        let ax = mod_mul(&self.x, &z2_inv, &P256_P);
        let ay = mod_mul(&self.y, &z3_inv, &P256_P);
        Some((ax, ay))
    }
}

/// Jacobian point doubling on `y^2 = x^3 - 3x + b (mod p)`.
fn point_double(pt: &JacobianPoint) -> JacobianPoint {
    if pt.infinity || u256_is_zero(&pt.y) || u256_is_zero(&pt.z) {
        return JacobianPoint::infinity();
    }
    let z2 = mod_mul(&pt.z, &pt.z, &P256_P);
    let xm = mod_sub(&pt.x, &z2, &P256_P);
    let xp = mod_add(&pt.x, &z2, &P256_P);
    let three_xm_xp = {
        let prod = mod_mul(&xm, &xp, &P256_P);
        let two_p = mod_double(&prod, &P256_P);
        mod_add(&two_p, &prod, &P256_P)
    }; // m = 3 * (X - Z^2) * (X + Z^2) since a = -3

    let y2 = mod_mul(&pt.y, &pt.y, &P256_P);
    let four_xy2 = {
        let xy2 = mod_mul(&pt.x, &y2, &P256_P);
        mod_double(&mod_double(&xy2, &P256_P), &P256_P)
    }; // S = 4 * X * Y^2

    let m2 = mod_mul(&three_xm_xp, &three_xm_xp, &P256_P);
    let two_s = mod_double(&four_xy2, &P256_P);
    let x3 = mod_sub(&m2, &two_s, &P256_P);

    let y4 = mod_mul(&y2, &y2, &P256_P);
    let eight_y4 = mod_double(&mod_double(&mod_double(&y4, &P256_P), &P256_P), &P256_P);
    let s_minus_x3 = mod_sub(&four_xy2, &x3, &P256_P);
    let y3 = mod_sub(
        &mod_mul(&three_xm_xp, &s_minus_x3, &P256_P),
        &eight_y4,
        &P256_P,
    );
    let z3 = mod_double(&mod_mul(&pt.y, &pt.z, &P256_P), &P256_P);

    JacobianPoint {
        x: x3,
        y: y3,
        z: z3,
        infinity: false,
    }
}

fn point_add(p1: &JacobianPoint, p2: &JacobianPoint) -> JacobianPoint {
    if p1.infinity {
        return *p2;
    }
    if p2.infinity {
        return *p1;
    }
    let z1z1 = mod_mul(&p1.z, &p1.z, &P256_P);
    let z2z2 = mod_mul(&p2.z, &p2.z, &P256_P);
    let u1 = mod_mul(&p1.x, &z2z2, &P256_P);
    let u2 = mod_mul(&p2.x, &z1z1, &P256_P);
    let s1 = mod_mul(&p1.y, &mod_mul(&p2.z, &z2z2, &P256_P), &P256_P);
    let s2 = mod_mul(&p2.y, &mod_mul(&p1.z, &z1z1, &P256_P), &P256_P);

    if u1 == u2 {
        if s1 == s2 {
            return point_double(p1);
        } else {
            return JacobianPoint::infinity();
        }
    }

    let h = mod_sub(&u2, &u1, &P256_P);
    let r = mod_sub(&s2, &s1, &P256_P);
    let hh = mod_mul(&h, &h, &P256_P);
    let hhh = mod_mul(&h, &hh, &P256_P);
    let u1hh = mod_mul(&u1, &hh, &P256_P);

    let r2 = mod_mul(&r, &r, &P256_P);
    let two_u1hh = mod_double(&u1hh, &P256_P);
    let x3 = mod_sub(&mod_sub(&r2, &hhh, &P256_P), &two_u1hh, &P256_P);
    let y3 = mod_sub(
        &mod_mul(&r, &mod_sub(&u1hh, &x3, &P256_P), &P256_P),
        &mod_mul(&s1, &hhh, &P256_P),
        &P256_P,
    );
    let z3 = mod_mul(&h, &mod_mul(&p1.z, &p2.z, &P256_P), &P256_P);

    JacobianPoint {
        x: x3,
        y: y3,
        z: z3,
        infinity: false,
    }
}

fn scalar_mul(pt: &JacobianPoint, k: &U256) -> JacobianPoint {
    let mut res = JacobianPoint::infinity();
    for bit in (0..256).rev() {
        res = point_double(&res);
        if u256_get_bit(k, bit) {
            res = point_add(&res, pt);
        }
    }
    res
}

fn is_on_p256_curve(x: &U256, y: &U256) -> bool {
    if u256_cmp(x, &P256_P) != std::cmp::Ordering::Less
        || u256_cmp(y, &P256_P) != std::cmp::Ordering::Less
    {
        return false;
    }
    let y2 = mod_mul(y, y, &P256_P);
    let x2 = mod_mul(x, x, &P256_P);
    let x3 = mod_mul(&x2, x, &P256_P);
    let three_x = mod_add(&mod_double(x, &P256_P), x, &P256_P);
    let rhs = mod_add(&mod_sub(&x3, &three_x, &P256_P), &P256_B, &P256_P);
    y2 == rhs
}

/// HMAC-SHA256 (`RFC 2104`) built over `sha2::Sha256` for RFC 6979 nonce generation.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

/// Derives the SEC1 uncompressed public key (`65` bytes: `0x04 || X_be32 || Y_be32`)
/// from a 32-byte P-256 private scalar.
pub fn p256_public_key_from_private(priv_be32: &[u8; 32]) -> Result<[u8; 65]> {
    let d = u256_from_be_bytes(priv_be32);
    if u256_is_zero(&d) || u256_cmp(&d, &P256_N) != std::cmp::Ordering::Less {
        return fmt_err("invalid P-256 private scalar");
    }
    let g = JacobianPoint::from_affine(P256_GX, P256_GY);
    let (qx, qy) = scalar_mul(&g, &d)
        .to_affine()
        .ok_or_else(|| Error::Format("P-256 public key at infinity".into()))?;
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(&u256_to_be_bytes(&qx));
    out[33..65].copy_from_slice(&u256_to_be_bytes(&qy));
    Ok(out)
}

/// Deterministically signs `message` using FIPS 186-5 ECDSA P-256 + SHA-256
/// with RFC 6979 HMAC-SHA256 `k` generation and low-S canonicalisation.
pub fn p256_ecdsa_sign_sha256(priv_be32: &[u8; 32], message: &[u8]) -> Result<[u8; 64]> {
    let d = u256_from_be_bytes(priv_be32);
    if u256_is_zero(&d) || u256_cmp(&d, &P256_N) != std::cmp::Ordering::Less {
        return fmt_err("invalid P-256 private key");
    }
    let h1: [u8; 32] = Sha256::digest(message).into();
    let mut z = u256_from_be_bytes(&h1);
    if u256_cmp(&z, &P256_N) != std::cmp::Ordering::Less {
        z = u256_sub_raw(&z, &P256_N).0;
    }
    let z_bytes = u256_to_be_bytes(&z);

    // RFC 6979 §3.2 deterministic k generation
    let mut v = [0x01u8; 32];
    let mut k_mac = [0x00u8; 32];

    let mut seed0 = Vec::with_capacity(97);
    seed0.extend_from_slice(&v);
    seed0.push(0x00);
    seed0.extend_from_slice(priv_be32);
    seed0.extend_from_slice(&z_bytes);
    k_mac = hmac_sha256(&k_mac, &seed0);
    v = hmac_sha256(&k_mac, &v);

    let mut seed1 = Vec::with_capacity(97);
    seed1.extend_from_slice(&v);
    seed1.push(0x01);
    seed1.extend_from_slice(priv_be32);
    seed1.extend_from_slice(&z_bytes);
    k_mac = hmac_sha256(&k_mac, &seed1);
    v = hmac_sha256(&k_mac, &v);

    let g = JacobianPoint::from_affine(P256_GX, P256_GY);
    for _ in 0..64 {
        v = hmac_sha256(&k_mac, &v);
        let k = u256_from_be_bytes(&v);
        if !u256_is_zero(&k) && u256_cmp(&k, &P256_N) == std::cmp::Ordering::Less {
            if let Some((rx_field, _)) = scalar_mul(&g, &k).to_affine() {
                let r = if u256_cmp(&rx_field, &P256_N) != std::cmp::Ordering::Less {
                    u256_sub_raw(&rx_field, &P256_N).0
                } else {
                    rx_field
                };
                if !u256_is_zero(&r) {
                    let k_inv = mod_inv(&k, &P256_N);
                    let rd = mod_mul(&r, &d, &P256_N);
                    let z_plus_rd = mod_add(&z, &rd, &P256_N);
                    let mut s = mod_mul(&k_inv, &z_plus_rd, &P256_N);
                    if !u256_is_zero(&s) {
                        // Enforce low-S canonical form (`s <= n/2`).
                        if u256_cmp(&s, &P256_HALF_N) == std::cmp::Ordering::Greater {
                            s = u256_sub_raw(&P256_N, &s).0;
                        }
                        let mut sig = [0u8; 64];
                        sig[0..32].copy_from_slice(&u256_to_be_bytes(&r));
                        sig[32..64].copy_from_slice(&u256_to_be_bytes(&s));
                        return Ok(sig);
                    }
                }
            }
        }
        let mut retry = Vec::with_capacity(33);
        retry.extend_from_slice(&v);
        retry.push(0x00);
        k_mac = hmac_sha256(&k_mac, &retry);
        v = hmac_sha256(&k_mac, &v);
    }
    fmt_err("RFC 6979 P-256 signing failed to find valid nonce")
}

/// Verifies a 64-byte `(r_be32 || s_be32)` FIPS 186-5 ECDSA P-256 + SHA-256
/// signature against an uncompressed 65-byte SEC1 public key (`0x04 || X || Y`).
pub fn p256_ecdsa_verify_sha256(pubkey_sec1_65: &[u8], message: &[u8], sig_rs_64: &[u8]) -> bool {
    if pubkey_sec1_65.len() != 65 || pubkey_sec1_65[0] != 0x04 || sig_rs_64.len() != 64 {
        return false;
    }
    let qx = u256_from_be_bytes(pubkey_sec1_65[1..33].try_into().unwrap());
    let qy = u256_from_be_bytes(pubkey_sec1_65[33..65].try_into().unwrap());
    // SECURITY (CWE-325): Verify Q is strictly on NIST P-256 before point ops.
    if !is_on_p256_curve(&qx, &qy) {
        return false;
    }

    let r = u256_from_be_bytes(sig_rs_64[0..32].try_into().unwrap());
    let s = u256_from_be_bytes(sig_rs_64[32..64].try_into().unwrap());
    if u256_is_zero(&r)
        || u256_is_zero(&s)
        || u256_cmp(&r, &P256_N) != std::cmp::Ordering::Less
        || u256_cmp(&s, &P256_N) != std::cmp::Ordering::Less
    {
        return false;
    }

    let h1: [u8; 32] = Sha256::digest(message).into();
    let mut z = u256_from_be_bytes(&h1);
    if u256_cmp(&z, &P256_N) != std::cmp::Ordering::Less {
        z = u256_sub_raw(&z, &P256_N).0;
    }

    let w = mod_inv(&s, &P256_N);
    let u1 = mod_mul(&z, &w, &P256_N);
    let u2 = mod_mul(&r, &w, &P256_N);

    let g = JacobianPoint::from_affine(P256_GX, P256_GY);
    let q = JacobianPoint::from_affine(qx, qy);
    let p_sum = point_add(&scalar_mul(&g, &u1), &scalar_mul(&q, &u2));
    let Some((vx_field, _)) = p_sum.to_affine() else {
        return false;
    };
    let v = if u256_cmp(&vx_field, &P256_N) != std::cmp::Ordering::Less {
        u256_sub_raw(&vx_field, &P256_N).0
    } else {
        vx_field
    };
    v == r
}

/// Builds the domain-separated message signed by `.nxm` v2.1 Signature Blocks
/// (`docs/specs/unx-composite-container-v2-1.md` §3.4):
/// `"nxm-composite-signature-v1\x00" || file_uuid_ascii_or_16 || generation_u64_le || identity_root_sha256`.
pub fn build_composite_signature_message(
    file_uuid: &str,
    generation: u64,
    identity_root_sha256: &[u8; 32],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(96);
    msg.extend_from_slice(NXM_COMPOSITE_SIG_DOMAIN);
    msg.extend_from_slice(file_uuid.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(&generation.to_le_bytes());
    msg.extend_from_slice(identity_root_sha256);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jcs_sorts_keys_and_rejects_duplicates_or_whitespace() {
        let val = serde_json::json!({
            "z": 1,
            "a": { "d": true, "b": "hi\n" }
        });
        let jcs = to_jcs_bytes(&val).unwrap();
        assert_eq!(
            std::str::from_utf8(&jcs).unwrap(),
            r#"{"a":{"b":"hi\n","d":true},"z":1}"#
        );
        assert_eq!(parse_strict_jcs_bytes(&jcs).unwrap(), val);
        assert!(parse_strict_jcs_bytes(br#"{"a": 1}"#).is_err());
        assert!(parse_strict_jcs_bytes(br#"{"a":1,"a":2}"#).is_err());
    }

    #[test]
    fn rfc6962_merkle_tree_and_single_chunk_proof_verify() {
        let data = vec![0x5Au8; 65_536 * 3 + 123];
        let mut cur = std::io::Cursor::new(&data);
        let (_full, root, leaves) = hash_blob_and_rfc6962_tree(&mut cur, 65_536).unwrap();
        assert_eq!(leaves.len(), 4);
        for idx in 0..4 {
            let proof = rfc6962_build_inclusion_proof(&leaves, idx).unwrap();
            let start = idx * 65_536;
            let end = (start + 65_536).min(data.len());
            assert!(rfc6962_verify_inclusion_proof(
                &data[start..end],
                &proof,
                &root
            ));
        }
    }

    #[test]
    fn fips186_5_ecdsa_p256_signs_verifies_and_rejects_tamper() {
        let mut priv_key = [0u8; 32];
        priv_key[31] = 7;
        let pub_key = p256_public_key_from_private(&priv_key).unwrap();
        let id_root = [0xABu8; 32];
        let msg =
            build_composite_signature_message("01234567-89ab-4cde-8f01-23456789abcd", 1, &id_root);
        let sig = p256_ecdsa_sign_sha256(&priv_key, &msg).unwrap();
        assert!(p256_ecdsa_verify_sha256(&pub_key, &msg, &sig));

        let mut tampered_msg = msg.clone();
        tampered_msg.push(1);
        assert!(!p256_ecdsa_verify_sha256(&pub_key, &tampered_msg, &sig));
    }
}
