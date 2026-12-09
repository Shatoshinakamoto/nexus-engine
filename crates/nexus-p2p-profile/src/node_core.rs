// =============================================================================
// File: crates/nexus-p2p-profile/src/node_core.rs
// Security: NIST SP 800-53 AC-3 / IA-5 / SC-7 / SI-10, OWASP ASVS L2 V5.1,
//           CWE-20, CWE-78, CWE-294, CWE-345, CWE-347, CWE-694, CWE-918.
// Purpose: Rust port of `P2P-AI` desktop/node core primitives (`docs/architecture/
//          p2p-ai-porting-and-orchestration-plan.md` Phases A & C):
//          1. Pure-Rust RFC 8032 Ed25519 signature verifier (`verify_ed25519`)
//             over `sha2::Sha512` (zero external C/asm dependencies) and full
//             `P2PAD-V1` / `P2PPROBE-V1` gateway advertisement & probe verifier
//             compatible with `Shatoshinakamoto/nexus-p2p-ide`.
//          2. `.p2pjoin` enrollment file parser and SSRF-safe endpoint validator.
//          3. `options.json` validator and shell-free `argv` vector builder.
//          4. `ollama-guard` request method/path/body policy filter.
//          5. `P2PG` (`0x50325047`, `P2PGPU-PLAN-V1`) binary `ExecutionPlan`
//             codec and proportional VRAM/throughput layer-slice planner with
//             iterative diffusion/video PCIe-thrashing refusal.
// Inputs/Outputs:
//   - Inputs: Untrusted JSON adverts, probe replies, `.p2pjoin` enrollment text,
//     `options.json` settings, `ollama-guard` HTTP metadata, and `P2PG` frames.
//   - Outputs: Verified Rust structs, array-only `Vec<String>` argv vectors,
//     and canonical `P2PG` binary plans or fixed reason-code errors (`CWE-209`).
// Trust Boundaries:
//   - Untrusted discovery directories, `.p2pjoin` files shared by operators,
//     local/remote node peers, and HTTP proxy callers.
// Security Controls:
//   - CWE-347 / RFC 8032 §5.1.7: Enforces canonical `y < p`, canonical `S < L`,
//     exact 512-bit `SHA-512(R || A || M) mod L` scalar reduction, and `gateway_id`
//     binding (`sha256(pubkey)[..40]`) BEFORE trusting timestamps or fields.
//   - CWE-694: Scans raw JSON text for duplicate keys prior to `serde_json` parse.
//   - CWE-918: Rejects private, loopback, link-local, CGNAT, multicast, IPv6, and
//     numeric-trick IPv4 hosts in public gateway adverts and `.p2pjoin` URLs.
//   - CWE-78 / CWE-150: Builds `Vec<String>` process argument vectors directly
//     without shells and rejects ASCII control characters in every argument.
// Dependencies: `serde`, `serde_json`, `sha2`, `hex`, `std::net`.
// =============================================================================

use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};

/// Domain prefix signed by P2P-AI directory advertisements (`ADR-026`, `ADR-028`).
pub const P2P_ADVERT_SIG_PREFIX: &str = "P2PAD-V1\n";
/// Domain prefix signed by P2P-AI latency probes.
pub const P2P_PROBE_SIG_PREFIX: &str = "P2PPROBE-V1\n";
/// Relay hostname suffix (`ADR-026`).
pub const P2P_REACH_SUFFIX: &str = ".reach.p2p-ai.invalid";
/// Maximum byte length of a single gateway advert (`CWE-400`).
pub const MAX_ADVERT_BYTES: usize = 4096;
/// Maximum advert validity window (`24h`, `CWE-294`).
pub const ADVERT_MAX_LIFETIME_SECS: i64 = 86_400;
/// Maximum clock skew tolerated on `issued_at` and probe `ts` (`120s`).
pub const ADVERT_MAX_SKEW_SECS: i64 = 120;
/// `P2PG` binary magic (`0x50325047`, ASCII `"P2PG"` big-endian).
pub const P2PG_MAGIC: [u8; 4] = *b"P2PG";
/// Wire schema identifier embedded in `P2PG` v1 headers.
pub const P2PG_SCHEMA_V1: &[u8; 14] = b"P2PGPU-PLAN-V1";

// =============================================================================
// 1. Canonical Padded Base64 & Strict Duplicate-Key JSON (`CWE-694`)
// =============================================================================

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes canonical padded Base64 of exact byte length `expected_len`, rejecting
/// non-canonical padding bits (`CWE-20`, `CWE-347`).
pub fn decode_canonical_base64_exact(s: &str, expected_len: usize) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((s.len() / 4) * 3);
    let raw = s.as_bytes();
    for (idx, quad) in raw.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (idx + 1) * 4 == raw.len();
        let pad = if quad[3] == b'=' {
            if !is_last {
                return None;
            }
            if quad[2] == b'=' {
                2
            } else {
                1
            }
        } else {
            if quad[2] == b'=' {
                return None;
            }
            0
        };
        let v0 = b64_val(quad[0])?;
        let v1 = b64_val(quad[1])?;
        let v2 = if pad == 2 { 0 } else { b64_val(quad[2])? };
        let v3 = if pad >= 1 { 0 } else { b64_val(quad[3])? };
        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((triple >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((triple & 0xff) as u8);
        }
    }
    if out.len() == expected_len && b64_encode(&out) == s {
        Some(out)
    } else {
        None
    }
}

fn canon_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Canonical JSON serializer matching P2P-AI `protocol/src/canonical.ts`:
/// UTF-8 byte-sorted keys, safe integers (`|n| <= 2^53`), depth `<= 6`.
pub fn p2p_canon_json(v: &Value, depth: usize) -> Result<String, &'static str> {
    if depth > 6 {
        return Err("too deep");
    }
    Ok(match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => match n.as_i64() {
            Some(i) if i.unsigned_abs() <= (1u64 << 53) => i.to_string(),
            _ => return Err("only safe integers are allowed"),
        },
        Value::String(s) => {
            let mut o = String::new();
            canon_json_string(s, &mut o);
            o
        }
        Value::Array(arr) => {
            let mut parts = Vec::with_capacity(arr.len());
            for item in arr {
                parts.push(p2p_canon_json(item, depth + 1)?);
            }
            format!("[{}]", parts.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            let mut parts = Vec::with_capacity(keys.len());
            for k in keys {
                let mut key_out = String::new();
                canon_json_string(k, &mut key_out);
                parts.push(format!("{key_out}:{}", p2p_canon_json(&map[k], depth + 1)?));
            }
            format!("{{{}}}", parts.join(","))
        }
    })
}

/// Detects duplicate keys at any object nesting level before `serde_json` parses (`CWE-694`).
pub fn json_has_duplicate_keys(t: &str) -> bool {
    let b = t.as_bytes();
    let mut stack: Vec<Option<Vec<String>>> = Vec::new();
    let (mut i, mut expect_key) = (0usize, false);
    while i < b.len() {
        match b[i] {
            b'{' => {
                stack.push(Some(Vec::new()));
                expect_key = true;
                i += 1;
            }
            b'[' => {
                stack.push(None);
                expect_key = false;
                i += 1;
            }
            b'}' | b']' => {
                stack.pop();
                expect_key = false;
                i += 1;
            }
            b',' => {
                expect_key = matches!(stack.last(), Some(Some(_)));
                i += 1;
            }
            b'"' => {
                let start = i;
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
                if expect_key {
                    let slice_end = i.min(b.len());
                    let key: String =
                        serde_json::from_str(&t[start..slice_end]).unwrap_or_default();
                    if let Some(Some(seen)) = stack.last_mut() {
                        if seen.contains(&key) {
                            return true;
                        }
                        seen.push(key);
                    }
                    expect_key = false;
                }
            }
            _ => i += 1,
        }
    }
    false
}

/// Parses strict JSON with zero duplicate keys, safe integers only, and depth `<= 6`.
pub fn parse_strict_p2p_json(t: &str) -> Result<Value, &'static str> {
    if json_has_duplicate_keys(t) {
        return Err("duplicate key");
    }
    let v: Value = serde_json::from_str(t).map_err(|_| "bad json")?;
    p2p_canon_json(&v, 0)?;
    Ok(v)
}

// =============================================================================
// 2. Pure-Rust RFC 8032 Ed25519 Signature Verifier (`CWE-347`, `NIST IA-5`)
// =============================================================================

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

const MASK51: u64 = (1u64 << 51) - 1;

impl Fe {
    const ZERO: Self = Self([0; 5]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn carry(mut self) -> Self {
        for _ in 0..2 {
            let c0 = self.0[0] >> 51;
            self.0[0] &= MASK51;
            self.0[1] += c0;
            let c1 = self.0[1] >> 51;
            self.0[1] &= MASK51;
            self.0[2] += c1;
            let c2 = self.0[2] >> 51;
            self.0[2] &= MASK51;
            self.0[3] += c2;
            let c3 = self.0[3] >> 51;
            self.0[3] &= MASK51;
            self.0[4] += c3;
            let c4 = self.0[4] >> 51;
            self.0[4] &= MASK51;
            self.0[0] += c4 * 19;
        }
        self
    }

    fn from_bytes_canonical(s: &[u8; 32]) -> Option<Self> {
        let load0 = u64::from_le_bytes(s[0..8].try_into().ok()?);
        let load1 = u64::from_le_bytes(s[8..16].try_into().ok()?);
        let load2 = u64::from_le_bytes(s[16..24].try_into().ok()?);
        let load3 = u64::from_le_bytes(s[24..32].try_into().ok()?) & 0x7fff_ffff_ffff_ffff;
        // SECURITY: Reject non-canonical field elements >= 2^255 - 19 (RFC 8032 §5.1.3).
        if load3 == 0x7fff_ffff_ffff_ffff
            && load2 == u64::MAX
            && load1 == u64::MAX
            && load0 >= 0xffff_ffff_ffff_ffed
        {
            return None;
        }
        Some(Self([
            load0 & MASK51,
            ((load0 >> 51) | (load1 << 13)) & MASK51,
            ((load1 >> 38) | (load2 << 26)) & MASK51,
            ((load2 >> 25) | (load3 << 39)) & MASK51,
            (load3 >> 12) & MASK51,
        ]))
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut a = self.carry();
        let mut q = (a.0[0] + 19) >> 51;
        q = (a.0[1] + q) >> 51;
        q = (a.0[2] + q) >> 51;
        q = (a.0[3] + q) >> 51;
        q = (a.0[4] + q) >> 51;
        a.0[0] += 19 * q;
        let c0 = a.0[0] >> 51;
        a.0[0] &= MASK51;
        a.0[1] += c0;
        let c1 = a.0[1] >> 51;
        a.0[1] &= MASK51;
        a.0[2] += c1;
        let c2 = a.0[2] >> 51;
        a.0[2] &= MASK51;
        a.0[3] += c2;
        let c3 = a.0[3] >> 51;
        a.0[3] &= MASK51;
        a.0[4] = (a.0[4] + c3) & MASK51;

        let mut out = [0u8; 32];
        let mut acc = 0u128;
        let mut bits = 0u32;
        let mut idx = 0usize;
        for limb in a.0 {
            acc |= (limb as u128) << bits;
            bits += 51;
            while bits >= 8 && idx < 32 {
                out[idx] = (acc & 0xff) as u8;
                idx += 1;
                acc >>= 8;
                bits -= 8;
            }
        }
        if idx < 32 {
            out[idx] = (acc & 0x7f) as u8;
        }
        out
    }

    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .carry()
    }

    fn sub(self, rhs: Self) -> Self {
        const TWO_P: [u64; 5] = [
            0x000f_ffff_ffff_ffda,
            0x000f_ffff_ffff_fffe,
            0x000f_ffff_ffff_fffe,
            0x000f_ffff_ffff_fffe,
            0x000f_ffff_ffff_fffe,
        ];
        Self([
            self.0[0] + TWO_P[0] - rhs.0[0],
            self.0[1] + TWO_P[1] - rhs.0[1],
            self.0[2] + TWO_P[2] - rhs.0[2],
            self.0[3] + TWO_P[3] - rhs.0[3],
            self.0[4] + TWO_P[4] - rhs.0[4],
        ])
        .carry()
    }

    fn mul(self, rhs: Self) -> Self {
        let (a0, a1, a2, a3, a4) = (
            self.0[0] as u128,
            self.0[1] as u128,
            self.0[2] as u128,
            self.0[3] as u128,
            self.0[4] as u128,
        );
        let (b0, b1, b2, b3, b4) = (
            rhs.0[0] as u128,
            rhs.0[1] as u128,
            rhs.0[2] as u128,
            rhs.0[3] as u128,
            rhs.0[4] as u128,
        );
        let (b1_19, b2_19, b3_19, b4_19) = (b1 * 19, b2 * 19, b3 * 19, b4 * 19);
        let t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let r0 = (t0 as u64) & MASK51;
        t1 += t0 >> 51;
        let r1 = (t1 as u64) & MASK51;
        t2 += t1 >> 51;
        let r2 = (t2 as u64) & MASK51;
        t3 += t2 >> 51;
        let r3 = (t3 as u64) & MASK51;
        t4 += t3 >> 51;
        let r4 = (t4 as u64) & MASK51;
        let r0_wrap = r0 + ((t4 >> 51) as u64) * 19;
        Self([r0_wrap, r1, r2, r3, r4]).carry()
    }

    fn pow_le_bytes(self, exp: &[u8; 32]) -> Self {
        let mut res = Self::ONE;
        let mut cur = self;
        for bit in 0..256 {
            if ((exp[bit >> 3] >> (bit & 7)) & 1) == 1 {
                res = res.mul(cur);
            }
            cur = cur.mul(cur);
        }
        res
    }

    fn inv(self) -> Self {
        let mut exp = [0xffu8; 32];
        exp[0] = 0xeb;
        exp[31] = 0x7f;
        self.pow_le_bytes(&exp)
    }

    fn pow_p3_div_8(self) -> Self {
        let mut exp = [0xffu8; 32];
        exp[0] = 0xfe;
        exp[31] = 0x0f;
        self.pow_le_bytes(&exp)
    }
}

#[derive(Clone, Copy)]
struct GePoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

fn ed25519_d() -> Fe {
    let num = Fe([121_665, 0, 0, 0, 0]);
    let den = Fe([121_666, 0, 0, 0, 0]);
    Fe::ZERO.sub(num.mul(den.inv()))
}

fn ed25519_sqrt_m1() -> Fe {
    let mut exp = [0xffu8; 32];
    exp[0] = 0xfb;
    exp[31] = 0x1f;
    Fe([2, 0, 0, 0, 0]).pow_le_bytes(&exp)
}

impl GePoint {
    const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    fn from_bytes(s: &[u8; 32]) -> Option<Self> {
        let y = Fe::from_bytes_canonical(s)?;
        let sign = (s[31] >> 7) & 1;
        let y2 = y.mul(y);
        let u = y2.sub(Fe::ONE);
        let v = ed25519_d().mul(y2).add(Fe::ONE);
        let x2 = u.mul(v.inv());
        let mut x = x2.pow_p3_div_8();
        let x2_bytes = x2.to_bytes();
        if x.mul(x).to_bytes() != x2_bytes {
            x = x.mul(ed25519_sqrt_m1());
            if x.mul(x).to_bytes() != x2_bytes {
                return None;
            }
        }
        let xb = x.to_bytes();
        if xb.iter().all(|&b| b == 0) && sign == 1 {
            return None;
        }
        if (xb[0] & 1) != sign {
            x = Fe::ZERO.sub(x);
        }
        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }

    fn add(self, rhs: Self) -> Self {
        let d = ed25519_d();
        let two_d = d.add(d);
        let a = self.y.sub(self.x).mul(rhs.y.sub(rhs.x));
        let b = self.y.add(self.x).mul(rhs.y.add(rhs.x));
        let c = self.t.mul(two_d).mul(rhs.t);
        let dd = self.z.add(self.z).mul(rhs.z);
        let e = b.sub(a);
        let f = dd.sub(c);
        let g = dd.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn scalar_mul(self, scalar_le: &[u8; 32]) -> Self {
        let mut res = Self::IDENTITY;
        let mut cur = self;
        for bit in 0..256 {
            if ((scalar_le[bit >> 3] >> (bit & 7)) & 1) == 1 {
                res = res.add(cur);
            }
            cur = cur.add(cur);
        }
        res
    }

    fn to_bytes(self) -> [u8; 32] {
        let iz = self.z.inv();
        let x = self.x.mul(iz);
        let y = self.y.mul(iz);
        let xb = x.to_bytes();
        let mut out = y.to_bytes();
        out[31] |= (xb[0] & 1) << 7;
        out
    }
}

const ED25519_ORDER_L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn scalar_lt_l(s: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if s[i] < ED25519_ORDER_L_LE[i] {
            return true;
        }
        if s[i] > ED25519_ORDER_L_LE[i] {
            return false;
        }
    }
    false
}

/// Exact bitwise reduction of a 512-bit little-endian SHA-512 digest modulo `L`.
fn reduce_512_mod_l(hash_le: &[u8; 64]) -> [u8; 32] {
    let mut rem = [0u8; 33];
    for bit_idx in (0..512).rev() {
        let in_bit = (hash_le[bit_idx >> 3] >> (bit_idx & 7)) & 1;
        let mut carry = in_bit;
        for slot in &mut rem {
            let next = (*slot >> 7) & 1;
            *slot = (*slot << 1) | carry;
            carry = next;
        }
        // Conditional subtract L while rem >= L
        loop {
            let mut ge = rem[32] > 0;
            if !ge {
                ge = true;
                for i in (0..32).rev() {
                    if rem[i] < ED25519_ORDER_L_LE[i] {
                        ge = false;
                        break;
                    }
                    if rem[i] > ED25519_ORDER_L_LE[i] {
                        ge = true;
                        break;
                    }
                }
            }
            if !ge {
                break;
            }
            let mut borrow = 0i16;
            for i in 0..32 {
                let diff = (rem[i] as i16) - (ED25519_ORDER_L_LE[i] as i16) - borrow;
                if diff < 0 {
                    rem[i] = (diff + 256) as u8;
                    borrow = 1;
                } else {
                    rem[i] = diff as u8;
                    borrow = 0;
                }
            }
            rem[32] = ((rem[32] as i16) - borrow) as u8;
        }
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&rem[..32]);
    out
}

/// Verifies an RFC 8032 Ed25519 signature (`64` bytes) over `message` under `public_key` (`32` bytes).
///
/// Enforces canonical `y` encodings on both `A` and `R` and canonical `S < L` (`CWE-347`).
pub fn verify_ed25519(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    const BASE_POINT_BYTES: [u8; 32] = [
        0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66,
    ];
    let r_bytes: [u8; 32] = signature[0..32].try_into().unwrap();
    let s_bytes: [u8; 32] = signature[32..64].try_into().unwrap();
    if !scalar_lt_l(&s_bytes) {
        return false;
    }
    let (Some(a_pt), Some(r_pt), Some(base_pt)) = (
        GePoint::from_bytes(public_key),
        GePoint::from_bytes(&r_bytes),
        GePoint::from_bytes(&BASE_POINT_BYTES),
    ) else {
        return false;
    };

    let mut hasher = Sha512::new();
    hasher.update(r_bytes);
    hasher.update(public_key);
    hasher.update(message);
    let digest: [u8; 64] = hasher.finalize().into();
    let k_scalar = reduce_512_mod_l(&digest);

    let lhs = base_pt.scalar_mul(&s_bytes).to_bytes();
    let rhs = r_pt.add(a_pt.scalar_mul(&k_scalar)).to_bytes();
    // Constant-time byte comparison (`CWE-208`).
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= lhs[i] ^ rhs[i];
    }
    diff == 0
}

// =============================================================================
// 3. P2P-AI Public Gateway Advert & Probe Verifier (`ADR-026`, `ADR-028`)
// =============================================================================

/// True for any IP address forbidden in public gateway advertisements (`CWE-918`).
pub fn is_forbidden_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(_) => true,
        IpAddr::V4(a) => {
            let o = a.octets();
            (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || o[0] >= 224
                || a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
        }
    }
}

/// Validates a public `https://` URL without userinfo, fragments, IPv6 literals, or private IPs (`CWE-918`).
pub fn valid_public_https_url(raw: &str, allow_private: bool) -> Option<String> {
    if raw.is_empty() || raw.len() > 256 || raw.contains([' ', '\t', '\r', '\n']) {
        return None;
    }
    let rest = raw.strip_prefix("https://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (auth, tail) = rest.split_at(end);
    if auth.is_empty() || auth.contains('@') || tail.contains('#') || raw.contains('[') {
        return None;
    }
    let (host, port) = match auth.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (auth, None),
    };
    if host.is_empty() || port.is_some_and(|p| p.is_empty() || p.parse::<u16>().is_err()) {
        return None;
    }
    if allow_private {
        return Some(raw.to_string());
    }
    let h = host.to_ascii_lowercase();
    if h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
    {
        return None;
    }
    if let Ok(ip) = h.parse::<Ipv4Addr>() {
        return if is_forbidden_public_ip(IpAddr::V4(ip)) {
            None
        } else {
            Some(raw.to_string())
        };
    }
    if h.trim_matches(|c: char| c.is_ascii_digit() || c == '.')
        .is_empty()
    {
        return None;
    }
    Some(raw.to_string())
}

fn url_host(raw: &str) -> String {
    let Some((_, rest)) = raw.split_once("://") else {
        return String::new();
    };
    if raw.contains('[') {
        return String::new();
    }
    let auth = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if auth.contains('@') {
        return String::new();
    }
    auth.rsplit_once(':')
        .map_or(auth, |(h, _)| h)
        .to_ascii_lowercase()
}

fn is_reach_host(raw: &str) -> bool {
    url_host(raw).ends_with(P2P_REACH_SUFFIX)
}

fn ad_endpoint(
    raw: &str,
    allow_private: bool,
    gateway_id: &str,
    has_reach: bool,
) -> Option<String> {
    if !is_reach_host(raw) {
        return valid_public_https_url(raw, allow_private);
    }
    if has_reach && url_host(raw) == format!("{gateway_id}{P2P_REACH_SUFFIX}") {
        return valid_public_https_url(raw, true);
    }
    None
}

fn ad_reach(v: &Value, allow_private: bool) -> Option<()> {
    let Value::Object(r) = v else { return None };
    if r.len() != 2 {
        return None;
    }
    let check_list = |k: &str, min: usize| -> Option<()> {
        let Value::Array(arr) = r.get(k)? else {
            return None;
        };
        if arr.len() < min || arr.len() > 4 {
            return None;
        }
        let mut seen: Vec<&str> = Vec::new();
        for e in arr {
            let u = e.as_str()?;
            if seen.contains(&u)
                || is_reach_host(u)
                || valid_public_https_url(u, allow_private).is_none()
            {
                return None;
            }
            seen.push(u);
        }
        Some(())
    };
    check_list("relays", 1)?;
    check_list("rendezvous", 0)
}

/// Verified `ADR-028` `client_access` block from a public gateway advertisement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pClientAccess {
    pub mode: String,
    pub api_url: String,
    pub signup_url: String,
    pub features: Vec<String>,
    pub terms_url: String,
    pub logs_prompts: bool,
    pub retention_days: i64,
}

fn parse_client_access(v: &Value, allow_private: bool) -> Option<P2pClientAccess> {
    const KEYS: [&str; 7] = [
        "mode",
        "api_url",
        "signup_url",
        "features",
        "terms_url",
        "logs_prompts",
        "retention_days",
    ];
    const FEATURES: [&str; 3] = ["chat", "openai_api", "agent_runs"];
    let Value::Object(c) = v else { return None };
    if c.len() != KEYS.len() || !KEYS.iter().all(|k| c.contains_key(*k)) {
        return None;
    }
    let url_ok = |u: &str| {
        !u.is_empty()
            && u.len() <= 256
            && !is_reach_host(u)
            && valid_public_https_url(u, allow_private).is_some()
    };
    let mode = c["mode"].as_str()?;
    let api = c["api_url"].as_str()?;
    let signup = c["signup_url"].as_str()?;
    let terms = c["terms_url"].as_str()?;
    let mode_ok = match mode {
        "key" => signup.is_empty(),
        "signup" => url_ok(signup),
        _ => false,
    };
    if !mode_ok || !url_ok(api) || (!terms.is_empty() && !url_ok(terms)) {
        return None;
    }
    let Value::Array(f) = &c["features"] else {
        return None;
    };
    let mut features = Vec::new();
    for item in f {
        match item.as_str() {
            Some(x) if FEATURES.contains(&x) && !features.iter().any(|s| s == x) => {
                features.push(x.to_string());
            }
            _ => return None,
        }
    }
    if features.is_empty() {
        return None;
    }
    let logs = c["logs_prompts"].as_bool()?;
    let days = c["retention_days"].as_i64()?;
    if !(0..=3650).contains(&days) || (!logs && days != 0) {
        return None;
    }
    Some(P2pClientAccess {
        mode: mode.to_string(),
        api_url: api.to_string(),
        signup_url: signup.to_string(),
        features,
        terms_url: terms.to_string(),
        logs_prompts: logs,
        retention_days: days,
    })
}

/// Verified P2P-AI gateway advertisement (`P2PAD-V1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedP2pAdvert {
    pub gateway_id: String,
    pub seq: i64,
    pub region: String,
    pub models: Vec<String>,
    pub enrollment: String,
    pub probe: String,
    pub client: Option<P2pClientAccess>,
    pub public_key: [u8; 32],
    /// Signed `offers.sandbox` (P2P-AI ADR-037 P3c): the operator states the gateway runs its own sandbox and
    /// toolkits. A hint for choosing a gateway, never a right; `false` when the field is absent.
    pub offers_sandbox: bool,
    /// Signed `tls_pin_sha256` (P2P-AI ADR-037 P4): SHA-256 (64 lowercase hex) of the DER leaf certificate the
    /// gateway serves; `None` when absent. A client that connects to the gateway may pin exactly this leaf.
    pub tls_pin_sha256: Option<String>,
    /// Signed `offers.sandbox_os` (P2P-AI ADR-039 M0): which sandbox OSes the gateway runs (`linux`, `windows`,
    /// `mac`, `universal`); empty when absent.
    pub sandbox_os: Vec<String>,
    /// True for a signed record with `role: "dev-orchestrator"` (P2P-AI ADR-039): one developer's owner-only hub.
    /// Callers that join gateways must skip it unless their owner opted in to helping Dev-Orchestrators.
    pub dev_orchestrator: bool,
}

/// Most free places each Dev-Orchestrator slot pool may announce (P2P-AI ADR-039 section 4.2).
const P2P_SLOT_CAPS: [(&str, i64); 13] = [
    ("big_nexus", 10),
    ("big_ollama", 5),
    ("medium_nexus", 20),
    ("medium_ollama", 10),
    ("small_nexus", 40),
    ("small_ollama", 20),
    ("swarm_big", 5),
    ("swarm_medium", 10),
    ("swarm_small", 20),
    ("tools_linux", 3),
    ("tools_windows", 3),
    ("tools_mac", 3),
    ("tools_universal", 3),
];
const P2P_SANDBOX_OS: [&str; 4] = ["linux", "windows", "mac", "universal"];

/// Checks `role` and `open_slots` (P2P-AI ADR-039 M0, decentralized/protocol advert.ts `checkRole`).
///
/// Returns `Ok(true)` for a well-formed dev-orchestrator, `Ok(false)` for a gateway, `Err("bad_shape")` otherwise.
/// SECURITY: closed values and integer caps (CWE-20, CWE-400); `open_slots` only with that role, and a
/// dev-orchestrator never offers federation or client access, so a record cannot pass as both (NIST AC-6).
fn p2p_role(m: &serde_json::Map<String, Value>) -> Result<bool, &'static str> {
    let orch = match m.get("role") {
        None => false,
        Some(Value::String(r)) if r == "gateway" => false,
        Some(Value::String(r)) if r == "dev-orchestrator" => true,
        Some(_) => return Err("bad_shape"),
    };
    if !orch {
        return if m.contains_key("open_slots") {
            Err("bad_shape")
        } else {
            Ok(false)
        };
    }
    let public = m
        .get("offers_public")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let hub_set = |k: &str| {
        m.get(k)
            .and_then(Value::as_str)
            .is_none_or(|s| !s.is_empty())
    };
    if public || hub_set("hub_url") || hub_set("hub_public_key") || m.contains_key("client_access")
    {
        return Err("bad_shape");
    }
    let Some(Value::Object(slots)) = m.get("open_slots") else {
        return Err("bad_shape");
    };
    if slots.len() != P2P_SLOT_CAPS.len() {
        return Err("bad_shape");
    }
    let mut n = std::collections::HashMap::new();
    for (k, cap) in P2P_SLOT_CAPS {
        // only JSON integers count (a float such as 1.0 is refused), each within its cap
        match slots
            .get(k)
            .filter(|x| x.is_i64() || x.is_u64())
            .and_then(Value::as_i64)
        {
            Some(v) if (0..=cap).contains(&v) => {
                n.insert(k, v);
            }
            _ => return Err("bad_shape"),
        }
    }
    // swarm entry places are part of their Nexus pool, so never more free than the pool itself
    if n["swarm_big"] > n["big_nexus"]
        || n["swarm_medium"] > n["medium_nexus"]
        || n["swarm_small"] > n["small_nexus"]
    {
        return Err("bad_shape");
    }
    Ok(true)
}

/// Verifies a signed P2P-AI gateway advertisement in strict protocol order (`CWE-347`).
pub fn verify_p2p_advert(
    raw_text: &str,
    now_unix: i64,
    allow_private: bool,
) -> Result<VerifiedP2pAdvert, &'static str> {
    // P2P-AI ADR-037 (2026-12-01) added the optional signed fields `offers` and `tls_pin_sha256`; without them in
    // this allow-list every advert from a gateway that runs tools or pins its certificate was refused (bad_shape).
    // P2P-AI ADR-039 M0 (2026-12-01) added `role` and `open_slots` (and `offers.sandbox_os`).
    const FIELDS: [&str; 23] = [
        "v",
        "gateway_id",
        "public_key",
        "endpoints",
        "seq",
        "issued_at",
        "expires_at",
        "node_gateway_id",
        "node_public_key",
        "enrollment",
        "offers_public",
        "hub_url",
        "hub_public_key",
        "summary",
        "terms_url",
        "reach",
        "contact",
        "client_access",
        "offers",
        "tls_pin_sha256",
        "role",
        "open_slots",
        "sig",
    ];
    if raw_text.len() > MAX_ADVERT_BYTES {
        return Err("too_large");
    }
    let Value::Object(mut m) = parse_strict_p2p_json(raw_text).map_err(|_| "bad_json")? else {
        return Err("bad_json");
    };
    if m.keys().any(|k| !FIELDS.contains(&k.as_str()))
        || m.get("v").and_then(Value::as_i64) != Some(1)
    {
        return Err("bad_shape");
    }
    let (Some(Value::Object(ep)), Some(Value::Object(sm))) =
        (m.get("endpoints").cloned(), m.get("summary").cloned())
    else {
        return Err("bad_shape");
    };
    if ep.len() != 3 {
        return Err("bad_shape");
    }
    let has_reach = m.contains_key("reach");
    if let Some(r) = m.get("reach") {
        ad_reach(r, allow_private).ok_or("bad_shape")?;
    }
    let client = match m.get("client_access") {
        Some(c) => Some(parse_client_access(c, allow_private).ok_or("bad_shape")?),
        None => None,
    };
    // SECURITY: `offers` is {"sandbox": <bool>} plus optional `sandbox_os` (1-4 distinct of a closed set, only with
    // sandbox true; P2P-AI advert.ts checkOffers, ADR-039 M0); any other shape refuses the record (CWE-20).
    let mut sandbox_os = Vec::new();
    let offers_sandbox = match m.get("offers") {
        None => false,
        Some(Value::Object(o)) if !o.is_empty() && o.len() <= 2 => {
            let sb = o
                .get("sandbox")
                .and_then(Value::as_bool)
                .ok_or("bad_shape")?;
            match o.get("sandbox_os") {
                None if o.len() == 1 => {}
                Some(Value::Array(list))
                    if sb && !list.is_empty() && list.len() <= P2P_SANDBOX_OS.len() =>
                {
                    for e in list {
                        match e.as_str() {
                            Some(x)
                                if P2P_SANDBOX_OS.contains(&x)
                                    && !sandbox_os.iter().any(|y| y == x) =>
                            {
                                sandbox_os.push(x.to_string());
                            }
                            _ => return Err("bad_shape"),
                        }
                    }
                }
                _ => return Err("bad_shape"),
            }
            sb
        }
        Some(_) => return Err("bad_shape"),
    };
    let dev_orchestrator = p2p_role(&m)?;
    // SECURITY: `tls_pin_sha256` must be exactly 64 lowercase hex; a pin is only as good as its exact form
    // (CWE-20, CWE-295; vectors advert_tls_pin / advert_tls_pin_refused).
    let tls_pin_sha256 = match m.get("tls_pin_sha256") {
        None => None,
        Some(Value::String(p))
            if p.len() == 64
                && p.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) =>
        {
            Some(p.clone())
        }
        Some(_) => return Err("bad_shape"),
    };
    let claimed_id = m
        .get("gateway_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let check_ep = |k: &str| {
        ep.get(k)
            .and_then(Value::as_str)
            .and_then(|s| ad_endpoint(s, allow_private, &claimed_id, has_reach))
    };
    let (Some(_api), Some(_attach), Some(probe)) =
        (check_ep("api"), check_ep("attach"), check_ep("probe"))
    else {
        return Err("bad_endpoint");
    };

    let int_field =
        |obj: &serde_json::Map<String, Value>, k: &str| obj.get(k)?.as_i64().filter(|v| *v >= 0);
    let text_field = |obj: &serde_json::Map<String, Value>, k: &str, max: usize| {
        let s = obj.get(k)?.as_str()?;
        (s.len() <= max && !s.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f))
            .then(|| s.to_string())
    };
    let hex64 = |s: &str| {
        s.len() == 64
            && s.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    };
    let node_id_ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    };

    let (Some(seq), Some(issued), Some(expires)) = (
        int_field(&m, "seq"),
        int_field(&m, "issued_at"),
        int_field(&m, "expires_at"),
    ) else {
        return Err("bad_shape");
    };
    if expires <= issued || expires - issued > ADVERT_MAX_LIFETIME_SECS {
        return Err("bad_time");
    }
    let enrollment = text_field(&m, "enrollment", 16).unwrap_or_default();
    if !["closed", "approval", "open"].contains(&enrollment.as_str()) {
        return Err("bad_enrollment");
    }
    let (Some(ngid), Some(npk)) = (
        text_field(&m, "node_gateway_id", 64),
        text_field(&m, "node_public_key", 64),
    ) else {
        return Err("bad_shape");
    };
    if !node_id_ok(&ngid) || !hex64(&npk) || !m.get("offers_public").is_some_and(Value::is_boolean)
    {
        return Err("bad_shape");
    }
    let (Some(hub_url), Some(hub_key)) = (
        text_field(&m, "hub_url", 256),
        text_field(&m, "hub_public_key", 64),
    ) else {
        return Err("bad_shape");
    };
    if hub_url.is_empty() != hub_key.is_empty()
        || (!hub_url.is_empty()
            && (valid_public_https_url(&hub_url, allow_private).is_none()
                || is_reach_host(&hub_url)
                || !hex64(&hub_key)))
    {
        return Err("bad_shape");
    }
    let models: Vec<String> = match sm.get("models") {
        Some(Value::Array(arr)) if arr.len() <= 64 => arr
            .iter()
            .filter_map(|x| x.as_str().filter(|s| s.len() <= 128).map(String::from))
            .collect(),
        _ => return Err("bad_shape"),
    };
    if sm.get("models").and_then(Value::as_array).map(Vec::len) != Some(models.len()) {
        return Err("bad_shape");
    }
    let Some(Value::Object(nodes)) = sm.get("nodes") else {
        return Err("bad_shape");
    };
    if ["private", "trusted", "public"]
        .iter()
        .any(|k| int_field(nodes, k).is_none())
    {
        return Err("bad_shape");
    }
    let (Some(region), Some(terms), Some(_)) = (
        text_field(&sm, "region", 32),
        text_field(&m, "terms_url", 256),
        text_field(&m, "contact", 128),
    ) else {
        return Err("bad_shape");
    };
    if !terms.is_empty()
        && (valid_public_https_url(&terms, allow_private).is_none() || is_reach_host(&terms))
    {
        return Err("bad_shape");
    }

    let pk_str = m.get("public_key").and_then(Value::as_str).unwrap_or("");
    let pk_vec = decode_canonical_base64_exact(pk_str, 32).ok_or("bad_key")?;
    let pk: [u8; 32] = pk_vec.try_into().map_err(|_| "bad_key")?;
    let expected_id = &hex::encode(Sha256::digest(pk))[..40];
    if claimed_id != expected_id {
        return Err("bad_id");
    }
    let sig_str = m
        .get("sig")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let sig_vec = decode_canonical_base64_exact(&sig_str, 64).ok_or("bad_signature")?;
    let sig: [u8; 64] = sig_vec.try_into().map_err(|_| "bad_signature")?;
    m.remove("sig");
    let body = p2p_canon_json(&Value::Object(m), 0).map_err(|_| "bad_signature")?;
    let signed_payload = format!("{P2P_ADVERT_SIG_PREFIX}{body}");
    if !verify_ed25519(&pk, signed_payload.as_bytes(), &sig) {
        return Err("bad_signature");
    }
    if now_unix + ADVERT_MAX_SKEW_SECS < issued {
        return Err("bad_time");
    }
    if now_unix >= expires {
        return Err("expired");
    }
    Ok(VerifiedP2pAdvert {
        gateway_id: claimed_id,
        seq,
        region,
        models,
        enrollment,
        probe,
        client,
        public_key: pk,
        offers_sandbox,
        tls_pin_sha256,
        sandbox_os,
        dev_orchestrator,
    })
}

/// Verifies a signed latency probe reply (`P2PPROBE-V1`, `CWE-294`).
pub fn verify_p2p_probe_reply(
    body: &str,
    expected_nonce: &str,
    advert: &VerifiedP2pAdvert,
    now_unix: i64,
) -> bool {
    let Ok(Value::Object(m)) = parse_strict_p2p_json(body) else {
        return false;
    };
    let Some(ts) = m.get("ts").and_then(Value::as_i64) else {
        return false;
    };
    if m.get("nonce").and_then(Value::as_str) != Some(expected_nonce)
        || m.get("gateway_id").and_then(Value::as_str) != Some(advert.gateway_id.as_str())
        || (ts - now_unix).abs() > ADVERT_MAX_SKEW_SECS
    {
        return false;
    }
    let Some(sig_vec) = m
        .get("sig")
        .and_then(Value::as_str)
        .and_then(|s| decode_canonical_base64_exact(s, 64))
    else {
        return false;
    };
    let Ok(sig): Result<[u8; 64], _> = sig_vec.try_into() else {
        return false;
    };
    let msg = format!(
        "{P2P_PROBE_SIG_PREFIX}{expected_nonce}\n{ts}\n{}",
        advert.gateway_id
    );
    verify_ed25519(&advert.public_key, msg.as_bytes(), &sig)
}

// =============================================================================
// 4. `.p2pjoin` Enrollment Parser, `options.json` Safe `argv`, & `ollama-guard`
// =============================================================================

/// Validated `.p2pjoin` node enrollment bundle (`p2p-ai-porting-and-orchestration-plan.md` Phase A).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pJoinDocument {
    pub version: u32,
    pub gateway_id: String,
    pub attach_url: String,
    pub enrollment_token: String,
    pub ca_sha256: Option<String>,
    pub expires_at: i64,
}

/// Parses and validates a `.p2pjoin` JSON enrollment file (`CWE-20`, `CWE-694`, `CWE-918`).
pub fn parse_and_validate_p2pjoin(
    raw_text: &str,
    now_unix: i64,
    allow_loopback_dev: bool,
) -> Result<P2pJoinDocument, &'static str> {
    if raw_text.is_empty() || raw_text.len() > 8192 {
        return Err("join_too_large");
    }
    let Value::Object(m) = parse_strict_p2p_json(raw_text).map_err(|_| "join_bad_json")? else {
        return Err("join_bad_json");
    };
    if m.get("version").and_then(Value::as_i64) != Some(1) {
        return Err("join_unsupported_version");
    }
    let gid = m
        .get("gateway_id")
        .and_then(Value::as_str)
        .filter(|s| {
            s.len() == 40
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or("join_bad_gateway_id")?
        .to_string();
    let attach = m
        .get("attach_url")
        .and_then(Value::as_str)
        .ok_or("join_bad_attach_url")?;
    let attach_ok = if let Some(wss_rest) = attach.strip_prefix("wss://") {
        valid_public_https_url(&format!("https://{wss_rest}"), allow_loopback_dev).is_some()
    } else {
        valid_public_https_url(attach, allow_loopback_dev).is_some()
    };
    if !attach_ok {
        return Err("join_bad_attach_url");
    }
    let token = m
        .get("enrollment_token")
        .and_then(Value::as_str)
        .filter(|s| {
            s.len() >= 32
                && s.len() <= 256
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
        .ok_or("join_bad_token")?
        .to_string();
    let ca_sha256 = match m.get("ca_sha256") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s))
            if s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            Some(s.clone())
        }
        _ => return Err("join_bad_ca_sha256"),
    };
    let expires_at = m
        .get("expires_at")
        .and_then(Value::as_i64)
        .ok_or("join_bad_expiry")?;
    if now_unix >= expires_at {
        return Err("join_expired");
    }
    Ok(P2pJoinDocument {
        version: 1,
        gateway_id: gid,
        attach_url: attach.to_string(),
        enrollment_token: token,
        ca_sha256,
        expires_at,
    })
}

/// Validated `options.json` settings for spawning a local P2P-AI node worker (`CWE-78`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRunnerOptions {
    /// `"nexus-proxy"` or `"nexus-runtime"` or `"ollama"`.
    pub backend: String,
    /// Loopback backend port (`1024..=65535`).
    pub backend_port: u16,
    /// Path to bearer token file (never passed inline as a secret value, `CWE-214`).
    pub token_file: String,
    /// Maximum concurrent turns (`1..=64`).
    pub max_concurrent: u16,
    /// Optional explicit allow-list of advertised model tags.
    pub advertise_models: Vec<String>,
}

fn clean_arg(s: &str, max_len: usize) -> bool {
    !s.is_empty() && s.len() <= max_len && !s.chars().any(char::is_control)
}

/// Validates `NodeRunnerOptions` and builds a shell-free `Vec<String>` `argv` (`CWE-78`).
pub fn build_node_runner_argv(opts: &NodeRunnerOptions) -> Result<Vec<String>, &'static str> {
    if !["nexus-proxy", "nexus-runtime", "ollama"].contains(&opts.backend.as_str()) {
        return Err("bad_backend");
    }
    if opts.backend_port < 1024 {
        return Err("bad_port");
    }
    if !clean_arg(&opts.token_file, 512) {
        return Err("bad_token_file");
    }
    if !(1..=64).contains(&opts.max_concurrent) {
        return Err("bad_concurrency");
    }
    if opts.advertise_models.len() > 64 {
        return Err("too_many_models");
    }
    for m in &opts.advertise_models {
        if !clean_arg(m, 128)
            || !m
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_:/".contains(&b))
            || m.contains("..")
        {
            return Err("bad_model_name");
        }
    }
    let mut argv = vec![
        "--backend".to_string(),
        opts.backend.clone(),
        "--backend-url".to_string(),
        format!("http://127.0.0.1:{}", opts.backend_port),
        "--backend-token-file".to_string(),
        opts.token_file.clone(),
        "--max-concurrent".to_string(),
        opts.max_concurrent.to_string(),
    ];
    for model in &opts.advertise_models {
        argv.push("--model".to_string());
        argv.push(model.clone());
    }
    Ok(argv)
}

/// `ollama-guard` policy check refusing destructive or insecure upstream Ollama calls (`NIST AC-3`).
pub fn check_ollama_guard_request(
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(), &'static str> {
    let allowed = matches!(
        (method, path),
        ("GET", "/api/tags")
            | ("GET", "/api/version")
            | ("GET", "/api/ps")
            | ("POST", "/api/show")
            | ("POST", "/api/chat")
            | ("POST", "/api/generate")
            | ("POST", "/api/embed")
            | ("POST", "/api/pull")
    );
    if !allowed {
        return Err("route_denied_by_ollama_guard");
    }
    if let Some(b) = body {
        if b.get("insecure").and_then(Value::as_bool) == Some(true) {
            return Err("insecure_pull_refused");
        }
    }
    Ok(())
}

// =============================================================================
// 5. `P2PG` (`0x50325047`, `P2PGPU-PLAN-V1`) ExecutionPlan & Layer Slice Planner
// =============================================================================

/// Architectural role governing whether prompt-time P2P/VRAM layer slicing is valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModelSliceRole {
    /// Autoregressive Transformer or Mamba/SSM: sequential single-pass per token (sliceable).
    AutoregressiveOrSsm,
    /// Iterative Diffusion UNet/DiT: 20-50 full passes per output (static layer slicing refused).
    DiffusionDenoiser,
    /// Iterative Video Temporal DiT: 3D spatiotemporal passes (static layer slicing refused).
    VideoTemporalDit,
}

/// Peer capability input for proportional `P2PGPU-PLAN-V1` layer assignment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pSlicePeerInput {
    pub peer_id: String,
    pub usable_vram_mb: u32,
    pub throughput_toks_x10: u32,
}

/// Assigned contiguous `[layer_start, layer_end)` range for one peer in `P2PGPU-PLAN-V1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pLayerSliceAssignment {
    pub peer_id: String,
    pub layer_start: u32,
    pub layer_end: u32,
    pub vram_budget_mb: u32,
}

/// Canonical `P2PGPU-PLAN-V1` execution plan (`p2p-ai-porting-and-orchestration-plan.md` Phase C).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pGpuExecutionPlan {
    pub model_digest_sha256: [u8; 32],
    pub total_layers: u32,
    pub assignments: Vec<P2pLayerSliceAssignment>,
}

/// Computes a deterministic proportional contiguous layer-slice plan (`P2PGPU-PLAN-V1`),
/// refusing static prompt-time layer slicing on iterative Diffusion/Video models (`UMF` §5.2).
pub fn plan_proportional_layer_slices(
    role: ModelSliceRole,
    model_digest_sha256: [u8; 32],
    total_layers: u32,
    peers: &[P2pSlicePeerInput],
) -> Result<P2pGpuExecutionPlan, &'static str> {
    if role != ModelSliceRole::AutoregressiveOrSsm {
        return Err("prompt_time_layer_slicing_refused_for_iterative_denoiser");
    }
    if total_layers == 0 || total_layers > 4096 {
        return Err("bad_total_layers");
    }
    if peers.is_empty() || peers.len() > 64 {
        return Err("bad_peer_count");
    }
    if (peers.len() as u32) > total_layers {
        return Err("more_peers_than_layers");
    }
    let mut weights = Vec::with_capacity(peers.len());
    let mut weight_sum = 0u64;
    for p in peers {
        if !clean_arg(&p.peer_id, 64) || p.usable_vram_mb == 0 {
            return Err("bad_peer_input");
        }
        let w = (p.usable_vram_mb as u64) * ((p.throughput_toks_x10.max(1)) as u64);
        weights.push(w);
        weight_sum = weight_sum.checked_add(w).ok_or("weight_overflow")?;
    }

    // Guarantee >= 1 layer per peer, distributing remaining `total_layers - peers.len()` proportionally.
    let n_peers = peers.len();
    let remaining = (total_layers as usize) - n_peers;
    let mut counts = vec![1u32; n_peers];
    if remaining > 0 {
        let mut remainders: Vec<(u128, usize)> = Vec::with_capacity(n_peers);
        let mut allocated_extra = 0usize;
        for (idx, &w) in weights.iter().enumerate() {
            let num = (remaining as u128) * (w as u128);
            let extra = (num / (weight_sum as u128)) as usize;
            let rem = num % (weight_sum as u128);
            counts[idx] += extra as u32;
            allocated_extra += extra;
            remainders.push((rem, idx));
        }
        remainders.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        for &(_, idx) in remainders.iter().take(remaining - allocated_extra) {
            counts[idx] += 1;
        }
    }

    let mut cursor = 0u32;
    let mut assignments = Vec::with_capacity(n_peers);
    for (p, &cnt) in peers.iter().zip(&counts) {
        assignments.push(P2pLayerSliceAssignment {
            peer_id: p.peer_id.clone(),
            layer_start: cursor,
            layer_end: cursor + cnt,
            vram_budget_mb: p.usable_vram_mb,
        });
        cursor += cnt;
    }
    Ok(P2pGpuExecutionPlan {
        model_digest_sha256,
        total_layers,
        assignments,
    })
}

/// Encodes [`P2pGpuExecutionPlan`] into a deterministic `P2PG` (`0x50325047`) binary frame
/// with trailing SHA-256 integrity trailer (`CWE-345`).
///
/// Layout:
/// - `[0..4]`   `P2PG` (`0x50, 0x32, 0x50, 0x47`)
/// - `[4..18]`  `P2PGPU-PLAN-V1`
/// - `[18..20]` `u16` little-endian format version (`1`)
/// - `[20..52]` `model_digest_sha256` (`32` bytes)
/// - `[52..56]` `total_layers` (`u32` LE)
/// - `[56..60]` `assignment_count` (`u32` LE)
/// - Repeated per assignment: `peer_id_len: u16 LE`, `peer_id UTF-8`, `layer_start: u32 LE`,
///   `layer_end: u32 LE`, `vram_budget_mb: u32 LE`
/// - Final `32` bytes: `SHA-256` over all preceding bytes.
pub fn encode_p2pg_plan(plan: &P2pGpuExecutionPlan) -> Result<Vec<u8>, &'static str> {
    if plan.assignments.is_empty() || plan.assignments.len() > 64 {
        return Err("bad_assignment_count");
    }
    let mut expected_cursor = 0u32;
    for a in &plan.assignments {
        if !clean_arg(&a.peer_id, 64)
            || a.layer_start != expected_cursor
            || a.layer_end <= a.layer_start
        {
            return Err("non_contiguous_layers");
        }
        expected_cursor = a.layer_end;
    }
    if expected_cursor != plan.total_layers {
        return Err("layer_coverage_mismatch");
    }

    let mut buf = Vec::with_capacity(128 + plan.assignments.len() * 32);
    buf.extend_from_slice(&P2PG_MAGIC);
    buf.extend_from_slice(P2PG_SCHEMA_V1);
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&plan.model_digest_sha256);
    buf.extend_from_slice(&plan.total_layers.to_le_bytes());
    buf.extend_from_slice(&(plan.assignments.len() as u32).to_le_bytes());
    for a in &plan.assignments {
        let id_bytes = a.peer_id.as_bytes();
        buf.extend_from_slice(&(id_bytes.len() as u16).to_le_bytes());
        buf.extend_from_slice(id_bytes);
        buf.extend_from_slice(&a.layer_start.to_le_bytes());
        buf.extend_from_slice(&a.layer_end.to_le_bytes());
        buf.extend_from_slice(&a.vram_budget_mb.to_le_bytes());
    }
    let digest: [u8; 32] = Sha256::digest(&buf).into();
    buf.extend_from_slice(&digest);
    Ok(buf)
}

/// Decodes and integrity-verifies a `P2PG` (`P2PGPU-PLAN-V1`) binary frame (`CWE-125`, `CWE-345`).
pub fn decode_p2pg_plan(bytes: &[u8]) -> Result<P2pGpuExecutionPlan, &'static str> {
    if bytes.len() < 60 + 32 || bytes.len() > 65_536 {
        return Err("bad_p2pg_length");
    }
    if bytes[0..4] != P2PG_MAGIC || &bytes[4..18] != P2PG_SCHEMA_V1 {
        return Err("bad_p2pg_magic");
    }
    if u16::from_le_bytes([bytes[18], bytes[19]]) != 1 {
        return Err("unsupported_p2pg_version");
    }
    let body_end = bytes.len() - 32;
    let expected_sha: [u8; 32] = Sha256::digest(&bytes[..body_end]).into();
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= expected_sha[i] ^ bytes[body_end + i];
    }
    if diff != 0 {
        return Err("bad_p2pg_checksum");
    }

    let mut model_digest_sha256 = [0u8; 32];
    model_digest_sha256.copy_from_slice(&bytes[20..52]);
    let total_layers = u32::from_le_bytes(bytes[52..56].try_into().unwrap());
    let count = u32::from_le_bytes(bytes[56..60].try_into().unwrap()) as usize;
    if count == 0 || count > 64 {
        return Err("bad_assignment_count");
    }

    let mut pos = 60usize;
    let mut assignments = Vec::with_capacity(count);
    let mut expected_cursor = 0u32;
    for _ in 0..count {
        if pos + 2 > body_end {
            return Err("truncated_p2pg");
        }
        let id_len = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        pos += 2;
        if id_len == 0 || id_len > 64 || pos + id_len + 12 > body_end {
            return Err("truncated_p2pg");
        }
        let peer_id = std::str::from_utf8(&bytes[pos..pos + id_len])
            .map_err(|_| "bad_peer_id_utf8")?
            .to_string();
        if !clean_arg(&peer_id, 64) {
            return Err("bad_peer_id");
        }
        pos += id_len;
        let layer_start = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
        let layer_end = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap());
        let vram_budget_mb = u32::from_le_bytes(bytes[pos + 8..pos + 12].try_into().unwrap());
        pos += 12;
        if layer_start != expected_cursor || layer_end <= layer_start {
            return Err("non_contiguous_layers");
        }
        expected_cursor = layer_end;
        assignments.push(P2pLayerSliceAssignment {
            peer_id,
            layer_start,
            layer_end,
            vram_budget_mb,
        });
    }
    if pos != body_end || expected_cursor != total_layers {
        return Err("layer_coverage_mismatch");
    }
    Ok(P2pGpuExecutionPlan {
        model_digest_sha256,
        total_layers,
        assignments,
    })
}
