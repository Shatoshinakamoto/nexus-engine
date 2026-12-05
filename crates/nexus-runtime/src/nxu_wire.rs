// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/nxu_wire.rs
// Purpose: Lossless compressed transport form of a `.nxu` update (`.nxz`,
//          roadmap NT-13, design docs/architecture/network-training-design.md
//          section 17.3). Network mode moves `.nxz` files; the receiver turns
//          one back into the exact `.nxu` bytes and only then runs the normal
//          verifier, so the signature always covers the uncompressed file.
// Layout (all integers little-endian):
//          0  "NXZ1"                       magic
//          4  u8  codec                    1 = shuffle + deflate,
//                                          2 = XOR with a previous update, then shuffle + deflate
//          5  u8  shuffle stride           1, 2 or 4 (byte planes; 2 suits bf16/f16, 4 suits f32)
//          6  u16 reserved                 must be 0
//          8  u64 uncompressed length      exact length of the `.nxu`
//          16 [32] SHA-256 of the `.nxu`
//          48 [32] SHA-256 of the previous update (codec 2 only; absent for codec 1)
//          .. zlib stream (DEFLATE), to the end of the file
// Inputs:  `.nxz` bytes from any peer (UNTRUSTED); for codec 2, the previous
//          update's bytes, found by the caller from the hash in the header.
// Outputs: the exact `.nxu` bytes, or a `WireRefusal` with a stable code.
// Trust boundary: everything in a `.nxz` is attacker-controlled. Nothing is
//          trusted until the decoded bytes hash to the declared SHA-256 AND the
//          `.nxu` verifier accepts them.
// Security controls:
//   - CWE-409 (decompression bomb) / CWE-400 / CWE-770: the declared length is
//     checked against the caller's cap BEFORE decoding; the decoder writes into
//     a buffer of exactly that length and stops; a stream that wants more
//     output, ends early, or leaves unread input is refused.
//   - CWE-345 / NIST SI-7: SHA-256 of the decoded bytes must equal the header
//     (and the zlib Adler-32 must match); the decoded `.nxu` still goes through
//     the full signature + base verifier afterwards.
//   - CWE-20: exact magic, known codec and stride, zero reserved field.
//   - CWE-209: refusals are fixed codes.
//   - Lossless only (decision NTD-11): one pass; compressing again gains
//     nothing (measured, design 17.2), so there is no nested mode.
// Dependencies: `miniz_oxide` =0.9.1 (pure-Rust DEFLATE, no unsafe code, no C;
//          OSV/RustSec: no advisories, checked 2026-11-30), `sha2` (workspace).
// =============================================================================

use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
use miniz_oxide::inflate::TINFLStatus;

use crate::nxu::sha256_hex;

/// File magic.
pub const MAGIC: &[u8; 4] = b"NXZ1";
/// Header length for codec 1 (codec 2 adds 32 bytes).
pub const HEADER_LEN: usize = 48;
/// DEFLATE level used when packing (zlib scale 0-10).
const LEVEL: u8 = 9;

/// How the `.nxu` bytes were transformed before DEFLATE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    /// Byte-shuffle with `stride`, then DEFLATE.
    Shuffle { stride: u8 },
    /// XOR with a previous update the receiver already holds (round delta),
    /// then byte-shuffle and DEFLATE.
    DeltaShuffle { stride: u8 },
}

/// Why a `.nxz` was refused. The code is stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireRefusal {
    Malformed,
    UnknownCodec,
    TooLarge,
    MissingPrevious,
    Corrupt,
    SizeMismatch,
    HashMismatch,
}

impl WireRefusal {
    /// Stable snake_case code.
    pub fn code(self) -> &'static str {
        match self {
            WireRefusal::Malformed => "wire_malformed",
            WireRefusal::UnknownCodec => "wire_unknown_codec",
            WireRefusal::TooLarge => "wire_too_large",
            WireRefusal::MissingPrevious => "wire_missing_previous",
            WireRefusal::Corrupt => "wire_corrupt",
            WireRefusal::SizeMismatch => "wire_size_mismatch",
            WireRefusal::HashMismatch => "wire_hash_mismatch",
        }
    }
}

impl std::fmt::Display for WireRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "compressed update refused: {}", self.code())
    }
}

/// What a `.nxz` header says (read before any decoding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireHeader {
    pub codec: Codec,
    pub uncompressed_len: u64,
    /// SHA-256 (hex) of the `.nxu` inside: its update id.
    pub sha256: String,
    /// SHA-256 (hex) of the previous update, for `DeltaShuffle`.
    pub previous: Option<String>,
}

fn valid_stride(s: u8) -> bool {
    matches!(s, 1 | 2 | 4)
}

/// Splits `data` into `stride` byte planes (all first bytes, then all second
/// bytes, ...); trailing bytes that do not fill a group stay at the end.
fn shuffle(data: &[u8], stride: usize) -> Vec<u8> {
    let groups = data.len() / stride;
    let mut out = Vec::with_capacity(data.len());
    for plane in 0..stride {
        out.extend((0..groups).map(|g| data[g * stride + plane]));
    }
    out.extend_from_slice(&data[groups * stride..]);
    out
}

fn unshuffle(data: &[u8], stride: usize) -> Vec<u8> {
    let groups = data.len() / stride;
    let mut out = vec![0u8; data.len()];
    for plane in 0..stride {
        for g in 0..groups {
            out[g * stride + plane] = data[plane * groups + g];
        }
    }
    out[groups * stride..].copy_from_slice(&data[groups * stride..]);
    out
}

/// XOR of `data` with `prev` over their common length; the rest of `data` as is.
fn xor_with(data: &[u8], prev: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, b)| b ^ prev.get(i).copied().unwrap_or(0))
        .collect()
}

/// Packs `.nxu` bytes into a `.nxz`.
///
/// `previous` is required for `DeltaShuffle` and must be the exact bytes of
/// the update named by its hash on the receiving side.
///
/// # Errors
/// A fixed message for a bad stride or a missing previous update.
pub fn pack(nxu: &[u8], codec: Codec, previous: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let (code, stride, prev) = match codec {
        Codec::Shuffle { stride } => (1u8, stride, None),
        Codec::DeltaShuffle { stride } => (
            2u8,
            stride,
            Some(previous.ok_or("a round delta needs the previous update")?),
        ),
    };
    if !valid_stride(stride) {
        return Err("the shuffle stride must be 1, 2 or 4".into());
    }
    // The reader refuses a zero length, so the packer refuses it too
    // (found by fuzz_nxz, 2026-11-30).
    if nxu.is_empty() {
        return Err("there is nothing to pack".into());
    }
    let body = match prev {
        Some(p) => xor_with(nxu, p),
        None => nxu.to_vec(),
    };
    let z = miniz_oxide::deflate::compress_to_vec_zlib(&shuffle(&body, stride as usize), LEVEL);
    let mut out = Vec::with_capacity(HEADER_LEN + 32 + z.len());
    out.extend_from_slice(MAGIC);
    out.push(code);
    out.push(stride);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&(nxu.len() as u64).to_le_bytes());
    out.extend_from_slice(&hex::decode(sha256_hex(nxu)).map_err(|_| "hash")?);
    if let Some(p) = prev {
        out.extend_from_slice(&hex::decode(sha256_hex(p)).map_err(|_| "hash")?);
    }
    out.extend_from_slice(&z);
    Ok(out)
}

/// Reads and checks a `.nxz` header without decoding anything.
///
/// # Errors
/// `Malformed`, `UnknownCodec`, or `TooLarge` when the declared length is
/// above `max_bytes`.
pub fn read_header(wire: &[u8], max_bytes: u64) -> Result<(WireHeader, usize), WireRefusal> {
    if wire.len() < HEADER_LEN || &wire[..4] != MAGIC {
        return Err(WireRefusal::Malformed);
    }
    let (code, stride) = (wire[4], wire[5]);
    if wire[6] != 0 || wire[7] != 0 {
        return Err(WireRefusal::Malformed);
    }
    if !valid_stride(stride) {
        return Err(WireRefusal::UnknownCodec);
    }
    let len = u64::from_le_bytes(wire[8..16].try_into().map_err(|_| WireRefusal::Malformed)?);
    // An empty update is never valid (fuzzing, 2026-11-30).
    if len == 0 {
        return Err(WireRefusal::Malformed);
    }
    // SECURITY: the declared size is capped before any decoding (CWE-409).
    if len > max_bytes {
        return Err(WireRefusal::TooLarge);
    }
    let sha = hex::encode(&wire[16..48]);
    let (codec, previous, start) = match code {
        1 => (Codec::Shuffle { stride }, None, HEADER_LEN),
        2 => {
            if wire.len() < HEADER_LEN + 32 {
                return Err(WireRefusal::Malformed);
            }
            (
                Codec::DeltaShuffle { stride },
                Some(hex::encode(&wire[48..80])),
                HEADER_LEN + 32,
            )
        }
        _ => return Err(WireRefusal::UnknownCodec),
    };
    Ok((
        WireHeader {
            codec,
            uncompressed_len: len,
            sha256: sha,
            previous,
        },
        start,
    ))
}

/// Turns a `.nxz` back into the exact `.nxu` bytes.
///
/// `previous` is asked for the bytes of the update with the given SHA-256
/// (codec 2 only); the bytes it returns are re-hashed here.
///
/// **Security:** decodes into a buffer of exactly the declared length (capped
/// by `max_bytes`), refuses streams that want more output, end early or leave
/// input unread, and checks the SHA-256. The caller must still run the `.nxu`
/// verifier on the result.
///
/// # Errors
/// A [`WireRefusal`].
pub fn unpack(
    wire: &[u8],
    max_bytes: u64,
    previous: impl Fn(&str) -> Option<Vec<u8>>,
) -> Result<Vec<u8>, WireRefusal> {
    let (h, start) = read_header(wire, max_bytes)?;
    let len = h.uncompressed_len as usize;
    let mut buf = vec![0u8; len];
    let mut state = Box::<DecompressorOxide>::default();
    let flags = inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
        | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF
        | inflate_flags::TINFL_FLAG_COMPUTE_ADLER32;
    let input = &wire[start..];
    let (status, consumed, written) = decompress(&mut state, input, &mut buf, 0, flags);
    match status {
        TINFLStatus::Done => {}
        // SECURITY: the stream wants more room than declared: a size lie or a bomb.
        TINFLStatus::HasMoreOutput => return Err(WireRefusal::SizeMismatch),
        _ => return Err(WireRefusal::Corrupt),
    }
    if written != len {
        return Err(WireRefusal::SizeMismatch);
    }
    if consumed != input.len() {
        return Err(WireRefusal::Malformed);
    }
    let (stride, prev_hash) = match h.codec {
        Codec::Shuffle { stride } => (stride, None),
        Codec::DeltaShuffle { stride } => (stride, h.previous.as_deref()),
    };
    let mut out = unshuffle(&buf, stride as usize);
    if let Some(ph) = prev_hash {
        let p = previous(ph).ok_or(WireRefusal::MissingPrevious)?;
        if sha256_hex(&p) != ph {
            return Err(WireRefusal::MissingPrevious);
        }
        out = xor_with(&out, &p);
    }
    if sha256_hex(&out) != h.sha256 {
        return Err(WireRefusal::HashMismatch);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(n: usize, seed: u64) -> Vec<u8> {
        // bf16-like values: small Gaussian-ish floats, top 16 bits kept.
        let mut x = seed;
        let mut out = Vec::with_capacity(n * 2);
        for _ in 0..n {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let u = ((x >> 33) as f32 / (1u64 << 31) as f32) - 0.5;
            let v = (u * 0.02).to_bits() >> 16;
            out.extend_from_slice(&(v as u16).to_le_bytes());
        }
        out
    }

    fn none(_: &str) -> Option<Vec<u8>> {
        None
    }

    #[test]
    fn round_trips_exactly_and_compresses_bf16_like_data() {
        let d = sample(200_000, 1);
        for stride in [1u8, 2, 4] {
            let w = pack(&d, Codec::Shuffle { stride }, None).unwrap();
            assert_eq!(unpack(&w, 1 << 30, none).unwrap(), d, "stride {stride}");
        }
        let plain = pack(&d, Codec::Shuffle { stride: 1 }, None).unwrap();
        let shuf = pack(&d, Codec::Shuffle { stride: 2 }, None).unwrap();
        let ratio = d.len() as f64 / shuf.len() as f64;
        eprintln!(
            "bf16-like: plain deflate {:.3}x, shuffle+deflate {ratio:.3}x",
            d.len() as f64 / plain.len() as f64
        );
        assert!(shuf.len() < plain.len() && ratio > 1.2, "{ratio}");
        // Odd lengths keep their tail bytes.
        let odd = &d[..12_345];
        let w = pack(odd, Codec::Shuffle { stride: 4 }, None).unwrap();
        assert_eq!(unpack(&w, 1 << 30, none).unwrap(), odd);
    }

    #[test]
    fn a_compressed_file_compressed_again_gains_nothing() {
        let d = sample(200_000, 2);
        let once = pack(&d, Codec::Shuffle { stride: 2 }, None).unwrap();
        let twice = pack(&once, Codec::Shuffle { stride: 1 }, None).unwrap();
        eprintln!("once {} bytes, twice {} bytes", once.len(), twice.len());
        assert!(twice.len() as f64 >= once.len() as f64 * 0.99);
    }

    #[test]
    fn a_round_delta_is_smaller_and_needs_the_exact_previous_update() {
        let prev = sample(200_000, 3);
        // Next round: most values unchanged, some low bits changed.
        let mut next = prev.clone();
        for i in (0..next.len()).step_by(16) {
            next[i] ^= 1;
        }
        let full = pack(&next, Codec::Shuffle { stride: 2 }, None).unwrap();
        let delta = pack(&next, Codec::DeltaShuffle { stride: 2 }, Some(&prev)).unwrap();
        eprintln!("full {} bytes, delta {} bytes", full.len(), delta.len());
        assert!(delta.len() < full.len());
        let p2 = prev.clone();
        assert_eq!(
            unpack(&delta, 1 << 30, move |_| Some(p2.clone())).unwrap(),
            next
        );
        assert_eq!(
            unpack(&delta, 1 << 30, none),
            Err(WireRefusal::MissingPrevious)
        );
        // A different "previous" (hash mismatch) is refused.
        let wrong = sample(200_000, 4);
        assert_eq!(
            unpack(&delta, 1 << 30, move |_| Some(wrong.clone())),
            Err(WireRefusal::MissingPrevious)
        );
        assert!(pack(&next, Codec::DeltaShuffle { stride: 2 }, None).is_err());
    }

    #[test]
    fn bombs_size_lies_corruption_and_bad_headers_are_refused() {
        let d = sample(50_000, 5);
        let w = pack(&d, Codec::Shuffle { stride: 2 }, None).unwrap();
        // Over the caller's cap: refused before decoding.
        assert_eq!(
            unpack(&w, d.len() as u64 - 1, none),
            Err(WireRefusal::TooLarge)
        );
        // A bomb: 64 MiB of zeros declared as 1 KiB.
        let zeros = vec![0u8; 64 << 20];
        let mut bomb = pack(&zeros, Codec::Shuffle { stride: 1 }, None).unwrap();
        bomb[8..16].copy_from_slice(&1024u64.to_le_bytes());
        assert_eq!(unpack(&bomb, 1 << 30, none), Err(WireRefusal::SizeMismatch));
        // Empty input: refused by the packer, and a zero length by the reader.
        assert!(pack(&[], Codec::Shuffle { stride: 1 }, None).is_err());
        let mut zero = w.clone();
        zero[8..16].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(unpack(&zero, 1 << 30, none), Err(WireRefusal::Malformed));
        // Declared longer than the stream.
        let mut long = w.clone();
        long[8..16].copy_from_slice(&(d.len() as u64 + 10).to_le_bytes());
        assert!(unpack(&long, 1 << 30, none).is_err());
        // Trailing bytes after the stream.
        let mut trail = w.clone();
        trail.extend_from_slice(b"junk");
        assert_eq!(unpack(&trail, 1 << 30, none), Err(WireRefusal::Malformed));
        // Truncated stream.
        assert!(unpack(&w[..w.len() - 10], 1 << 30, none).is_err());
        // Flipped byte in the stream.
        let mut flip = w.clone();
        let mid = HEADER_LEN + (w.len() - HEADER_LEN) / 2;
        flip[mid] ^= 0x40;
        assert!(unpack(&flip, 1 << 30, none).is_err());
        // Wrong declared hash.
        let mut h = w.clone();
        h[20] ^= 1;
        assert_eq!(unpack(&h, 1 << 30, none), Err(WireRefusal::HashMismatch));
        // Header checks.
        let mut m = w.clone();
        m[0] = b'X';
        assert_eq!(unpack(&m, 1 << 30, none), Err(WireRefusal::Malformed));
        let mut c = w.clone();
        c[4] = 9;
        assert_eq!(unpack(&c, 1 << 30, none), Err(WireRefusal::UnknownCodec));
        let mut s = w.clone();
        s[5] = 3;
        assert_eq!(unpack(&s, 1 << 30, none), Err(WireRefusal::UnknownCodec));
        let mut r = w.clone();
        r[6] = 1;
        assert_eq!(unpack(&r, 1 << 30, none), Err(WireRefusal::Malformed));
        assert_eq!(unpack(&w[..10], 1 << 30, none), Err(WireRefusal::Malformed));
        let mut zero = w;
        zero[8..16].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(unpack(&zero, 1 << 30, none), Err(WireRefusal::Malformed));
        assert!(pack(&d, Codec::Shuffle { stride: 3 }, None).is_err());
    }
}
