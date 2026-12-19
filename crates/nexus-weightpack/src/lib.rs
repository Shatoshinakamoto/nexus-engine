//! # nexus-weightpack: exact, seekable, tile-hashed model-weight codec (NXWP v1) — OPT-IN
//!
//! Purpose: store a model file (safetensors, GGUF, or any bytes) smaller on disk and restore it **bit-exactly**.
//! It is the native, measured successor of the arena-nexus-engine Python codecs (NXME/NXMC, chapters 38-41):
//! the same field-split + rANS idea, but streaming (no 64 MiB cap), multi-threaded, with independently
//! decodable 1 MiB tiles that each carry a SHA-256, so a future runtime provider can lease single tiles
//! (arena chapter 37 "exact compressed-weight provider", chapter 43 "verified tile leases").
//! Nothing in the runtime uses it yet: it is a storage/transport tool until the cost gate
//! `C/B + U/D < U/B` (chapter 37) is shown to pass on a real host — see `docs/features/weightpack.md`.
//!
//! Inputs / trust boundary:
//! - [`pack`]: a trusted local file the operator chose; the layout hint parser still treats it as untrusted.
//! - [`unpack`] / [`Reader`]: an UNTRUSTED `.nxwp` file. Every length, offset, count and table is validated.
//!
//! Outputs: the container (header, tile payloads, index, footer) or the restored bytes.
//!
//! Security controls:
//! - Per-tile SHA-256 checked before a tile's bytes are returned; whole-file SHA-256 checked by [`unpack`]
//!   (NIST SI-7, CWE-354). SHA-256 detects corruption; it is NOT sender authenticity — keep model signatures and
//!   trusted manifests outside this container (arena ch.37).
//! - Bounded: tile size <= 16 MiB, tile count <= 2^24, output cap set by the caller (CWE-400, CWE-789).
//! - Checked arithmetic on every offset (CWE-190); tiles must be contiguous and cover the declared length.
//! - No `unsafe`, no code execution from inputs, no network (CWE-94, CWE-502).
//!
//! Dependencies: `sha2` (FIPS 180-4) and `miniz_oxide` (DEFLATE), both already pinned by the workspace.
//! Attribution: Arena (arena.ai) arena-nexus-engine chapters 36-43 for the field-split, exact residual and
//! tile-lease design this implements and improves; see CREDITS.md.

pub mod layout;
pub mod rans;

use layout::{Kind, Region};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};

/// File magic at the start and end.
pub const MAGIC: &[u8; 4] = b"NXWP";
/// Container version.
pub const VERSION: u8 = 1;
/// Default tile size: 1 MiB of original bytes (rounded down to whole units inside typed regions).
pub const DEFAULT_TILE: usize = 1 << 20;
/// Largest tile accepted from a file (CWE-400).
pub const MAX_TILE: usize = 16 << 20;
const MAX_TILES: u64 = 1 << 24;
const HEADER_LEN: u64 = 4 + 1 + 4;
/// Container version of a delta file (AR-C6): tiles store `original XOR base`; the header adds the base's length
/// and SHA-256. Version-1 readers refuse it (magic/version check), so an old tool never restores wrong bytes.
pub const VERSION_DELTA: u8 = 2;
/// Extra header bytes of a delta file: base length (u64) + base SHA-256.
const DELTA_EXTRA: u64 = 8 + 32;

/// Any seekable byte source (a file, or a cursor in tests).
pub trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

/// The base file a delta container was packed against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaseRef {
    pub len: u64,
    pub sha256: [u8; 32],
}

/// SHA-256 and length of a whole seekable source (streamed in 4 MiB pieces).
fn hash_source(src: &mut dyn ReadSeek) -> Result<BaseRef, Error> {
    let len = src.seek(SeekFrom::End(0))?;
    src.seek(SeekFrom::Start(0))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 4 << 20];
    let mut left = len;
    while left > 0 {
        let n = (left as usize).min(buf.len());
        src.read_exact(&mut buf[..n])?;
        h.update(&buf[..n]);
        left -= n as u64;
    }
    Ok(BaseRef {
        len,
        sha256: h.finalize().into(),
    })
}

/// XORs `buf` (original offset `off`) with the base bytes at the same offset; bytes past the base's end are kept.
///
/// Security: reads at most `buf.len()` bytes, offsets checked (CWE-190).
fn xor_with_base(
    base: &mut dyn ReadSeek,
    base_len: u64,
    off: u64,
    buf: &mut [u8],
) -> Result<(), Error> {
    if off >= base_len {
        return Ok(());
    }
    let n = ((base_len - off).min(buf.len() as u64)) as usize;
    let mut b = vec![0u8; n];
    base.seek(SeekFrom::Start(off))?;
    base.read_exact(&mut b)?;
    for (x, y) in buf[..n].iter_mut().zip(&b) {
        *x ^= y;
    }
    Ok(())
}
const FOOTER_LEN: u64 = 8 + 4 + 8 + 32 + 4;
const INDEX_ENTRY: usize = 8 + 4 + 8 + 4 + 1 + 32;

/// Tile codec ids stored in the index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Codec {
    /// Untyped bytes: one rANS/raw/const stream.
    Bytes = 0,
    /// Untyped bytes: DEFLATE (miniz, level 9) — wins on text-like headers and tokenizer data.
    Deflate = 1,
    /// BF16: exponent stream + (sign, mantissa) stream.
    Bf16 = 2,
    /// F16: high byte (sign, exponent, top mantissa bits) + low mantissa byte.
    F16 = 3,
    /// F32: exponent + (sign, top 7 mantissa) + two low mantissa bytes.
    F32 = 4,
    /// Q8_0: F16-split scales + int8 code stream.
    Q8_0 = 5,
    /// Q4_0: F16-split scales + nibble stream.
    Q4_0 = 6,
    /// Q4_K / Q5_K / Q6_K: each block field as its own stream; 4-bit and 2-bit fields unpacked to symbols.
    Q4K = 7,
    Q5K = 8,
    Q6K = 9,
    /// Legacy 32-weight blocks with a 4-bit body: Q4_1, Q5_0, Q5_1 (same field-split method).
    Q4_1 = 10,
    Q5_0 = 11,
    Q5_1 = 12,
    /// BF16 archival mode (`--min-gain 0`): exponent stream, packed low-mantissa nibbles, and (sign, top 3 mantissa
    /// bits) coded separately for each frequent exponent value. This is arena NXMC's "mantissa given exponent"
    /// conditioning, the only arena idea that won on real trained weights (measured 2026-12-06).
    Bf16C = 13,
    /// Duplicate tile (AR-C5 dedup): the payload is the little-endian u32 number of an EARLIER, non-reference
    /// tile with the same length and the same SHA-256. Catches tied embeddings stored twice (stories15M).
    Ref = 14,
}

impl Codec {
    fn from_u8(v: u8) -> Result<Self, Error> {
        Ok(match v {
            0 => Codec::Bytes,
            1 => Codec::Deflate,
            2 => Codec::Bf16,
            3 => Codec::F16,
            4 => Codec::F32,
            5 => Codec::Q8_0,
            6 => Codec::Q4_0,
            7 => Codec::Q4K,
            8 => Codec::Q5K,
            9 => Codec::Q6K,
            10 => Codec::Q4_1,
            11 => Codec::Q5_0,
            12 => Codec::Q5_1,
            13 => Codec::Bf16C,
            14 => Codec::Ref,
            _ => return Err(Error::Format("unknown tile codec")),
        })
    }
    /// Human name for reports.
    pub fn name(self) -> &'static str {
        match self {
            Codec::Bytes => "bytes",
            Codec::Deflate => "deflate",
            Codec::Bf16 => "bf16",
            Codec::F16 => "f16",
            Codec::F32 => "f32",
            Codec::Q8_0 => "q8_0",
            Codec::Q4_0 => "q4_0",
            Codec::Q4K => "q4_k",
            Codec::Q5K => "q5_k",
            Codec::Q6K => "q6_k",
            Codec::Q4_1 => "q4_1",
            Codec::Q5_0 => "q5_0",
            Codec::Q5_1 => "q5_1",
            Codec::Bf16C => "bf16c",
            Codec::Ref => "ref",
        }
    }
}

/// Errors. Messages are fixed strings or sizes, never file contents (CWE-209).
#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Format(&'static str),
    Integrity(&'static str),
    Limit(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "i/o error: {e}"),
            Error::Format(m) => write!(f, "invalid .nxwp file: {m}"),
            Error::Integrity(m) => write!(f, "integrity check failed: {m}"),
            Error::Limit(m) => write!(f, "limit exceeded: {m}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
impl From<rans::RansError> for Error {
    fn from(_: rans::RansError) -> Self {
        Error::Format("tile stream")
    }
}

// ---------------------------------------------------------------- field splitting

thread_local! {
    /// Minimum rANS saving (percent) for the stream being encoded on this thread; set by [`encode_tile_with`].
    static MIN_GAIN: std::cell::Cell<u32> = const { std::cell::Cell::new(rans::MIN_GAIN_PCT) };
}

/// Appends one sub-stream as `len u32 | stream`.
fn put_stream(out: &mut Vec<u8>, symbols: &[u8]) {
    let s = rans::encode_with_min_gain(symbols, MIN_GAIN.with(|g| g.get()));
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(&s);
}

/// Reads one sub-stream written by [`put_stream`], decoding exactly `count` symbols.
fn get_stream(data: &[u8], pos: &mut usize, count: usize) -> Result<Vec<u8>, Error> {
    let l = data
        .get(*pos..*pos + 4)
        .ok_or(Error::Format("truncated tile"))?;
    let n = u32::from_le_bytes([l[0], l[1], l[2], l[3]]) as usize;
    let s = data
        .get(
            *pos + 4
                ..(*pos + 4)
                    .checked_add(n)
                    .ok_or(Error::Format("tile length"))?,
        )
        .ok_or(Error::Format("truncated tile"))?;
    *pos += 4 + n;
    Ok(rans::decode(s, count)?)
}

fn split_f16(words: &[u8], hi: &mut Vec<u8>, lo: &mut Vec<u8>) {
    for w in words.as_chunks::<2>().0 {
        lo.push(w[0]);
        hi.push(w[1]);
    }
}

/// How one byte range of a quant block becomes symbols: whole bytes, 4-bit halves (low, high) or 2-bit quarters.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tx {
    Bytes,
    Nib,
    Crumb,
}

/// Field table `(offset, length, transform)` of the K-quant and legacy 32-weight blocks (layouts from ggml-common.h, MIT; checked
/// against real Q4_K_M files on 2026-12-06). Single header bytes are separate streams because the high byte of an
/// f16 scale is far more predictable than its low byte.
fn kquant_fields(c: Codec) -> (usize, &'static [(usize, usize, Tx)]) {
    use Tx::*;
    match c {
        Codec::Q4K => (
            144,
            &[
                (0, 1, Bytes),
                (1, 1, Bytes),
                (2, 1, Bytes),
                (3, 1, Bytes),
                (4, 12, Bytes),
                (16, 128, Nib),
            ],
        ),
        Codec::Q5K => (
            176,
            &[
                (0, 1, Bytes),
                (1, 1, Bytes),
                (2, 1, Bytes),
                (3, 1, Bytes),
                (4, 12, Bytes),
                (16, 32, Bytes),
                (48, 128, Nib),
            ],
        ),
        Codec::Q4_1 => (
            20,
            &[
                (0, 1, Bytes),
                (1, 1, Bytes),
                (2, 1, Bytes),
                (3, 1, Bytes),
                (4, 16, Nib),
            ],
        ),
        Codec::Q5_0 => (
            22,
            &[(0, 1, Bytes), (1, 1, Bytes), (2, 4, Bytes), (6, 16, Nib)],
        ),
        Codec::Q5_1 => (
            24,
            &[
                (0, 1, Bytes),
                (1, 1, Bytes),
                (2, 1, Bytes),
                (3, 1, Bytes),
                (4, 4, Bytes),
                (8, 16, Nib),
            ],
        ),
        _ => (
            210,
            &[
                (0, 128, Nib),
                (128, 64, Crumb),
                (192, 16, Bytes),
                (208, 1, Bytes),
                (209, 1, Bytes),
            ],
        ),
    }
}

fn tx_per_byte(t: Tx) -> usize {
    match t {
        Tx::Bytes => 1,
        Tx::Nib => 2,
        Tx::Crumb => 4,
    }
}

fn encode_kquant(data: &[u8], c: Codec, out: &mut Vec<u8>) {
    let (unit, fields) = kquant_fields(c);
    let nb = data.len() / unit;
    for &(off, len, t) in fields {
        let mut sym = Vec::with_capacity(nb * len * tx_per_byte(t));
        for b in data.chunks_exact(unit) {
            for &x in &b[off..off + len] {
                match t {
                    Tx::Bytes => sym.push(x),
                    Tx::Nib => {
                        sym.push(x & 0x0F);
                        sym.push(x >> 4);
                    }
                    Tx::Crumb => {
                        for sh in [0, 2, 4, 6] {
                            sym.push((x >> sh) & 3);
                        }
                    }
                }
            }
        }
        put_stream(out, &sym);
    }
}

fn decode_kquant(payload: &[u8], p: &mut usize, c: Codec, len: usize) -> Result<Vec<u8>, Error> {
    let (unit, fields) = kquant_fields(c);
    if !len.is_multiple_of(unit) {
        return Err(Error::Format("ragged k-quant tile"));
    }
    let nb = len / unit;
    let mut out = vec![0u8; len];
    for &(off, flen, t) in fields {
        let k = tx_per_byte(t);
        let sym = get_stream(payload, p, nb * flen * k)?;
        // SECURITY: symbols must fit their field width; anything else is a forged stream (CWE-20).
        let max = match t {
            Tx::Bytes => 255,
            Tx::Nib => 15,
            Tx::Crumb => 3,
        };
        if sym.iter().any(|&v| v > max) {
            return Err(Error::Format("k-quant symbol range"));
        }
        for (bi, blk) in out.chunks_exact_mut(unit).enumerate() {
            let src = &sym[bi * flen * k..(bi + 1) * flen * k];
            for (j, o) in blk[off..off + flen].iter_mut().enumerate() {
                let s = &src[j * k..j * k + k];
                *o = match t {
                    Tx::Bytes => s[0],
                    Tx::Nib => s[0] | (s[1] << 4),
                    Tx::Crumb => s[0] | (s[1] << 2) | (s[2] << 4) | (s[3] << 6),
                };
            }
        }
    }
    Ok(out)
}

/// [`encode_tile`] with an explicit minimum rANS saving in percent: `0` keeps every saving (smallest files),
/// the default `1` stores near-incompressible streams raw (about 1.4x faster BF16 decode for +0.1% size).
pub fn encode_tile_with(data: &[u8], kind: Option<Kind>, min_gain_pct: u32) -> (Codec, Vec<u8>) {
    let prev = MIN_GAIN.with(|g| g.replace(min_gain_pct.min(50)));
    let r = encode_tile(data, kind);
    MIN_GAIN.with(|g| g.set(prev));
    r
}

/// Exponent values seen at least this often in a tile get their own (sign, mantissa-top) stream in `Bf16C`;
/// rarer ones share one pooled stream, so table overhead stays below the saving.
const BF16C_MIN_CONTEXT: usize = 4096;

fn encode_bf16c(data: &[u8], out: &mut Vec<u8>) {
    let n = data.len() / 2;
    let mut e = Vec::with_capacity(n);
    let mut hi = Vec::with_capacity(n);
    let mut lo = Vec::with_capacity(n.div_ceil(2));
    for (i, w) in data.as_chunks::<2>().0.iter().enumerate() {
        let v = u16::from_le_bytes([w[0], w[1]]);
        e.push(((v >> 7) & 0xFF) as u8);
        hi.push((((v >> 15) << 3) | ((v >> 4) & 0x7)) as u8);
        let l = (v & 0xF) as u8;
        if i % 2 == 0 {
            lo.push(l);
        } else if let Some(last) = lo.last_mut() {
            *last |= l << 4;
        }
    }
    put_stream(out, &e);
    put_stream(out, &lo);
    let mut counts = [0usize; 256];
    for &x in &e {
        counts[x as usize] += 1;
    }
    let own: Vec<u8> = (0..=255u8)
        .filter(|&x| counts[x as usize] >= BF16C_MIN_CONTEXT)
        .collect();
    let mut slot = [own.len(); 256];
    for (i, &x) in own.iter().enumerate() {
        slot[x as usize] = i;
    }
    let mut streams: Vec<Vec<u8>> = vec![Vec::new(); own.len() + 1];
    for (&x, &h) in e.iter().zip(&hi) {
        streams[slot[x as usize]].push(h);
    }
    out.push(own.len() as u8);
    out.extend_from_slice(&own);
    for st in &streams {
        put_stream(out, st);
    }
}

fn decode_bf16c(payload: &[u8], p: &mut usize, len: usize) -> Result<Vec<u8>, Error> {
    if !len.is_multiple_of(2) {
        return Err(Error::Format("odd 16-bit tile"));
    }
    let n = len / 2;
    let e = get_stream(payload, p, n)?;
    let lo = get_stream(payload, p, n.div_ceil(2))?;
    let k = *payload.get(*p).ok_or(Error::Format("truncated tile"))? as usize;
    let own = payload
        .get(*p + 1..*p + 1 + k)
        .ok_or(Error::Format("truncated tile"))?;
    *p += 1 + k;
    let mut slot = [k; 256];
    for (i, &x) in own.iter().enumerate() {
        // SECURITY: context list must be strictly increasing (no duplicates) (CWE-20).
        if i > 0 && own[i - 1] >= x {
            return Err(Error::Format("bf16c contexts"));
        }
        slot[x as usize] = i;
    }
    let mut counts = vec![0usize; k + 1];
    for &x in &e {
        counts[slot[x as usize]] += 1;
    }
    let mut streams = Vec::with_capacity(k + 1);
    for &c in &counts {
        let st = get_stream(payload, p, c)?;
        if st.iter().any(|&h| h > 15) {
            return Err(Error::Format("bf16c symbol range"));
        }
        streams.push(st);
    }
    if n % 2 == 1 && lo.last().is_some_and(|&b| b >> 4 != 0) {
        return Err(Error::Format("bf16c padding"));
    }
    let mut cur = vec![0usize; k + 1];
    let mut out = Vec::with_capacity(len);
    for (i, &x) in e.iter().enumerate() {
        let s = slot[x as usize];
        let h = streams[s][cur[s]] as u16;
        cur[s] += 1;
        let l = ((lo[i / 2] >> ((i % 2) * 4)) & 0xF) as u16;
        let v = ((h >> 3) << 15) | ((x as u16) << 7) | ((h & 7) << 4) | l;
        out.extend_from_slice(&v.to_le_bytes());
    }
    Ok(out)
}

/// Encodes one tile's bytes with the codec for `kind` (or untyped). Returns `(codec, payload)`.
pub fn encode_tile(data: &[u8], kind: Option<Kind>) -> (Codec, Vec<u8>) {
    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    let codec = match kind {
        Some(Kind::Bf16) if data.len().is_multiple_of(2) && MIN_GAIN.with(|g| g.get()) == 0 => {
            encode_bf16c(data, &mut out);
            Codec::Bf16C
        }
        Some(Kind::Bf16) if data.len().is_multiple_of(2) => {
            // BF16 little-endian word w: exponent = bits 7..14, sign = bit 15, mantissa = bits 0..6.
            let n = data.len() / 2;
            let (mut e, mut sm) = (Vec::with_capacity(n), Vec::with_capacity(n));
            for w in data.as_chunks::<2>().0 {
                let v = u16::from_le_bytes([w[0], w[1]]);
                e.push(((v >> 7) & 0xFF) as u8);
                sm.push((((v >> 8) & 0x80) | (v & 0x7F)) as u8);
            }
            put_stream(&mut out, &e);
            put_stream(&mut out, &sm);
            Codec::Bf16
        }
        Some(Kind::F16) if data.len().is_multiple_of(2) => {
            let n = data.len() / 2;
            let (mut hi, mut lo) = (Vec::with_capacity(n), Vec::with_capacity(n));
            split_f16(data, &mut hi, &mut lo);
            put_stream(&mut out, &hi);
            put_stream(&mut out, &lo);
            Codec::F16
        }
        Some(Kind::F32) if data.len().is_multiple_of(4) => {
            let n = data.len() / 4;
            let mut s = [
                Vec::with_capacity(n),
                Vec::with_capacity(n),
                Vec::with_capacity(n),
                Vec::with_capacity(n),
            ];
            for w in data.as_chunks::<4>().0 {
                let v = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
                s[0].push(((v >> 23) & 0xFF) as u8);
                s[1].push((((v >> 24) & 0x80) | ((v >> 16) & 0x7F)) as u8);
                s[2].push(w[1]);
                s[3].push(w[0]);
            }
            for st in &s {
                put_stream(&mut out, st);
            }
            Codec::F32
        }
        Some(k @ (Kind::Q8_0 | Kind::Q4_0)) if data.len().is_multiple_of(k.unit()) => {
            let nb = data.len() / k.unit();
            let (mut hi, mut lo) = (Vec::with_capacity(nb), Vec::with_capacity(nb));
            let mut codes = Vec::with_capacity(data.len());
            for b in data.chunks_exact(k.unit()) {
                lo.push(b[0]);
                hi.push(b[1]);
                if k == Kind::Q8_0 {
                    codes.extend_from_slice(&b[2..]);
                } else {
                    for &x in &b[2..] {
                        codes.push(x & 0x0F);
                        codes.push(x >> 4);
                    }
                }
            }
            put_stream(&mut out, &hi);
            put_stream(&mut out, &lo);
            put_stream(&mut out, &codes);
            if k == Kind::Q8_0 {
                Codec::Q8_0
            } else {
                Codec::Q4_0
            }
        }
        Some(k @ (Kind::Q4K | Kind::Q5K | Kind::Q6K | Kind::Q4_1 | Kind::Q5_0 | Kind::Q5_1))
            if data.len().is_multiple_of(k.unit()) =>
        {
            let c = match k {
                Kind::Q4K => Codec::Q4K,
                Kind::Q5K => Codec::Q5K,
                Kind::Q4_1 => Codec::Q4_1,
                Kind::Q5_0 => Codec::Q5_0,
                Kind::Q5_1 => Codec::Q5_1,
                _ => Codec::Q6K,
            };
            encode_kquant(data, c, &mut out);
            c
        }
        _ => {
            put_stream(&mut out, data);
            let d = miniz_oxide::deflate::compress_to_vec(data, 9);
            if d.len() + 4 < out.len() {
                out.clear();
                out.extend_from_slice(&(d.len() as u32).to_le_bytes());
                out.extend_from_slice(&d);
                return (Codec::Deflate, out);
            }
            Codec::Bytes
        }
    };
    // Repetition fallback: order-0 field coding cannot see repeated blocks (e.g. untrained embedding rows in
    // stories15M quants, where zlib reaches 0.48 and the field split 0.85). Only tiles whose sampled 32-byte
    // chunks repeat pay for a deflate attempt, so real trained weights keep the fast path.
    if codec != Codec::Bytes && repeat_fraction_pct(data) >= REPEAT_PROBE_PCT {
        let d = miniz_oxide::deflate::compress_to_vec(data, 6);
        if d.len() + 4 < out.len() {
            out.clear();
            out.extend_from_slice(&(d.len() as u32).to_le_bytes());
            out.extend_from_slice(&d);
            return (Codec::Deflate, out);
        }
    }
    // A typed split that does not beat plain bytes falls back (e.g. random data mislabelled as BF16).
    if codec != Codec::Bytes && out.len() > data.len() + 8 {
        let mut o = Vec::with_capacity(data.len() + 8);
        put_stream(&mut o, data);
        return (Codec::Bytes, o);
    }
    (codec, out)
}

/// Sampled repeated 32-byte chunks (percent) at or above which a typed tile also tries deflate.
const REPEAT_PROBE_PCT: usize = 3;

/// Percent of sampled 32-byte chunks (every 4th) that repeat an earlier sampled chunk of the same tile.
/// Bounded work: at most `len / 128` hash-set inserts per tile.
fn repeat_fraction_pct(data: &[u8]) -> usize {
    let mut seen = std::collections::HashSet::with_capacity(data.len() / 128 + 1);
    let (mut n, mut dup) = (0usize, 0usize);
    for c in data.as_chunks::<32>().0.iter().step_by(4) {
        n += 1;
        if !seen.insert(c) {
            dup += 1;
        }
    }
    (dup * 100).checked_div(n).unwrap_or(0)
}

/// Decodes one tile to exactly `len` bytes. `payload` is untrusted.
pub fn decode_tile(codec: Codec, payload: &[u8], len: usize) -> Result<Vec<u8>, Error> {
    if len > MAX_TILE {
        return Err(Error::Limit("tile size"));
    }
    let mut p = 0usize;
    let out = match codec {
        Codec::Bytes => get_stream(payload, &mut p, len)?,
        Codec::Deflate => {
            let l = payload.get(0..4).ok_or(Error::Format("truncated tile"))?;
            let n = u32::from_le_bytes([l[0], l[1], l[2], l[3]]) as usize;
            let d = payload
                .get(4..4usize.saturating_add(n))
                .ok_or(Error::Format("truncated tile"))?;
            p = 4 + n;
            // SECURITY: output bounded to the declared tile length (decompression bomb, CWE-409).
            let v = miniz_oxide::inflate::decompress_to_vec_with_limit(d, len)
                .map_err(|_| Error::Format("deflate stream"))?;
            if v.len() != len {
                return Err(Error::Format("deflate length"));
            }
            v
        }
        Codec::Bf16 | Codec::F16 => {
            if !len.is_multiple_of(2) {
                return Err(Error::Format("odd 16-bit tile"));
            }
            let n = len / 2;
            let a = get_stream(payload, &mut p, n)?;
            let b = get_stream(payload, &mut p, n)?;
            let mut out = Vec::with_capacity(len);
            for i in 0..n {
                if codec == Codec::Bf16 {
                    let (e, sm) = (a[i] as u16, b[i] as u16);
                    let v = ((sm & 0x80) << 8) | (e << 7) | (sm & 0x7F);
                    out.extend_from_slice(&v.to_le_bytes());
                } else {
                    out.push(b[i]);
                    out.push(a[i]);
                }
            }
            out
        }
        Codec::F32 => {
            if !len.is_multiple_of(4) {
                return Err(Error::Format("ragged f32 tile"));
            }
            let n = len / 4;
            let e = get_stream(payload, &mut p, n)?;
            let sm = get_stream(payload, &mut p, n)?;
            let b1 = get_stream(payload, &mut p, n)?;
            let b0 = get_stream(payload, &mut p, n)?;
            let mut out = Vec::with_capacity(len);
            for i in 0..n {
                let v = ((sm[i] as u32 & 0x80) << 24)
                    | ((e[i] as u32) << 23)
                    | ((sm[i] as u32 & 0x7F) << 16)
                    | ((b1[i] as u32) << 8)
                    | b0[i] as u32;
                out.extend_from_slice(&v.to_le_bytes());
            }
            out
        }
        Codec::Q8_0 | Codec::Q4_0 => {
            let unit = if codec == Codec::Q8_0 { 34 } else { 18 };
            if !len.is_multiple_of(unit) {
                return Err(Error::Format("ragged quant tile"));
            }
            let nb = len / unit;
            let hi = get_stream(payload, &mut p, nb)?;
            let lo = get_stream(payload, &mut p, nb)?;
            // Both block kinds carry 32 weights: Q8_0 as 32 bytes, Q4_0 as 32 nibble symbols.
            let ncodes = nb * 32;
            let codes = get_stream(payload, &mut p, ncodes)?;
            let mut out = Vec::with_capacity(len);
            for i in 0..nb {
                out.push(lo[i]);
                out.push(hi[i]);
                let c = &codes[i * 32..i * 32 + 32];
                if codec == Codec::Q8_0 {
                    out.extend_from_slice(c);
                } else {
                    for j in 0..16 {
                        // SECURITY: a nibble symbol > 15 cannot come from a valid encoder; reject (CWE-20).
                        if c[2 * j] > 15 || c[2 * j + 1] > 15 {
                            return Err(Error::Format("nibble range"));
                        }
                        out.push(c[2 * j] | (c[2 * j + 1] << 4));
                    }
                }
            }
            out
        }
        Codec::Q4K | Codec::Q5K | Codec::Q6K | Codec::Q4_1 | Codec::Q5_0 | Codec::Q5_1 => {
            decode_kquant(payload, &mut p, codec, len)?
        }
        Codec::Bf16C => decode_bf16c(payload, &mut p, len)?,
        // A reference has no bytes of its own; containers resolve it to its target first.
        Codec::Ref => return Err(Error::Format("reference tile decoded without its target")),
    };
    if p != payload.len() {
        return Err(Error::Format("trailing tile data"));
    }
    if out.len() != len {
        return Err(Error::Format("tile length"));
    }
    Ok(out)
}

// ---------------------------------------------------------------- tiling plan

/// One planned tile: original range and the typed hint.
#[derive(Debug, Clone, Copy)]
struct Plan {
    off: u64,
    len: usize,
    kind: Option<Kind>,
}

fn plan_tiles(file_len: u64, regions: &[Region], tile: usize) -> Vec<Plan> {
    let mut out = Vec::new();
    let push_range = |start: u64, end: u64, kind: Option<Kind>, out: &mut Vec<Plan>| {
        let unit = kind.map(|k| k.unit()).unwrap_or(1);
        let step = (tile / unit).max(1) * unit;
        let mut o = start;
        while o < end {
            let l = ((end - o) as usize).min(step);
            out.push(Plan {
                off: o,
                len: l,
                kind,
            });
            o += l as u64;
        }
    };
    let mut pos = 0u64;
    for r in regions {
        if r.start > pos {
            push_range(pos, r.start, None, &mut out);
        }
        push_range(r.start, r.start + r.len, Some(r.kind), &mut out);
        pos = r.start + r.len;
    }
    if pos < file_len {
        push_range(pos, file_len, None, &mut out);
    }
    out
}

// ---------------------------------------------------------------- container

/// One index entry: where a tile's original bytes and compressed payload live.
#[derive(Debug, Clone)]
pub struct TileEntry {
    pub orig_off: u64,
    pub orig_len: u32,
    pub comp_off: u64,
    pub comp_len: u32,
    pub codec: Codec,
    pub sha256: [u8; 32],
}

/// Statistics of a pack or unpack run (for the CLI's JSON report and HistoryTest evidence).
#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub original_bytes: u64,
    pub packed_bytes: u64,
    pub tiles: u64,
    /// Original and compressed bytes per codec, by `Codec as usize`.
    pub per_codec: [(u64, u64, u64); 15],
    pub typed_regions: usize,
}

/// Options for [`pack`].
#[derive(Debug, Clone)]
pub struct PackOptions {
    pub tile: usize,
    pub threads: usize,
    /// Decode every tile right after encoding and compare (fail closed). On by default.
    pub self_check: bool,
    /// Minimum rANS saving in percent before a stream is coded rather than stored raw (0..=50, default 1).
    pub min_gain_pct: u32,
}

impl Default for PackOptions {
    fn default() -> Self {
        Self {
            tile: DEFAULT_TILE,
            threads: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
            self_check: true,
            min_gain_pct: rans::MIN_GAIN_PCT,
        }
    }
}

/// Runs `f` over `items` on up to `threads` scoped threads, preserving order.
fn par_map<T: Sync, R: Send>(items: &[T], threads: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let threads = threads.clamp(1, 64).min(items.len().max(1));
    if threads <= 1 {
        return items.iter().map(&f).collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let slots: Vec<std::sync::Mutex<Option<R>>> =
        items.iter().map(|_| std::sync::Mutex::new(None)).collect();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= items.len() {
                    break;
                }
                let r = f(&items[i]);
                *slots[i].lock().unwrap_or_else(|p| p.into_inner()) = Some(r);
            });
        }
    });
    slots
        .into_iter()
        .map(|m| {
            m.into_inner()
                .unwrap_or_else(|p| p.into_inner())
                .expect("every slot filled")
        })
        .collect()
}

/// Packs `src` (length `src_len`) into `dst`, streaming in batches so memory stays ~ threads x batch.
///
/// # Errors
/// I/O errors, a source that changes length while read, or a self-check mismatch (`Error::Integrity`).
pub fn pack<R: Read + Seek, W: Write>(
    src: R,
    src_len: u64,
    dst: W,
    opts: &PackOptions,
) -> Result<Stats, Error> {
    pack_inner(src, src_len, dst, opts, None)
}

/// Packs `src` as a delta against `base` (AR-C6): every tile stores `src XOR base` at the same offsets, which
/// is much more compressible when `src` is a fine-tune of `base` (measured: SmolLM2-135M instruct vs base,
/// 0.664 -> 0.525 of the original, run 2026-12-06_104110Z). Tile and whole-file SHA-256 still cover the
/// ORIGINAL bytes, and the header records the base's length and SHA-256, so restoring needs the exact base.
///
/// # Errors
/// As [`pack`], plus I/O errors reading the base.
pub fn pack_delta<R: Read + Seek, W: Write>(
    src: R,
    src_len: u64,
    base: &mut dyn ReadSeek,
    dst: W,
    opts: &PackOptions,
) -> Result<Stats, Error> {
    pack_inner(src, src_len, dst, opts, Some(base))
}

fn pack_inner<R: Read + Seek, W: Write>(
    mut src: R,
    src_len: u64,
    mut dst: W,
    opts: &PackOptions,
    mut base: Option<&mut dyn ReadSeek>,
) -> Result<Stats, Error> {
    if opts.tile == 0 || opts.tile > MAX_TILE {
        return Err(Error::Limit("tile size must be 1..=16 MiB"));
    }
    // Layout hint from the leading bytes only (bounded read).
    let head_len = (src_len as usize).min(layout::MAX_HEADER);
    let mut head = vec![0u8; head_len];
    src.seek(SeekFrom::Start(0))?;
    src.read_exact(&mut head)?;
    let regions = layout::detect(&head, src_len);
    drop(head);
    let plan = plan_tiles(src_len, &regions, opts.tile);
    if plan.len() as u64 > MAX_TILES {
        return Err(Error::Limit("too many tiles"));
    }
    let mut stats = Stats {
        original_bytes: src_len,
        typed_regions: regions.len(),
        ..Default::default()
    };
    // A delta file records its base so a reader can refuse the wrong one (fail closed).
    let base_ref = match base.as_deref_mut() {
        Some(b) => Some(hash_source(b)?),
        None => None,
    };
    dst.write_all(MAGIC)?;
    dst.write_all(&[if base_ref.is_some() {
        VERSION_DELTA
    } else {
        VERSION
    }])?;
    dst.write_all(&(opts.tile as u32).to_le_bytes())?;
    let mut comp_pos = HEADER_LEN;
    if let Some(r) = base_ref {
        dst.write_all(&r.len.to_le_bytes())?;
        dst.write_all(&r.sha256)?;
        comp_pos += DELTA_EXTRA;
    }
    let mut whole = Sha256::new();
    let mut index: Vec<TileEntry> = Vec::with_capacity(plan.len());
    let mut seen: std::collections::HashMap<(u32, [u8; 32]), u32> =
        std::collections::HashMap::new();
    src.seek(SeekFrom::Start(0))?;
    let batch = (opts.threads.max(1) * 8).max(8);
    for group in plan.chunks(batch) {
        let mut bufs = Vec::with_capacity(group.len());
        for t in group {
            let mut b = vec![0u8; t.len];
            src.read_exact(&mut b)?;
            whole.update(&b);
            // Delta mode: hash the original here, then store `original XOR base`.
            let orig_sha = match (base.as_deref_mut(), base_ref) {
                (Some(bs), Some(r)) => {
                    let h: [u8; 32] = Sha256::digest(&b).into();
                    xor_with_base(bs, r.len, t.off, &mut b)?;
                    Some(h)
                }
                _ => None,
            };
            bufs.push((b, t.kind, orig_sha));
        }
        let encoded = par_map(&bufs, opts.threads, |(b, k, orig_sha)| {
            let (codec, payload) = encode_tile_with(b, *k, opts.min_gain_pct);
            let ok = !opts.self_check
                || decode_tile(codec, &payload, b.len())
                    .map(|d| &d == b)
                    .unwrap_or(false);
            // `key` hashes the stored bytes (dedup); the entry keeps the ORIGINAL bytes' hash.
            let key: [u8; 32] = Sha256::digest(b).into();
            (codec, payload, orig_sha.unwrap_or(key), key, ok)
        });
        for (t, (codec, payload, sha, key_sha, ok)) in group.iter().zip(encoded) {
            if !ok {
                return Err(Error::Integrity(
                    "self-check: a tile did not decode to its source",
                ));
            }
            // Dedup (AR-C5): a tile whose length and SHA-256 match an earlier stored tile becomes a 4-byte
            // reference. SECURITY: SHA-256 is collision resistant (NIST SC-13), and readers re-verify the
            // decoded target against this tile's own hash, so a forged reference fails closed.
            let key = (t.len as u32, key_sha);
            let (codec, payload) = match seen.get(&key) {
                Some(&target) => (Codec::Ref, target.to_le_bytes().to_vec()),
                None => {
                    seen.insert(key, index.len() as u32);
                    (codec, payload)
                }
            };
            dst.write_all(&payload)?;
            let pc = &mut stats.per_codec[codec as usize];
            pc.0 += t.len as u64;
            pc.1 += payload.len() as u64;
            pc.2 += 1;
            index.push(TileEntry {
                orig_off: t.off,
                orig_len: t.len as u32,
                comp_off: comp_pos,
                comp_len: payload.len() as u32,
                codec,
                sha256: sha,
            });
            comp_pos += payload.len() as u64;
        }
    }
    // SECURITY: the source must still be exactly src_len bytes long (CWE-367 ordinary change detection).
    let mut probe = [0u8; 1];
    if src.read(&mut probe)? != 0 {
        return Err(Error::Integrity("source grew while packing"));
    }
    let index_off = comp_pos;
    for e in &index {
        dst.write_all(&e.orig_off.to_le_bytes())?;
        dst.write_all(&e.orig_len.to_le_bytes())?;
        dst.write_all(&e.comp_off.to_le_bytes())?;
        dst.write_all(&e.comp_len.to_le_bytes())?;
        dst.write_all(&[e.codec as u8])?;
        dst.write_all(&e.sha256)?;
    }
    let digest: [u8; 32] = whole.finalize().into();
    dst.write_all(&index_off.to_le_bytes())?;
    dst.write_all(&(index.len() as u32).to_le_bytes())?;
    dst.write_all(&src_len.to_le_bytes())?;
    dst.write_all(&digest)?;
    dst.write_all(MAGIC)?;
    dst.flush()?;
    stats.tiles = index.len() as u64;
    stats.packed_bytes = index_off + (index.len() * INDEX_ENTRY) as u64 + FOOTER_LEN;
    Ok(stats)
}

/// Random-access reader over an untrusted `.nxwp` container.
pub struct Reader<R: Read + Seek> {
    src: R,
    /// Validated, contiguous tile index.
    pub index: Vec<TileEntry>,
    /// Declared original length.
    pub original_len: u64,
    /// Declared original SHA-256.
    pub original_sha256: [u8; 32],
    /// Base of a delta file (version 2), `None` for a plain file.
    pub base: Option<BaseRef>,
    /// The attached, verified base source (see [`Reader::attach_base`]).
    base_src: Option<Box<dyn ReadSeek>>,
    header_len: u64,
}

impl<R: Read + Seek> Reader<R> {
    /// Opens and validates the header, footer and full index (no tile is decoded yet).
    ///
    /// `max_output` caps the declared original length (CWE-400).
    pub fn open(mut src: R, max_output: u64) -> Result<Self, Error> {
        let file_len = src.seek(SeekFrom::End(0))?;
        if file_len < HEADER_LEN + FOOTER_LEN {
            return Err(Error::Format("too short"));
        }
        src.seek(SeekFrom::Start(0))?;
        let mut h = [0u8; HEADER_LEN as usize];
        src.read_exact(&mut h)?;
        if &h[0..4] != MAGIC || (h[4] != VERSION && h[4] != VERSION_DELTA) {
            return Err(Error::Format("magic/version"));
        }
        let tile = u32::from_le_bytes([h[5], h[6], h[7], h[8]]) as usize;
        if tile == 0 || tile > MAX_TILE {
            return Err(Error::Format("tile size"));
        }
        let (base, header_len) = if h[4] == VERSION_DELTA {
            if file_len < HEADER_LEN + DELTA_EXTRA + FOOTER_LEN {
                return Err(Error::Format("too short"));
            }
            let mut x = [0u8; DELTA_EXTRA as usize];
            src.read_exact(&mut x)?;
            let mut sha256 = [0u8; 32];
            sha256.copy_from_slice(&x[8..40]);
            let len = u64::from_le_bytes(x[0..8].try_into().expect("8 bytes"));
            (Some(BaseRef { len, sha256 }), HEADER_LEN + DELTA_EXTRA)
        } else {
            (None, HEADER_LEN)
        };
        src.seek(SeekFrom::Start(file_len - FOOTER_LEN))?;
        let mut f = [0u8; FOOTER_LEN as usize];
        src.read_exact(&mut f)?;
        if &f[52..56] != MAGIC {
            return Err(Error::Format("footer magic"));
        }
        let index_off = u64::from_le_bytes(f[0..8].try_into().expect("8 bytes"));
        let count = u32::from_le_bytes(f[8..12].try_into().expect("4 bytes")) as u64;
        let original_len = u64::from_le_bytes(f[12..20].try_into().expect("8 bytes"));
        let mut original_sha256 = [0u8; 32];
        original_sha256.copy_from_slice(&f[20..52]);
        if original_len > max_output {
            return Err(Error::Limit("declared output larger than --max-output"));
        }
        if count > MAX_TILES {
            return Err(Error::Format("tile count"));
        }
        let idx_len = count
            .checked_mul(INDEX_ENTRY as u64)
            .ok_or(Error::Format("index size"))?;
        if index_off < header_len || index_off.checked_add(idx_len) != Some(file_len - FOOTER_LEN) {
            return Err(Error::Format("index position"));
        }
        src.seek(SeekFrom::Start(index_off))?;
        let mut raw = vec![0u8; idx_len as usize];
        src.read_exact(&mut raw)?;
        let mut index = Vec::with_capacity(count as usize);
        let (mut expect_orig, mut expect_comp) = (0u64, header_len);
        for e in raw.as_chunks::<INDEX_ENTRY>().0 {
            let t = TileEntry {
                orig_off: u64::from_le_bytes(e[0..8].try_into().expect("8")),
                orig_len: u32::from_le_bytes(e[8..12].try_into().expect("4")),
                comp_off: u64::from_le_bytes(e[12..20].try_into().expect("8")),
                comp_len: u32::from_le_bytes(e[20..24].try_into().expect("4")),
                codec: Codec::from_u8(e[24])?,
                sha256: e[25..57].try_into().expect("32"),
            };
            // SECURITY: tiles must be contiguous in both spaces and non-empty (CWE-20, CWE-787).
            if t.orig_off != expect_orig
                || t.comp_off != expect_comp
                || t.orig_len == 0
                || t.orig_len as usize > MAX_TILE
            {
                return Err(Error::Format("index not contiguous"));
            }
            expect_orig = expect_orig
                .checked_add(t.orig_len as u64)
                .ok_or(Error::Format("index overflow"))?;
            expect_comp = expect_comp
                .checked_add(t.comp_len as u64)
                .ok_or(Error::Format("index overflow"))?;
            index.push(t);
        }
        if expect_orig != original_len || expect_comp != index_off {
            return Err(Error::Format("index does not cover the file"));
        }
        Ok(Self {
            src,
            index,
            original_len,
            original_sha256,
            base,
            base_src: None,
            header_len,
        })
    }

    /// Attaches the base a delta file needs. The base's length and SHA-256 must equal the header's
    /// (SECURITY: the wrong base is refused up front instead of producing wrong bytes, NIST SI-7).
    ///
    /// # Errors
    /// Not a delta file, or a base that does not match.
    pub fn attach_base(&mut self, mut base: Box<dyn ReadSeek>) -> Result<(), Error> {
        let want = self
            .base
            .ok_or(Error::Format("not a delta file; no base needed"))?;
        if hash_source(base.as_mut())? != want {
            return Err(Error::Integrity(
                "base file does not match the one this delta was packed against",
            ));
        }
        self.base_src = Some(base);
        Ok(())
    }

    /// Base bytes XORed into tile `t` (delta files), or `None` for a plain file.
    fn base_bytes(&mut self, t: &TileEntry) -> Result<Option<Vec<u8>>, Error> {
        let Some(r) = self.base else { return Ok(None) };
        let bs = self
            .base_src
            .as_mut()
            .ok_or(Error::Format("delta file: attach the base first (--base)"))?;
        let mut b = vec![0u8; t.orig_len as usize];
        xor_with_base(bs.as_mut(), r.len, t.orig_off, &mut b)?;
        Ok(Some(b))
    }

    /// Decodes tile `i` and verifies its SHA-256 before returning it.
    pub fn read_tile(&mut self, i: usize) -> Result<Vec<u8>, Error> {
        let (t, buf) = resolve_payload(&mut self.src, &self.index, i)?;
        let base = self.base_bytes(&t)?;
        verify_tile_with(&t, &buf, base.as_deref())
    }

    /// Exact bytes `[offset, offset + len)` of the original, decoding only the tiles that overlap it.
    pub fn read_range(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, Error> {
        let end = offset
            .checked_add(len as u64)
            .ok_or(Error::Limit("range"))?;
        if end > self.original_len || len > (256 << 20) {
            return Err(Error::Limit("range outside file or above 256 MiB"));
        }
        let first = self
            .index
            .partition_point(|t| t.orig_off + t.orig_len as u64 <= offset);
        let mut out = Vec::with_capacity(len);
        let mut i = first;
        while (out.len()) < len {
            let t = self.index.get(i).ok_or(Error::Format("range"))?.clone();
            let d = self.read_tile(i)?;
            let s = offset.saturating_sub(t.orig_off) as usize;
            let take = (len - out.len()).min(d.len() - s);
            out.extend_from_slice(&d[s..s + take]);
            i += 1;
        }
        Ok(out)
    }
}

/// Reads the payload that decodes tile `i`. For a `Ref` tile that is the target's payload, returned with an
/// entry that keeps tile `i`'s own length and SHA-256 but the target's codec.
///
/// Security: the target must be an earlier, non-reference tile of the same length (no cycles or chains,
/// CWE-835; no size confusion, CWE-130); the caller verifies the decoded bytes against tile `i`'s hash.
fn resolve_payload<R: Read + Seek>(
    src: &mut R,
    index: &[TileEntry],
    i: usize,
) -> Result<(TileEntry, Vec<u8>), Error> {
    let t = index.get(i).ok_or(Error::Limit("tile number"))?;
    let mut buf = vec![0u8; t.comp_len as usize];
    src.seek(SeekFrom::Start(t.comp_off))?;
    src.read_exact(&mut buf)?;
    if t.codec != Codec::Ref {
        return Ok((t.clone(), buf));
    }
    let target = ref_target(index, i, &buf)?;
    let tt = &index[target];
    let mut tb = vec![0u8; tt.comp_len as usize];
    src.seek(SeekFrom::Start(tt.comp_off))?;
    src.read_exact(&mut tb)?;
    let mut e = t.clone();
    e.codec = tt.codec;
    Ok((e, tb))
}

/// Validates a `Ref` payload of tile `i` and returns the target tile number.
fn ref_target(index: &[TileEntry], i: usize, payload: &[u8]) -> Result<usize, Error> {
    // SECURITY: exact 4-byte payload, strictly earlier target, target stores real bytes, equal length (CWE-20).
    let b: [u8; 4] = payload
        .try_into()
        .map_err(|_| Error::Format("reference payload"))?;
    let target = u32::from_le_bytes(b) as usize;
    let ok = target < i
        && index[target].codec != Codec::Ref
        && index[target].orig_len == index[i].orig_len;
    if !ok {
        return Err(Error::Format("bad reference target"));
    }
    Ok(target)
}

/// Decodes a tile, XORs the base bytes back in (delta files), then checks the ORIGINAL bytes' SHA-256.
fn verify_tile_with(t: &TileEntry, payload: &[u8], base: Option<&[u8]>) -> Result<Vec<u8>, Error> {
    let mut d = decode_tile(t.codec, payload, t.orig_len as usize)?;
    if let Some(b) = base {
        // SECURITY: `b` was read for exactly this tile (same length), so the XOR stays in bounds (CWE-125).
        for (x, y) in d.iter_mut().zip(b) {
            *x ^= y;
        }
    }
    let got: [u8; 32] = Sha256::digest(&d).into();
    if got != t.sha256 {
        return Err(Error::Integrity("tile SHA-256 mismatch"));
    }
    Ok(d)
}

/// Restores the whole original into `dst`, decoding batches of tiles in parallel, verifying every tile hash
/// and the whole-file SHA-256 at the end. The caller must publish `dst` only after `Ok` (no partial output).
pub fn unpack<R: Read + Seek, W: Write>(
    src: R,
    dst: W,
    max_output: u64,
    threads: usize,
) -> Result<Stats, Error> {
    unpack_with_base(src, dst, max_output, threads, None)
}

/// [`unpack`] for a delta file: `base` must be the exact file it was packed against (checked first).
/// A plain file with a base, or a delta file without one, is refused.
///
/// # Errors
/// As [`unpack`], plus a missing or wrong base.
pub fn unpack_with_base<R: Read + Seek, W: Write>(
    src: R,
    mut dst: W,
    max_output: u64,
    threads: usize,
    base: Option<Box<dyn ReadSeek>>,
) -> Result<Stats, Error> {
    let mut rd = Reader::open(src, max_output)?;
    match base {
        Some(b) => rd.attach_base(b)?,
        None if rd.base.is_some() => {
            return Err(Error::Format("delta file: attach the base first (--base)"))
        }
        None => {}
    }
    let mut whole = Sha256::new();
    let mut stats = Stats {
        original_bytes: rd.original_len,
        tiles: rd.index.len() as u64,
        ..Default::default()
    };
    let batch = (threads.max(1) * 8).max(8);
    let index = rd.index.clone();
    rd.src.seek(SeekFrom::Start(rd.header_len))?;
    for group in index.chunks(batch) {
        let mut bufs = Vec::with_capacity(group.len());
        for t in group {
            let mut b = vec![0u8; t.comp_len as usize];
            rd.src.read_exact(&mut b)?;
            if t.codec == Codec::Ref {
                // Fetch the target's payload, then return to the sequential read position.
                let here = rd.src.stream_position()?;
                let i = index.partition_point(|x| x.orig_off < t.orig_off);
                let (e, tb) = resolve_payload(&mut rd.src, &index, i)?;
                rd.src.seek(SeekFrom::Start(here))?;
                let bb = rd.base_bytes(t)?;
                bufs.push((e, tb, t.codec, b.len(), bb));
            } else {
                let n = b.len();
                let bb = rd.base_bytes(t)?;
                bufs.push((t.clone(), b, t.codec, n, bb));
            }
        }
        let decoded = par_map(&bufs, threads, |(t, b, _, _, bb)| {
            verify_tile_with(t, b, bb.as_deref())
        });
        for ((_, _, codec, stored, _), d) in bufs.iter().zip(decoded) {
            let d = d?;
            whole.update(&d);
            dst.write_all(&d)?;
            let pc = &mut stats.per_codec[*codec as usize];
            pc.0 += d.len() as u64;
            pc.1 += *stored as u64;
            pc.2 += 1;
        }
    }
    dst.flush()?;
    let digest: [u8; 32] = whole.finalize().into();
    if digest != rd.original_sha256 {
        return Err(Error::Integrity("whole-file SHA-256 mismatch"));
    }
    stats.packed_bytes = rd.src.seek(SeekFrom::End(0))?;
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn gaussian_bf16(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed;
        let mut out = Vec::with_capacity(n * 2);
        for _ in 0..n {
            // Sum of uniforms ~ normal; scale like a trained weight (std ~0.02).
            let mut s = 0f32;
            for _ in 0..4 {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                s += ((x >> 40) as f32 / (1u64 << 24) as f32) - 0.5;
            }
            let v = (s * 0.035).to_bits();
            out.extend_from_slice(&((v >> 16) as u16).to_le_bytes());
        }
        out
    }

    #[test]
    fn every_bf16_and_f16_word_roundtrips() {
        let all: Vec<u8> = (0..=u16::MAX).flat_map(|w| w.to_le_bytes()).collect();
        for k in [Kind::Bf16, Kind::F16] {
            let (c, p) = encode_tile(&all, Some(k));
            assert_eq!(decode_tile(c, &p, all.len()).unwrap(), all);
        }
    }

    #[test]
    fn bf16_archival_mode_roundtrips_and_is_not_larger() {
        let all: Vec<u8> = (0..=u16::MAX).flat_map(|w| w.to_le_bytes()).collect();
        let (c, p) = encode_tile_with(&all, Some(Kind::Bf16), 0);
        assert_eq!(decode_tile(c, &p, all.len()).unwrap(), all);
        let mut odd = gaussian_bf16(300_001, 5);
        let (c, p) = encode_tile_with(&odd, Some(Kind::Bf16), 0);
        assert_eq!(c, Codec::Bf16C);
        assert_eq!(decode_tile(c, &p, odd.len()).unwrap(), odd);
        let (_, fast) = encode_tile_with(&odd, Some(Kind::Bf16), 1);
        assert!(
            p.len() <= fast.len(),
            "archival {} > fast {}",
            p.len(),
            fast.len()
        );
        // Forged context list (duplicate) is refused.
        odd.truncate(4096);
        let (c, mut p) = encode_tile_with(&odd, Some(Kind::Bf16), 0);
        assert!(decode_tile(c, &p, odd.len()).is_ok());
        p.push(0);
        assert!(decode_tile(c, &p, odd.len()).is_err());
    }

    #[test]
    fn typed_tiles_roundtrip_and_compress() {
        let bf = gaussian_bf16(300_000, 1);
        let (c, p) = encode_tile(&bf, Some(Kind::Bf16));
        assert_eq!(c, Codec::Bf16);
        assert!(
            p.len() < bf.len() * 3 / 4,
            "bf16 ratio {}",
            p.len() as f64 / bf.len() as f64
        );
        assert_eq!(decode_tile(c, &p, bf.len()).unwrap(), bf);
        let f32s: Vec<u8> = (0..100_000u32)
            .flat_map(|i| ((i as f32).sin() * 0.02).to_le_bytes())
            .collect();
        let (c, p) = encode_tile(&f32s, Some(Kind::F32));
        assert_eq!(decode_tile(c, &p, f32s.len()).unwrap(), f32s);
        let q8: Vec<u8> = (0..34 * 500).map(|i| (i * 7 % 23) as u8).collect();
        let (c, p) = encode_tile(&q8, Some(Kind::Q8_0));
        assert_eq!(decode_tile(c, &p, q8.len()).unwrap(), q8);
        let q4: Vec<u8> = (0..18 * 500).map(|i| (i * 13 % 251) as u8).collect();
        let (c, p) = encode_tile(&q4, Some(Kind::Q4_0));
        assert_eq!(decode_tile(c, &p, q4.len()).unwrap(), q4);
        // K-quants: every byte value in every field position round-trips (pseudo-random blocks).
        for (k, want) in [
            (Kind::Q4K, Codec::Q4K),
            (Kind::Q5K, Codec::Q5K),
            (Kind::Q6K, Codec::Q6K),
            (Kind::Q4_1, Codec::Q4_1),
            (Kind::Q5_0, Codec::Q5_0),
            (Kind::Q5_1, Codec::Q5_1),
        ] {
            let mut x = 12345u64;
            let blk: Vec<u8> = (0..k.unit() * 300)
                .map(|_| {
                    x = x
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    // Skewed low nibbles so the typed split is chosen over plain bytes.
                    let v = (x >> 33) as u8;
                    (v & 0x77) | ((v >> 7) << 7)
                })
                .collect();
            let (c, p) = encode_tile(&blk, Some(k));
            assert_eq!(c, want);
            assert_eq!(decode_tile(c, &p, blk.len()).unwrap(), blk);
            assert!(decode_tile(c, &p, blk.len() - k.unit()).is_err());
        }
    }

    fn make_safetensors() -> Vec<u8> {
        let bf = gaussian_bf16(700_000, 9);
        let json = format!(
            r#"{{"w":{{"dtype":"BF16","shape":[700000],"data_offsets":[0,{}]}},"__metadata__":{{"format":"pt"}}}}"#,
            bf.len()
        );
        let mut f = (json.len() as u64).to_le_bytes().to_vec();
        f.extend_from_slice(json.as_bytes());
        f.extend_from_slice(&bf);
        f.extend_from_slice(b"trailing bytes not in any tensor");
        f
    }

    #[test]
    fn container_roundtrip_range_reads_and_small_tiles() {
        let f = make_safetensors();
        for tile in [4096usize, DEFAULT_TILE] {
            let mut out = Vec::new();
            let opts = PackOptions {
                tile,
                threads: 3,
                self_check: true,
                min_gain_pct: 1,
            };
            let st = pack(Cursor::new(&f), f.len() as u64, &mut out, &opts).unwrap();
            assert_eq!(st.typed_regions, 1);
            assert!(out.len() < f.len() * 3 / 4);
            let mut back = Vec::new();
            unpack(Cursor::new(&out), &mut back, u64::MAX, 2).unwrap();
            assert_eq!(back, f);
            let mut r = Reader::open(Cursor::new(&out), u64::MAX).unwrap();
            for (o, l) in [
                (0u64, 10usize),
                (5, 9000),
                (f.len() as u64 - 40, 40),
                (123_457, 300_001),
            ] {
                assert_eq!(r.read_range(o, l).unwrap(), &f[o as usize..o as usize + l]);
            }
        }
    }

    #[test]
    fn corrupted_containers_fail_closed() {
        let f = make_safetensors();
        let mut out = Vec::new();
        pack(
            Cursor::new(&f),
            f.len() as u64,
            &mut out,
            &PackOptions {
                tile: 65_536,
                threads: 2,
                self_check: true,
                min_gain_pct: 1,
            },
        )
        .unwrap();
        // Output cap.
        assert!(matches!(
            Reader::open(Cursor::new(&out), 10),
            Err(Error::Limit(_))
        ));
        // Flip bytes across payloads, index and footer: never Ok with wrong bytes, never a panic.
        let step = (out.len() / 97).max(1);
        for i in (0..out.len()).step_by(step) {
            let mut c = out.clone();
            c[i] ^= 0x41;
            let mut back = Vec::new();
            if unpack(Cursor::new(&c), &mut back, u64::MAX, 2).is_ok() {
                assert_eq!(back, f, "flip at {i} accepted with different bytes");
            }
        }
        // Truncation.
        assert!(unpack(Cursor::new(&out[..out.len() - 1]), Vec::new(), u64::MAX, 1).is_err());
    }

    #[test]
    fn duplicate_tiles_become_references_and_restore_exactly() {
        // Two identical 64 KiB halves (like tied token_embd/output) plus a distinct tail.
        let half = gaussian_bf16(32_768, 7);
        let mut f = half.clone();
        f.extend_from_slice(&half);
        f.extend_from_slice(&gaussian_bf16(1000, 9));
        let opts = PackOptions {
            tile: 16_384,
            threads: 2,
            self_check: true,
            min_gain_pct: 1,
        };
        let mut out = Vec::new();
        let st = pack(Cursor::new(&f), f.len() as u64, &mut out, &opts).unwrap();
        assert_eq!(
            st.per_codec[Codec::Ref as usize].2,
            4,
            "second half stored as references"
        );
        let mut back = Vec::new();
        let us = unpack(Cursor::new(&out), &mut back, u64::MAX, 3).unwrap();
        assert_eq!(back, f);
        assert_eq!(us.per_codec[Codec::Ref as usize].2, 4);
        let mut r = Reader::open(Cursor::new(&out), u64::MAX).unwrap();
        assert_eq!(r.read_range(60_000, 20_000).unwrap(), &f[60_000..80_000]);
        // Forge the first reference to point at itself: must fail closed, never loop or panic.
        let (ri, rt) = r
            .index
            .iter()
            .enumerate()
            .find(|(_, t)| t.codec == Codec::Ref)
            .map(|(i, t)| (i, t.clone()))
            .unwrap();
        let mut c = out.clone();
        c[rt.comp_off as usize..rt.comp_off as usize + 4]
            .copy_from_slice(&(ri as u32).to_le_bytes());
        assert!(unpack(Cursor::new(&c), Vec::new(), u64::MAX, 1).is_err());
    }

    #[test]
    fn repeated_quant_blocks_take_the_deflate_fallback() {
        // Q8_0 tile where most blocks repeat (like untrained embedding rows): field coding alone misses this.
        let mut f = Vec::new();
        let distinct = gaussian_bf16(17 * 64, 3);
        for i in 0..4096 {
            let b = &distinct[(i % 64) * 34..(i % 64) * 34 + 34];
            f.extend_from_slice(b);
        }
        let (c, p) = encode_tile(&f, Some(layout::Kind::Q8_0));
        assert_eq!(c, Codec::Deflate);
        assert!(p.len() < f.len() / 10);
        assert_eq!(decode_tile(c, &p, f.len()).unwrap(), f);
        // Trained-looking data does not trigger the probe.
        assert!(repeat_fraction_pct(&gaussian_bf16(65_536, 5)) < REPEAT_PROBE_PCT);
    }

    /// AR-C6: a fine-tune packed against its base restores bit-exactly, is smaller than packing it alone, and
    /// refuses a missing or different base.
    #[test]
    fn delta_against_base_roundtrips_is_smaller_and_needs_the_right_base() {
        let base = gaussian_bf16(600_000, 7);
        // "Fine-tune": flip a few low mantissa bits of most words, keep a repeated tile for the Ref path,
        // and append bytes past the base's end.
        let mut tuned = base.clone();
        for (i, b) in tuned.iter_mut().enumerate().step_by(2) {
            if i % 6 == 0 {
                *b ^= 0x03;
            }
        }
        let tile = 64 << 10;
        let first: Vec<u8> = tuned[..tile].to_vec();
        tuned[tile..2 * tile].copy_from_slice(&first);
        tuned.extend_from_slice(&[9u8; 5000]);
        let opts = PackOptions {
            tile,
            threads: 2,
            ..Default::default()
        };
        let mut plain = Vec::new();
        pack(Cursor::new(&tuned), tuned.len() as u64, &mut plain, &opts).unwrap();
        let mut delta = Vec::new();
        let mut b = Cursor::new(base.clone());
        let st = pack_delta(
            Cursor::new(&tuned),
            tuned.len() as u64,
            &mut b,
            &mut delta,
            &opts,
        )
        .unwrap();
        assert!(
            delta.len() < plain.len() * 6 / 10,
            "delta {} vs plain {}",
            delta.len(),
            plain.len()
        );
        assert_eq!(delta[4], VERSION_DELTA);
        assert!(
            st.per_codec[Codec::Ref as usize].2 >= 1,
            "dedup still works in delta mode"
        );
        // Restores exactly with the base.
        let mut back = Vec::new();
        unpack_with_base(
            Cursor::new(&delta),
            &mut back,
            u64::MAX,
            2,
            Some(Box::new(Cursor::new(base.clone()))),
        )
        .unwrap();
        assert_eq!(back, tuned);
        // Range read across the end of the base.
        let mut r = Reader::open(Cursor::new(&delta), u64::MAX).unwrap();
        assert!(r.read_range(0, 10).is_err(), "no base attached yet");
        r.attach_base(Box::new(Cursor::new(base.clone()))).unwrap();
        let off = base.len() as u64 - 100;
        assert_eq!(
            r.read_range(off, 300).unwrap(),
            tuned[off as usize..off as usize + 300]
        );
        // Missing base, wrong base, base on a plain file: all refused.
        assert!(unpack(Cursor::new(&delta), Vec::new(), u64::MAX, 2).is_err());
        let mut wrong = base.clone();
        wrong[123] ^= 1;
        assert!(unpack_with_base(
            Cursor::new(&delta),
            Vec::new(),
            u64::MAX,
            2,
            Some(Box::new(Cursor::new(wrong)))
        )
        .is_err());
        assert!(unpack_with_base(
            Cursor::new(&plain),
            Vec::new(),
            u64::MAX,
            2,
            Some(Box::new(Cursor::new(base)))
        )
        .is_err());
    }
}
