//! File: claude-rust/core/src/gguf_head.rs
//! Purpose: header-only GGUF facts for the Discover fit badge (plan NTI-97, follow-up of NTI-31). The shell reads
//!          only the first bytes of a GGUF file on the Hub (header + tensor table, never tensor data) and derives
//!          the same numbers as `nexus-fit` on the NEXUS runtime layout: resident bytes (F32/F16/Q4_0/Q8_0 stay as
//!          stored; so do the low-bit and K-quant types of a Q2_K file on a processor with AVX2; every other type is
//!          transcoded to Q8_0 at load) and KV-cache bytes per token of context (f32,
//!          K and V of every attention layer; fused QKV minus the query width). The verdict then uses the shared
//!          `hub::fit_verdict` formula with the chosen context, so a long context can turn "fits" into "tight".
//!          This is a port of `crates/nexus-runtime/src/fit_facts.rs::gguf_facts` (the desktop is a separate
//!          workspace and does not link the runtime); the gate `tests/nti97_header_fit.rs` checks it equals the
//!          runtime's own numbers on the shelf models.
//! Inputs: untrusted bytes from the network (a prefix of a GGUF file) and the file's true size from the Hub tree.
//! Outputs: `HeaderFacts` or a display-safe error; `Parse::NeedMore(n)` when the prefix is too short.
//! Security: bounded parser over a byte slice (no seeks past the slice, CWE-125); every count and length capped
//!           before use with the same caps as `nexus_detect::gguf` (CWE-400, CWE-770); checked / saturating
//!           arithmetic (CWE-190); keys must be printable ASCII (CWE-20); duplicate keys and tensor names refused
//!           (CWE-436); text values are never shown, only the architecture name after a pattern check.
//! Dependencies: std only.

use std::collections::{BTreeMap, BTreeSet};

/// Same caps as `nexus_detect::gguf`.
const MAX_KV_COUNT: u64 = 100_000;
const MAX_TENSOR_COUNT: u64 = 10_000_000;
const MAX_KEY_LEN: u64 = 65_535;
const MAX_ARRAY_LEN: u64 = 1 << 28;
const MAX_ARRAY_DEPTH: usize = 2;
const MAX_TENSOR_NAME: u64 = 64;
const MAX_TENSOR_DIMS: u32 = 4;
/// Longest string value kept (only short scalars like the architecture name are used).
const MAX_KEPT_STRING: u64 = 256;
/// Largest header prefix the shell will fetch for one file (tokenizer arrays can be several MiB).
pub const MAX_HEADER_BYTES: u64 = 48 << 20;

/// The outcome of parsing a prefix.
#[derive(Debug, PartialEq, Eq)]
pub enum Parse<T> {
    Ok(T),
    /// The prefix ended inside the header or tensor table; fetch at least this many bytes and try again.
    NeedMore(u64),
    /// Not a readable GGUF header (message safe to show).
    Bad(String),
}

/// A metadata value: only scalar numbers and short strings are kept; arrays are skipped.
#[derive(Debug, Clone, PartialEq)]
enum Meta {
    Uint(u64),
    Int(i64),
    Str(String),
    Other,
}

/// One tensor descriptor. `shape` is outermost first (like `nexus_detect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tensor {
    pub name: String,
    pub ggml_type: u32,
    pub shape: Vec<u64>,
    pub offset: u64,
}

/// A parsed header: kept metadata and the tensor table.
#[derive(Debug)]
pub struct Header {
    meta: BTreeMap<String, Meta>,
    pub tensors: Vec<Tensor>,
    /// Bytes of the file the header and table used.
    pub header_bytes: u64,
}

impl Header {
    /// A metadata value as u64 (unsigned, or non-negative signed), like `fit_facts::meta_u64`.
    pub fn meta_u64(&self, key: &str) -> Option<u64> {
        match self.meta.get(key)? {
            Meta::Uint(v) => Some(*v),
            Meta::Int(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }

    /// A short metadata string.
    pub fn meta_str(&self, key: &str) -> Option<&str> {
        match self.meta.get(key)? {
            Meta::Str(s) => Some(s),
            _ => None,
        }
    }
}

/// A bounds-checked reader over the prefix. Running past the prefix is "need more", not an error.
struct Cur<'a> {
    b: &'a [u8],
    pos: u64,
    /// True size of the whole file; reading past it is a real error.
    file_len: u64,
}

enum Stop {
    More(u64),
    Bad(String),
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: u64) -> Result<&'a [u8], Stop> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| Stop::Bad("length overflows".into()))?;
        if end > self.file_len {
            return Err(Stop::Bad("header runs past the end of the file".into()));
        }
        if end > MAX_HEADER_BYTES {
            return Err(Stop::Bad("header is larger than NEXUS reads (48 MiB)".into()));
        }
        if end > self.b.len() as u64 {
            return Err(Stop::More(end));
        }
        let s = &self.b[self.pos as usize..end as usize];
        self.pos = end;
        Ok(s)
    }
    fn skip(&mut self, n: u64) -> Result<(), Stop> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| Stop::Bad("length overflows".into()))?;
        if end > self.file_len {
            return Err(Stop::Bad("header runs past the end of the file".into()));
        }
        if end > MAX_HEADER_BYTES {
            return Err(Stop::Bad("header is larger than NEXUS reads (48 MiB)".into()));
        }
        // Skipping does not need the bytes, but the next read must come after them.
        self.pos = end;
        Ok(())
    }
    fn u32(&mut self) -> Result<u32, Stop> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }
    fn u64(&mut self) -> Result<u64, Stop> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }
}

fn fixed_size(t: u32) -> Option<u64> {
    match t {
        0 | 1 | 7 => Some(1),
        2 | 3 => Some(2),
        4..=6 => Some(4),
        10..=12 => Some(8),
        _ => None,
    }
}

fn scalar(t: u32, b: &[u8]) -> Meta {
    match t {
        0 => Meta::Uint(u64::from(b[0])),
        1 => Meta::Int(i64::from(b[0] as i8)),
        2 => Meta::Uint(u64::from(u16::from_le_bytes([b[0], b[1]]))),
        3 => Meta::Int(i64::from(i16::from_le_bytes([b[0], b[1]]))),
        4 => Meta::Uint(u64::from(u32::from_le_bytes(b[..4].try_into().expect("4")))),
        5 => Meta::Int(i64::from(i32::from_le_bytes(b[..4].try_into().expect("4")))),
        10 => Meta::Uint(u64::from_le_bytes(b[..8].try_into().expect("8"))),
        11 => Meta::Int(i64::from_le_bytes(b[..8].try_into().expect("8"))),
        _ => Meta::Other, // f32, f64, bool: not used by the fit facts
    }
}

fn value(c: &mut Cur<'_>, t: u32, depth: usize) -> Result<Meta, Stop> {
    if let Some(sz) = fixed_size(t) {
        let b = c.take(sz)?;
        return Ok(scalar(t, b));
    }
    match t {
        8 => {
            let n = c.u64()?;
            if n <= MAX_KEPT_STRING {
                let b = c.take(n)?;
                // SECURITY: kept only when it is plain printable ASCII; anything else is skipped (CWE-116).
                return Ok(match std::str::from_utf8(b) {
                    Ok(s) if s.bytes().all(|x| (0x20..0x7f).contains(&x)) => Meta::Str(s.to_string()),
                    _ => Meta::Other,
                });
            }
            c.skip(n)?;
            Ok(Meta::Other)
        }
        9 => {
            if depth >= MAX_ARRAY_DEPTH {
                return Err(Stop::Bad("arrays nested too deeply".into()));
            }
            let et = c.u32()?;
            let n = c.u64()?;
            if n > MAX_ARRAY_LEN {
                return Err(Stop::Bad("array too long".into()));
            }
            if let Some(sz) = fixed_size(et) {
                c.skip(
                    n.checked_mul(sz)
                        .ok_or_else(|| Stop::Bad("array size overflows".into()))?,
                )?;
            } else if et == 8 {
                for _ in 0..n {
                    let l = c.u64()?;
                    c.skip(l)?;
                }
            } else if et == 9 {
                for _ in 0..n {
                    value(c, 9, depth + 1)?;
                }
            } else {
                return Err(Stop::Bad(format!("unknown array element type {et}")));
            }
            Ok(Meta::Other)
        }
        _ => Err(Stop::Bad(format!("unknown value type {t}"))),
    }
}

/// Parses the header and tensor table from `prefix` (the first bytes of a file of `file_len` bytes).
pub fn parse(prefix: &[u8], file_len: u64) -> Parse<Header> {
    match parse_inner(prefix, file_len) {
        Ok(h) => Parse::Ok(h),
        Err(Stop::More(n)) => Parse::NeedMore(n),
        Err(Stop::Bad(m)) => Parse::Bad(format!("Not a readable GGUF header: {m}.")),
    }
}

fn parse_inner(prefix: &[u8], file_len: u64) -> Result<Header, Stop> {
    let mut c = Cur {
        b: prefix,
        pos: 0,
        file_len,
    };
    if c.take(4)? != b"GGUF" {
        return Err(Stop::Bad("not a GGUF file".into()));
    }
    let version = c.u32()?;
    if !(version == 2 || version == 3) {
        return Err(Stop::Bad(format!("unsupported GGUF version {version}")));
    }
    let tensor_count = c.u64()?;
    let kv_count = c.u64()?;
    if tensor_count > MAX_TENSOR_COUNT || kv_count > MAX_KV_COUNT {
        return Err(Stop::Bad("counts over the caps".into()));
    }
    let mut meta = BTreeMap::new();
    for _ in 0..kv_count {
        let klen = c.u64()?;
        if klen == 0 || klen > MAX_KEY_LEN {
            return Err(Stop::Bad("key length out of range".into()));
        }
        let kb = c.take(klen)?;
        // SECURITY: keys are printable ASCII by the specification (CWE-20).
        if !kb.is_ascii() || kb.iter().any(|b| b.is_ascii_control()) {
            return Err(Stop::Bad("key is not printable ASCII".into()));
        }
        let key = String::from_utf8(kb.to_vec()).expect("ascii");
        let vt = c.u32()?;
        let v = value(&mut c, vt, 0)?;
        if meta.insert(key, v).is_some() {
            return Err(Stop::Bad("duplicate key".into()));
        }
    }
    let mut seen = BTreeSet::new();
    // SECURITY: no pre-allocation from the count; each descriptor costs at least 24 bytes of the capped prefix.
    let mut tensors = Vec::new();
    for _ in 0..tensor_count {
        let nlen = c.u64()?;
        if nlen == 0 || nlen > MAX_TENSOR_NAME {
            return Err(Stop::Bad("tensor name length out of range".into()));
        }
        let name =
            String::from_utf8(c.take(nlen)?.to_vec()).map_err(|_| Stop::Bad("tensor name is not UTF-8".into()))?;
        let nd = c.u32()?;
        if nd == 0 || nd > MAX_TENSOR_DIMS {
            return Err(Stop::Bad("tensor has too many dimensions".into()));
        }
        let mut dims = Vec::with_capacity(nd as usize);
        let mut elems: u64 = 1;
        for _ in 0..nd {
            let d = c.u64()?;
            elems = elems
                .checked_mul(d)
                .ok_or_else(|| Stop::Bad("tensor element count overflows".into()))?;
            dims.push(d);
        }
        let ggml_type = c.u32()?;
        let offset = c.u64()?;
        if offset > file_len {
            return Err(Stop::Bad("tensor offset past end of file".into()));
        }
        if !seen.insert(name.clone()) {
            return Err(Stop::Bad("duplicate tensor name".into()));
        }
        dims.reverse();
        tensors.push(Tensor {
            name,
            ggml_type,
            shape: dims,
            offset,
        });
    }
    Ok(Header {
        meta,
        tensors,
        header_bytes: c.pos,
    })
}

/// Bytes and elements per block of a GGML type (same table as `fit_facts::ggml_block`).
fn ggml_block(t: u32) -> Option<(u64, u64)> {
    Some(match t {
        0 => (4, 1),
        1 => (2, 1),
        2 => (18, 32),
        3 => (20, 32),
        6 => (22, 32),
        7 => (24, 32),
        8 => (34, 32),
        9 => (36, 32),
        10 => (84, 256),
        11 => (110, 256),
        12 => (144, 256),
        13 => (176, 256),
        14 => (210, 256),
        15 => (292, 256),
        16 => (66, 256),
        17 => (74, 256),
        18 => (98, 256),
        19 => (50, 256),
        20 => (18, 32),
        21 => (110, 256),
        22 => (82, 256),
        23 => (136, 256),
        24 => (1, 1),
        25 => (2, 1),
        26 => (4, 1),
        27 => (8, 1),
        28 => (8, 1),
        29 => (56, 256),
        30 => (2, 1),
        34 => (54, 256),
        35 => (66, 256),
        _ => return None,
    })
}

fn elems(t: &Tensor) -> u64 {
    t.shape
        .iter()
        .try_fold(1u64, |a, d| a.checked_mul(*d))
        .unwrap_or(u64::MAX)
}

/// The facts the fit badge needs (NEXUS runtime layout).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderFacts {
    pub arch: String,
    pub params: u64,
    pub resident_bytes: u64,
    pub kv_bytes_per_token: u64,
}

/// Facts of one GGUF file (or one shard) from its header, on the NEXUS layout. Mirrors
/// `fit_facts::gguf_facts(path, RuntimeLayout::Nexus)` line by line: next-token-prediction layers are counted in
/// the file but not resident; unknown types are sized from the gap to the next tensor offset.
pub fn facts(h: &Header) -> HeaderFacts {
    #[cfg(target_arch = "x86_64")]
    let fast_cpu = std::arch::is_x86_feature_detected!("avx2");
    #[cfg(not(target_arch = "x86_64"))]
    let fast_cpu = false;
    facts_on(h, fast_cpu)
}

/// True for the types the runtime runs from the file when a whole Q2_K file stays in place (`NativeWeights` in
/// `crates/nexus-ollama/src/native_weights.rs`): Q2_K to Q6_K, the IQ types and BF16.
fn runs_in_place(ggml_type: u32) -> bool {
    matches!(ggml_type, 10..=14 | 16..=19 | 21..=23 | 29 | 30)
}

/// True when more weights of the file are Q2_K than any other type, the runtime's rule for keeping a file in place.
fn mainly_q2_k(h: &Header) -> bool {
    let mut by_type: BTreeMap<u32, u64> = BTreeMap::new();
    for t in &h.tensors {
        let n = by_type.entry(t.ggml_type).or_default();
        // SECURITY: saturating, the header is untrusted (CWE-190).
        *n = n.saturating_add(elems(t));
    }
    let q2 = by_type.remove(&10).unwrap_or(0);
    q2 > 0 && by_type.values().all(|n| *n < q2)
}

/// [`facts`] with the processor as an input: `fast_cpu` is true when it has AVX2.
fn facts_on(h: &Header, fast_cpu: bool) -> HeaderFacts {
    let in_place = fast_cpu && mainly_q2_k(h);
    let arch = h.meta_str("general.architecture").unwrap_or("unknown").to_string();
    let blocks = h.meta_u64(&format!("{arch}.block_count")).unwrap_or(0);
    let nextn = h.meta_u64(&format!("{arch}.nextn_predict_layers")).unwrap_or(0);
    let first_nextn = blocks.checked_sub(nextn).filter(|_| nextn > 0);
    let is_nextn = |name: &str| -> bool {
        let Some(first) = first_nextn else { return false };
        name.strip_prefix("blk.")
            .and_then(|r| r.split('.').next())
            .and_then(|n| n.parse::<u64>().ok())
            .is_some_and(|n| n >= first)
    };
    // KV cache is f32 on the NEXUS engine.
    let kv_elem: u64 = 4;
    let heads = h.meta_u64(&format!("{arch}.attention.head_count"));
    let embd = h.meta_u64(&format!("{arch}.embedding_length"));
    let head_dim = h
        .meta_u64(&format!("{arch}.attention.key_length"))
        .or(match (embd, heads) {
            (Some(e), Some(n)) if n > 0 => Some(e / n),
            _ => None,
        });
    let q_width = heads.zip(head_dim).and_then(|(n, d)| n.checked_mul(d));
    let mut by_off: Vec<&Tensor> = h.tensors.iter().collect();
    by_off.sort_by_key(|t| t.offset);
    let (mut params, mut res_b, mut kv_b) = (0u64, 0u64, 0u64);
    for (i, t) in by_off.iter().enumerate() {
        let stored = ggml_block(t.ggml_type)
            .map(|(bb, be)| elems(t).div_ceil(be).saturating_mul(bb))
            .unwrap_or_else(|| {
                by_off
                    .get(i + 1)
                    .map(|n| n.offset)
                    .unwrap_or(t.offset)
                    .saturating_sub(t.offset)
            });
        let res = match t.ggml_type {
            0 | 1 | 2 | 8 => stored,
            t if in_place && runs_in_place(t) => stored,
            _ => elems(t).div_ceil(32).saturating_mul(34),
        };
        params = params.saturating_add(elems(t));
        if is_nextn(&t.name) {
            continue;
        }
        res_b = res_b.saturating_add(res);
        if t.name.ends_with("attn_k.weight") || t.name.ends_with("attn_v.weight") {
            let out = t.shape.first().copied().unwrap_or(0);
            kv_b = kv_b.saturating_add(out.saturating_mul(kv_elem));
        } else if t.name.ends_with("attn_qkv.weight") {
            let out = t.shape.first().copied().unwrap_or(0);
            let q = q_width.unwrap_or(out);
            kv_b = kv_b.saturating_add(out.saturating_sub(q).saturating_mul(kv_elem));
        }
    }
    HeaderFacts {
        arch,
        params,
        resident_bytes: res_b,
        kv_bytes_per_token: kv_b,
    }
}

/// Sums the facts of the shards of a split set (each shard's table lists its own tensors). The architecture is
/// the first shard's.
pub fn sum_facts(parts: &[HeaderFacts]) -> Option<HeaderFacts> {
    let first = parts.first()?;
    Some(parts.iter().skip(1).fold(first.clone(), |a, p| HeaderFacts {
        arch: a.arch,
        params: a.params.saturating_add(p.params),
        resident_bytes: a.resident_bytes.saturating_add(p.resident_bytes),
        kv_bytes_per_token: a.kv_bytes_per_token.saturating_add(p.kv_bytes_per_token),
    }))
}

/// First bytes asked for before the header says how much it needs.
const FIRST_READ: u64 = 1 << 20;

/// Reads only the header and tensor table of the GGUF file at `url` (a Hub resolve address) through the checked
/// transport and returns its facts and the bytes read. The stream is dropped as soon as the table is complete, so
/// tensor data is never downloaded.
///
/// # Errors
/// A display-safe message: transfer failure, not a GGUF file, or a header over [`MAX_HEADER_BYTES`].
///
/// # Security
/// The transport refuses non-Hub hosts and redirects (CWE-918); reading stops at the parser's need or the cap
/// (CWE-400).
pub async fn fetch_facts(
    source: &dyn crate::hub_downloads::RangeSource,
    url: String,
    file_len: u64,
) -> Result<(HeaderFacts, u64), String> {
    let mut opened = source.open(url, 0).await.map_err(|e| match e {
        crate::hub_downloads::DlError::Transfer(m) => m,
        crate::hub_downloads::DlError::Timeout => "The Hub did not answer in time.".into(),
    })?;
    if opened.status != 200 && opened.range_start.unwrap_or(1) != 0 {
        return Err("The Hub did not send the start of the file.".into());
    }
    let mut buf: Vec<u8> = Vec::new();
    let mut need = FIRST_READ.min(file_len);
    loop {
        while (buf.len() as u64) < need {
            match opened.body.next().await {
                Ok(Some(c)) => buf.extend_from_slice(&c),
                Ok(None) => break,
                Err(crate::hub_downloads::DlError::Timeout) => return Err("The Hub stopped sending.".into()),
                Err(crate::hub_downloads::DlError::Transfer(m)) => return Err(m),
            }
        }
        // SECURITY: never keep more than the cap in memory even if a chunk overshoots (CWE-400).
        buf.truncate(MAX_HEADER_BYTES as usize);
        match parse(&buf, file_len) {
            Parse::Ok(h) => return Ok((facts(&h), h.header_bytes)),
            Parse::Bad(m) => return Err(m),
            Parse::NeedMore(n) => {
                if (buf.len() as u64) >= n || n > MAX_HEADER_BYTES {
                    // The body ended early (the file is shorter than the Hub said) or the header is too large.
                    return Err("The file ended inside its header.".into());
                }
                // Grow in doubling steps so a large vocabulary costs few parse passes.
                need = n.max(need.saturating_mul(2)).min(MAX_HEADER_BYTES).min(file_len);
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a small GGUF v3 file: metadata (u32 / string values) and tensors (name, ggml dims innermost first,
    /// type). Offsets are consecutive from 0.
    pub(crate) fn build(meta: &[(&str, Result<u32, &str>)], tensors: &[(&str, Vec<u64>, u32)]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"GGUF");
        b.extend_from_slice(&3u32.to_le_bytes());
        b.extend_from_slice(&(tensors.len() as u64).to_le_bytes());
        b.extend_from_slice(&(meta.len() as u64 + 1).to_le_bytes());
        for (k, v) in meta {
            b.extend_from_slice(&(k.len() as u64).to_le_bytes());
            b.extend_from_slice(k.as_bytes());
            match v {
                Ok(n) => {
                    b.extend_from_slice(&4u32.to_le_bytes());
                    b.extend_from_slice(&n.to_le_bytes());
                }
                Err(s) => {
                    b.extend_from_slice(&8u32.to_le_bytes());
                    b.extend_from_slice(&(s.len() as u64).to_le_bytes());
                    b.extend_from_slice(s.as_bytes());
                }
            }
        }
        // A big string array (like a tokenizer vocabulary) that must be skipped.
        let k = "tokenizer.ggml.tokens";
        b.extend_from_slice(&(k.len() as u64).to_le_bytes());
        b.extend_from_slice(k.as_bytes());
        b.extend_from_slice(&9u32.to_le_bytes());
        b.extend_from_slice(&8u32.to_le_bytes());
        b.extend_from_slice(&3000u64.to_le_bytes());
        for i in 0..3000u32 {
            let s = format!("tok{i}");
            b.extend_from_slice(&(s.len() as u64).to_le_bytes());
            b.extend_from_slice(s.as_bytes());
        }
        let mut off = 0u64;
        for (name, dims, ty) in tensors {
            b.extend_from_slice(&(name.len() as u64).to_le_bytes());
            b.extend_from_slice(name.as_bytes());
            b.extend_from_slice(&(dims.len() as u32).to_le_bytes());
            for d in dims {
                b.extend_from_slice(&d.to_le_bytes());
            }
            b.extend_from_slice(&ty.to_le_bytes());
            b.extend_from_slice(&off.to_le_bytes());
            off += 1024;
        }
        b
    }

    fn tiny() -> Vec<u8> {
        build(
            &[
                ("general.architecture", Err("llama")),
                ("llama.block_count", Ok(2)),
                ("llama.attention.head_count", Ok(8)),
                ("llama.embedding_length", Ok(512)),
            ],
            &[
                ("token_embd.weight", vec![512, 1000], 8),   // Q8_0, zero-copy
                ("blk.0.attn_k.weight", vec![512, 128], 12), // Q4_K -> Q8_0
                ("blk.0.attn_v.weight", vec![512, 128], 12),
                ("blk.1.attn_qkv.weight", vec![512, 768], 1), // F16 fused: q 512 + kv 256
                ("output_norm.weight", vec![512], 0),
            ],
        )
    }

    /// A Q2_K file runs from the file on a processor with AVX2, so it needs its stored size, not the Q8_0 size.
    #[test]
    fn a_q2_k_file_counts_as_stored_where_the_runtime_keeps_it() {
        let file = |main: u32| {
            build(
                &[("general.architecture", Err("llama")), ("llama.block_count", Ok(1))],
                &[("token_embd.weight", vec![256, 4], 12), ("blk.0.ffn_up.weight", vec![256, 8], main), ("output_norm.weight", vec![256], 0)],
            )
        };
        let resident = |b: &[u8], fast: bool| {
            let Parse::Ok(h) = parse(b, 1 << 30) else { panic!("parses") };
            facts_on(&h, fast).resident_bytes
        };
        let q8 = |elems: u64| elems.div_ceil(32) * 34;
        // Slow processor, and a file of another main type: everything becomes Q8_0.
        assert_eq!(resident(&file(10), false), q8(1024) + q8(2048) + 1024);
        assert_eq!(resident(&file(12), true), q8(1024) + q8(2048) + 1024);
        // Q2_K with AVX2: smaller than the Q8_0 copy.
        assert!(resident(&file(10), true) < resident(&file(10), false));
    }

    #[test]
    fn parses_and_derives_facts_like_the_runtime() {
        let b = tiny();
        let Parse::Ok(h) = parse(&b, 1 << 30) else {
            panic!("parse")
        };
        let f = facts(&h);
        assert_eq!(f.arch, "llama");
        // KV: 128 + 128 (layer 0) + (768 - 8*64) (layer 1) = 512 values * 4 bytes.
        assert_eq!(f.kv_bytes_per_token, 512 * 4);
        let q8 = |n: u64| n.div_ceil(32) * 34;
        let want = q8(512 * 1000) + 2 * q8(512 * 128) + 512 * 768 * 2 + 512 * 4;
        assert_eq!(f.resident_bytes, want);
        assert_eq!(f.params, 512 * 1000 + 2 * 512 * 128 + 512 * 768 + 512);
    }

    #[test]
    fn short_prefix_asks_for_more_and_every_cut_is_safe() {
        let b = tiny();
        for cut in [0, 3, 10, 30, 200, b.len() / 2, b.len() - 1] {
            match parse(&b[..cut], 1 << 30) {
                Parse::NeedMore(n) => assert!(n > cut as u64 && n <= b.len() as u64, "cut {cut} -> {n}"),
                other => panic!("cut {cut}: {other:?}"),
            }
        }
    }

    #[test]
    fn hostile_headers_are_refused() {
        let mut b = tiny();
        b[0] = b'X';
        assert!(matches!(parse(&b, 1 << 30), Parse::Bad(_)));
        let mut b = tiny();
        b[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert!(matches!(parse(&b, 1 << 30), Parse::Bad(_)), "v1");
        let mut b = tiny();
        b[16..24].copy_from_slice(&(MAX_KV_COUNT + 1).to_le_bytes());
        assert!(matches!(parse(&b, 1 << 30), Parse::Bad(_)), "kv cap");
        // A file shorter than its own header.
        let b = tiny();
        assert!(matches!(parse(&b, 100), Parse::Bad(_)), "past end of file");
        // A string length that overflows.
        let mut b = Vec::new();
        b.extend_from_slice(b"GGUF");
        b.extend_from_slice(&3u32.to_le_bytes());
        b.extend_from_slice(&0u64.to_le_bytes());
        b.extend_from_slice(&1u64.to_le_bytes());
        b.extend_from_slice(&1u64.to_le_bytes());
        b.push(b'k');
        b.extend_from_slice(&8u32.to_le_bytes());
        b.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(parse(&b, u64::MAX), Parse::Bad(_)));
        // A duplicate key.
        let b = build(&[("a", Ok(1)), ("a", Ok(2))], &[]);
        assert!(matches!(parse(&b, 1 << 30), Parse::Bad(_)));
        // A header bigger than NEXUS reads.
        let mut b = Vec::new();
        b.extend_from_slice(b"GGUF");
        b.extend_from_slice(&3u32.to_le_bytes());
        b.extend_from_slice(&0u64.to_le_bytes());
        b.extend_from_slice(&1u64.to_le_bytes());
        b.extend_from_slice(&1u64.to_le_bytes());
        b.push(b'k');
        b.extend_from_slice(&8u32.to_le_bytes());
        b.extend_from_slice(&(MAX_HEADER_BYTES + 1).to_le_bytes());
        assert!(matches!(parse(&b, u64::MAX), Parse::Bad(_)));
    }

    #[test]
    fn nextn_layers_are_not_resident_and_shards_sum() {
        let b = build(
            &[
                ("general.architecture", Err("qwen35")),
                ("qwen35.block_count", Ok(2)),
                ("qwen35.nextn_predict_layers", Ok(1)),
            ],
            &[
                ("blk.0.attn_k.weight", vec![64, 32], 0),
                ("blk.1.attn_k.weight", vec![64, 32], 0),
            ],
        );
        let Parse::Ok(h) = parse(&b, 1 << 30) else { panic!() };
        let f = facts(&h);
        assert_eq!(f.kv_bytes_per_token, 32 * 4, "layer 1 is a nextn layer");
        assert_eq!(f.resident_bytes, 64 * 32 * 4);
        assert_eq!(f.params, 2 * 64 * 32);
        let s = sum_facts(&[f.clone(), f.clone()]).unwrap();
        assert_eq!(s.resident_bytes, 2 * f.resident_bytes);
        assert_eq!(sum_facts(&[]), None);
    }
}
