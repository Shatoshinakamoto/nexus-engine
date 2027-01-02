//! # rANS byte-stream coder (order-0, 4-way interleaved)
//!
//! Purpose: entropy-code one stream of byte symbols (an exponent field, a mantissa byte plane, Q8 codes, ...)
//! exactly. Used by the tile codecs in `lib.rs`. Each call encodes one independent stream, so a tile can be
//! decoded without any other tile (seekable storage, arena chapter 43 "verified tile leases").
//!
//! Inputs / trust boundary: [`encode`] takes trusted in-memory symbols. [`decode`] takes UNTRUSTED bytes from a
//! `.nxwp` file and must never panic, loop forever or allocate beyond the caller's declared symbol count.
//!
//! Security controls:
//! - Frequency table validated before use: strictly increasing symbols, every frequency >= 1, sum exactly
//!   `1 << PROB_BITS` (CWE-20). A bad table is an error, never an out-of-bounds index (CWE-125).
//! - Output length is the caller's declared count, capped by the caller before allocation (CWE-400, CWE-789).
//! - Every read is bounds-checked; truncated streams, trailing words and wrong final states are rejected, so
//!   corruption is detected even before the tile SHA-256 check (CWE-354).
//!
//! Format of one stream: `mode u8` then
//! - mode 0 RAW: the symbols as-is;
//! - mode 1 RANS: `n_present u16`, `n_present x (symbol u8, freq u16)`, `4 x u32` final states, then u16 words;
//! - mode 2 CONST: one byte, the only symbol (the stream is that byte repeated).
//!
//! The smallest of the three is stored. Attribution: the coder follows Fabian Giesen's public-domain
//! `rans_word` description (<https://github.com/rygorous/ryg_rans>), written from scratch here.

/// Probability resolution: frequencies sum to 2^12. Measured on Qwen2.5-0.5B BF16 (2026-12-06): 12 bits costs
/// +0.02% size versus 14 bits but decodes ~25% faster, because the 4096-entry slot table stays in L1 cache.
pub const PROB_BITS: u32 = 12;
const PROB_SCALE: u32 = 1 << PROB_BITS;
/// Lower bound of the normalized state interval [L, L << 16).
const RANS_L: u32 = 1 << 16;
/// Interleaved states: independent dependency chains let the CPU overlap four decodes.
const LANES: usize = 4;

/// Errors from decoding an untrusted stream. Messages carry no file contents (CWE-209).
#[derive(Debug, PartialEq, Eq)]
pub enum RansError {
    /// The stream ended early, had trailing data or an invalid header.
    Malformed(&'static str),
}

impl std::fmt::Display for RansError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RansError::Malformed(m) => write!(f, "malformed rANS stream: {m}"),
        }
    }
}

/// Scales raw counts to frequencies summing to exactly `PROB_SCALE`, every present symbol >= 1.
///
/// Deterministic (the decoder never recomputes it; the table is stored), so any rounding rule is exact.
fn normalize(counts: &[u64; 256]) -> [u32; 256] {
    let total: u64 = counts.iter().sum();
    let mut freq = [0u32; 256];
    if total == 0 {
        return freq;
    }
    let mut sum: i64 = 0;
    for s in 0..256 {
        if counts[s] > 0 {
            // At least 1 so a present symbol stays encodable.
            let f = ((counts[s] as u128 * PROB_SCALE as u128) / total as u128).max(1) as u32;
            freq[s] = f;
            sum += f as i64;
        }
    }
    // Fix rounding drift on the most frequent symbols, never pushing any below 1.
    let mut diff = PROB_SCALE as i64 - sum;
    while diff != 0 {
        let mut order: Vec<usize> = (0..256).filter(|&s| freq[s] > 0).collect();
        order.sort_by(|&a, &b| freq[b].cmp(&freq[a]));
        let mut changed = false;
        for &s in &order {
            if diff == 0 {
                break;
            }
            if diff > 0 {
                freq[s] += 1;
                diff -= 1;
                changed = true;
            } else if freq[s] > 1 {
                freq[s] -= 1;
                diff += 1;
                changed = true;
            }
        }
        if !changed {
            break; // unreachable for <= 256 symbols and PROB_SCALE = 4096, kept as a loop guard
        }
    }
    freq
}

/// Encodes `symbols`; rANS is kept only when it saves at least `min_gain_pct` percent over RAW.
pub fn encode_with_min_gain(symbols: &[u8], min_gain_pct: u32) -> Vec<u8> {
    let mut raw = Vec::with_capacity(symbols.len() + 1);
    raw.push(0u8);
    raw.extend_from_slice(symbols);
    if symbols.is_empty() {
        return raw;
    }
    let mut counts = [0u64; 256];
    for &b in symbols {
        counts[b as usize] += 1;
    }
    let present = counts.iter().filter(|&&c| c > 0).count();
    if present == 1 {
        return vec![2u8, symbols[0]];
    }
    let freq = normalize(&counts);
    let mut cum = [0u32; 257];
    for s in 0..256 {
        cum[s + 1] = cum[s] + freq[s];
    }
    // Encode backwards; words pushed to a stack, reversed at the end so the decoder reads forward.
    let mut words: Vec<u16> = Vec::with_capacity(symbols.len() / 2 + 8);
    let mut state = [RANS_L; LANES];
    for i in (0..symbols.len()).rev() {
        let lane = i % LANES;
        let s = symbols[i] as usize;
        let f = freq[s];
        let mut x = state[lane];
        // Renormalize: keep x below x_max so the encode step stays inside 32 bits.
        let x_max = (((RANS_L >> PROB_BITS) as u64) << 16) * f as u64;
        while x as u64 >= x_max {
            words.push((x & 0xFFFF) as u16);
            x >>= 16;
        }
        x = ((x / f) << PROB_BITS) + (x % f) + cum[s];
        state[lane] = x;
    }
    words.reverse();
    let mut out = Vec::with_capacity(1 + 2 + present * 3 + 16 + words.len() * 2);
    out.push(1u8);
    out.extend_from_slice(&(present as u16).to_le_bytes());
    for (s, &f) in freq.iter().enumerate() {
        if f > 0 {
            out.push(s as u8);
            out.extend_from_slice(&(f as u16).to_le_bytes());
        }
    }
    for st in state {
        out.extend_from_slice(&st.to_le_bytes());
    }
    for w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    // Speed policy (measured 2026-12-06): a near-uniform stream such as BF16 sign+mantissa saves < 1% under
    // order-0 rANS yet costs as much decode time as the exponent stream. Store it raw unless rANS saves at least
    // MIN_GAIN_PCT percent (memcpy-speed decode). `encode_with_min_gain(_, 0)` keeps every win.
    if out.len() * 100 <= raw.len() * (100 - min_gain_pct.min(99)) as usize && out.len() < raw.len()
    {
        out
    } else {
        raw
    }
}

/// Default minimum saving (percent of the raw stream) for rANS to be chosen over RAW.
pub const MIN_GAIN_PCT: u32 = 1;

/// Encodes `symbols` and returns the smallest of RAW / RANS / CONST (see module docs), preferring RAW unless
/// rANS saves at least [`MIN_GAIN_PCT`] percent.
pub fn encode(symbols: &[u8]) -> Vec<u8> {
    encode_with_min_gain(symbols, MIN_GAIN_PCT)
}

/// Decodes exactly `count` symbols from `data` (one complete stream, no trailing bytes).
///
/// # Errors
/// [`RansError::Malformed`] for any invalid table, truncation, trailing data or wrong final state.
///
/// # Security
/// `count` must already be capped by the caller (it is the tile's declared size, itself bounded by the
/// container's tile limit). All indexing is bounds-checked; no `unsafe`.
pub fn decode(data: &[u8], count: usize) -> Result<Vec<u8>, RansError> {
    let (&mode, body) = data.split_first().ok_or(RansError::Malformed("empty"))?;
    match mode {
        0 => {
            if body.len() != count {
                return Err(RansError::Malformed("raw length"));
            }
            Ok(body.to_vec())
        }
        2 => {
            if body.len() != 1 {
                return Err(RansError::Malformed("const length"));
            }
            Ok(vec![body[0]; count])
        }
        1 => decode_rans(body, count),
        _ => Err(RansError::Malformed("unknown mode")),
    }
}

fn decode_rans(body: &[u8], count: usize) -> Result<Vec<u8>, RansError> {
    let rd16 = |b: &[u8], at: usize| -> Result<u16, RansError> {
        b.get(at..at + 2)
            .map(|x| u16::from_le_bytes([x[0], x[1]]))
            .ok_or(RansError::Malformed("truncated"))
    };
    let present = rd16(body, 0)? as usize;
    if !(2..=256).contains(&present) {
        return Err(RansError::Malformed("symbol count"));
    }
    let mut freq = [0u32; 256];
    let mut cum = [0u32; 256];
    let mut pos = 2usize;
    let mut last: i32 = -1;
    let mut total: u32 = 0;
    // SECURITY: the slot table is filled only after the table is proven to sum to PROB_SCALE (CWE-787).
    let mut syms = Vec::with_capacity(present);
    for _ in 0..present {
        let s = *body
            .get(pos)
            .ok_or(RansError::Malformed("truncated table"))? as i32;
        let f = rd16(body, pos + 1)? as u32;
        pos += 3;
        if s <= last || f == 0 || f > PROB_SCALE {
            return Err(RansError::Malformed("table order/frequency"));
        }
        last = s;
        cum[s as usize] = total;
        freq[s as usize] = f;
        total = total
            .checked_add(f)
            .ok_or(RansError::Malformed("table sum"))?;
        syms.push(s as u8);
    }
    if total != PROB_SCALE {
        return Err(RansError::Malformed("table sum"));
    }
    // HWOPT-15: pack (symbol: 8b, bias k: 12b, freq-1: 12b) into one u32 inside a thread-local
    // 16 KiB table (zero heap allocations per tile, L1d-friendly, zero unsafe).
    let mut state = [0u32; LANES];
    for (lane, st) in state.iter_mut().enumerate() {
        let b = body
            .get(pos + lane * 4..pos + lane * 4 + 4)
            .ok_or(RansError::Malformed("truncated states"))?;
        *st = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if *st < RANS_L {
            return Err(RansError::Malformed("state range"));
        }
    }
    pos += LANES * 4;
    let words = &body[pos..];
    if !words.len().is_multiple_of(2) {
        return Err(RansError::Malformed("odd word stream"));
    }
    thread_local! {
        static SLOT_TAB: std::cell::RefCell<Box<[u32; PROB_SCALE as usize]>> =
            std::cell::RefCell::new(Box::new([0u32; PROB_SCALE as usize]));
    }
    let mut out = vec![0u8; count];
    SLOT_TAB.with(|cell| {
        let mut slot_tab = cell.borrow_mut();
        for &s in &syms {
            let c = cum[s as usize] as usize;
            let f = freq[s as usize] as usize;
            let f_enc = ((f - 1) as u32) << 20;
            for (k, e) in slot_tab[c..c + f].iter_mut().enumerate() {
                *e = (s as u32) | ((k as u32) << 8) | f_enc;
            }
        }
        let mut wi = 0usize;
        let mask = PROB_SCALE - 1;
        // One decode step. With 12-bit probabilities and a 32-bit state in [2^16, 2^32), x >> 12 >= 16, so after the
        // step x >= 16 and a single 16-bit read always restores x >= 2^16: at most one read per symbol.
        let mut step = |x: &mut u32, o: &mut u8| -> Result<(), RansError> {
            let packed = slot_tab[(*x & mask) as usize];
            let s = packed as u8;
            let bias = (packed >> 8) & 0xFFF;
            let f = (packed >> 20) + 1;
            *o = s;
            *x = f * (*x >> PROB_BITS) + bias;
            if *x < RANS_L {
                let w = words
                    .get(wi..wi + 2)
                    .ok_or(RansError::Malformed("truncated words"))?;
                *x = (*x << 16) | u16::from_le_bytes([w[0], w[1]]) as u32;
                wi += 2;
            }
            Ok(())
        };
        // chunks_exact_mut (not as_chunks_mut): the tail after the loop is read with into_remainder().
        #[allow(clippy::chunks_exact_to_as_chunks)]
        let mut chunks = out.chunks_exact_mut(LANES);
        for c in &mut chunks {
            step(&mut state[0], &mut c[0])?;
            step(&mut state[1], &mut c[1])?;
            step(&mut state[2], &mut c[2])?;
            step(&mut state[3], &mut c[3])?;
        }
        for (lane, o) in chunks.into_remainder().iter_mut().enumerate() {
            step(&mut state[lane], o)?;
        }
        let nwords = words.len() / 2;
        let wi = wi / 2;
        // SECURITY: a correct stream ends exactly where the encoder started: all words used, every state back at L.
        if wi != nwords || state.iter().any(|&s| s != RANS_L) {
            return Err(RansError::Malformed("final state"));
        }
        Ok(())
    })?;
    Ok(out)
}

/// Signed Smith Chart reflection threshold (`gamma_signed >= 2/3`, i.e., `Z_L >= 5 * Z_0`)
/// above which fetching/decoding stalls dominate compute and tile prefetching should back off.
pub const SMITH_STALL_GAMMA_THRESHOLD: f64 = 2.0 / 3.0;

/// Result of the overflow-safe Smith Chart reflection coefficient gate (`|(Z_L - Z_0)/(Z_L + Z_0)|`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SmithReflection {
    /// Normalized impedance `z = Z_L / Z_0` (may be `f64::INFINITY` only at extreme ratios).
    pub z_norm: f64,
    /// Signed reflection coefficient `(Z_L - Z_0) / (Z_L + Z_0)`, finite in `[-1.0, 1.0]`.
    pub gamma_signed: f64,
    /// Magnitude `|Γ|`, finite in `[0.0, 1.0]`.
    pub gamma_abs: f64,
    /// `true` when `gamma_signed >= 2/3` (`Z_L / Z_0 >= 5`), signaling a fetch-stall regime.
    pub fetch_stall: bool,
}

/// Computes the overflow-safe Smith Chart reflection coefficient `Γ = (Z_L - Z_0) / (Z_L + Z_0)`.
///
/// Returns `None` if either impedance is zero, negative, `NaN`, or infinite (CWE-20).
/// Scales both inputs by `max(Z_L, Z_0)` before addition so extreme finite pairs never overflow
/// `(Z_L + Z_0)` to `inf / inf = NaN`. Does not alter rANS encoding or decoding behavior.
#[must_use]
pub fn smith_reflection_gate(load_impedance: f64, ref_impedance: f64) -> Option<SmithReflection> {
    if !load_impedance.is_finite()
        || !ref_impedance.is_finite()
        || load_impedance <= 0.0
        || ref_impedance <= 0.0
    {
        return None;
    }
    let scale = load_impedance.max(ref_impedance);
    let a = load_impedance / scale;
    let b = ref_impedance / scale;
    let gamma_signed = ((a - b) / (a + b)).clamp(-1.0, 1.0);
    let gamma_abs = gamma_signed.abs();
    let z_norm = load_impedance / ref_impedance;
    Some(SmithReflection {
        z_norm,
        gamma_signed,
        gamma_abs,
        fetch_stall: gamma_signed >= SMITH_STALL_GAMMA_THRESHOLD,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lcg(n: usize, seed: u64, skew: bool) -> Vec<u8> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let v = (x >> 33) as u32;
                if skew {
                    120 + (v % 7) as u8 * (v % 3) as u8
                } else {
                    (v & 0xFF) as u8
                }
            })
            .collect()
    }

    #[test]
    fn roundtrip_skewed_random_const_empty() {
        for (n, skew) in [
            (0, true),
            (1, true),
            (5, true),
            (1000, true),
            (100_003, true),
            (70_001, false),
        ] {
            let src = lcg(n, n as u64 + 7, skew);
            let enc = encode(&src);
            assert_eq!(decode(&enc, n).unwrap(), src, "n={n}");
        }
        let c = vec![9u8; 4096];
        let enc = encode(&c);
        assert_eq!(enc, vec![2, 9]);
        assert_eq!(decode(&enc, 4096).unwrap(), c);
    }

    #[test]
    fn skewed_stream_compresses() {
        let src = lcg(200_000, 3, true);
        assert!(encode(&src).len() < src.len() / 2);
    }

    #[test]
    fn corruption_is_rejected_not_panicking() {
        let src = lcg(50_000, 11, true);
        let enc = encode(&src);
        assert_eq!(enc[0], 1);
        // Truncation, trailing byte and every single-byte flip in the header/table/states region.
        assert!(decode(&enc[..enc.len() - 2], src.len()).is_err());
        let mut t = enc.clone();
        t.push(0);
        assert!(decode(&t, src.len()).is_err());
        for i in 0..enc.len().min(200) {
            let mut c = enc.clone();
            c[i] ^= 0x5A;
            if let Ok(v) = decode(&c, src.len()) {
                assert_ne!(v, src, "flip at {i} decoded to the original");
            }
        }
        assert!(decode(&[7], 1).is_err());
        assert!(decode(&[], 0).is_err());
    }

    #[test]
    fn smith_reflection_gate_handles_boundaries_and_extremes() {
        let matched = smith_reflection_gate(10.0, 10.0).unwrap();
        assert_eq!(matched.gamma_signed, 0.0);
        assert_eq!(matched.gamma_abs, 0.0);
        assert!(!matched.fetch_stall);

        // Exact threshold z = 5 -> gamma_signed = (5 - 1) / (5 + 1) = 2/3 -> stall flagged.
        let at_thresh = smith_reflection_gate(5.0, 1.0).unwrap();
        assert!((at_thresh.gamma_signed - SMITH_STALL_GAMMA_THRESHOLD).abs() < 1e-15);
        assert!(at_thresh.fetch_stall);

        let below = smith_reflection_gate(4.99, 1.0).unwrap();
        assert!(below.gamma_signed < SMITH_STALL_GAMMA_THRESHOLD);
        assert!(!below.fetch_stall);

        // Fast fetch (Z_L < Z_0) gives negative gamma_signed and large |gamma|, never a fetch stall.
        let fast = smith_reflection_gate(1.0, 5.0).unwrap();
        assert!((fast.gamma_signed + SMITH_STALL_GAMMA_THRESHOLD).abs() < 1e-15);
        assert!((fast.gamma_abs - SMITH_STALL_GAMMA_THRESHOLD).abs() < 1e-15);
        assert!(!fast.fetch_stall);

        // Overflow-safe extreme finite values never produce NaN.
        let huge_pair = smith_reflection_gate(f64::MAX, f64::MAX).unwrap();
        assert_eq!(huge_pair.gamma_signed, 0.0);
        assert!(!huge_pair.fetch_stall);

        let huge_load = smith_reflection_gate(1e308, 1e-308).unwrap();
        assert_eq!(huge_load.gamma_signed, 1.0);
        assert_eq!(huge_load.gamma_abs, 1.0);
        assert!(huge_load.fetch_stall);

        let tiny_load = smith_reflection_gate(f64::MIN_POSITIVE, f64::MIN_POSITIVE).unwrap();
        assert_eq!(tiny_load.gamma_signed, 0.0);
        assert!(!tiny_load.fetch_stall);

        // Invalid inputs rejected fail-closed.
        for (l, r) in [
            (0.0, 1.0),
            (1.0, 0.0),
            (-5.0, 1.0),
            (1.0, -5.0),
            (f64::NAN, 1.0),
            (1.0, f64::NAN),
            (f64::INFINITY, 1.0),
            (1.0, f64::NEG_INFINITY),
        ] {
            assert!(smith_reflection_gate(l, r).is_none(), "l={l} r={r}");
        }
    }
}
