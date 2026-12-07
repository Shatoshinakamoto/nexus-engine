//! File: claude-rust/core/src/settings_cm.rs
//!
//! Purpose: the slow, stronger lossless codec for settings codes (codec 3 of crate::settings_pack): a bitwise
//! context-mixing compressor in the style of lpaq1 (Matt Mahoney, public-domain design), primed with the frozen
//! settings dictionary. Measured on 2026-12-07 before it was built: PPMd primed with the same dictionary was about
//! 15-20% smaller than DEFLATE+dictionary on settings samples (HistoryTest run "settings-share-bench"), which is
//! the one place where spending more CPU time buys a shorter code. Repeated passes did not (they only grew).
//!
//! How it works: for every bit, a match model (the bit that followed the same 5+ bytes last time, including
//! inside the dictionary) and seven context models (orders 1, 2, 3, 4, 6, the current word, and order 0) each
//! give a probability from an adaptive counter; a small neural mixer (weights chosen by the partial byte) combines
//! them in the logistic domain; a 32-bit binary arithmetic coder writes the bit at that probability. Before coding,
//! both sides run the model over the dictionary without coding it ("priming"), so text the dictionary already has
//! costs very few bits.
//!
//! Inputs: plain bytes (encode) or a coded stream plus the exact length from the packed header (decode, UNTRUSTED).
//! Outputs: coded bytes / the original bytes.
//! Security:
//!  - Integer-only arithmetic, so every platform decodes the same bytes (no floating point; CWE-682).
//!  - Decode writes exactly `len` bytes, capped by the caller at settings_pack::MAX_PLAIN; reading past the end of
//!    the stream yields zero bits, never an out-of-bounds read (CWE-125, CWE-409).
//!  - Fixed-size tables (16 MiB) regardless of input (CWE-400). The packed header's SHA-256 prefix and, for
//!    shares, the AES-GCM tag catch any corruption; this codec itself does not authenticate anything.
//!  - Not cryptography: compression only. No `unsafe`.
//!
//! Dependencies: none beyond std.

/// log2 of the shared counter table size (4 Mi entries of u32 = 16 MiB).
const TABLE_BITS: u32 = 22;
/// Number of model inputs to the mixer (7 context models + the match model + a bias input).
const N: usize = 9;
/// Context models with table slots (orders 1, 2, 3, 4, 6, word, order 0).
const NC: usize = 7;
/// Bytes hashed to find an earlier match (the match model).
const MATCH_MIN: usize = 5;
/// log2 of the match index size.
const MATCH_BITS: u32 = 18;
/// Counter adaptation limit (higher = slower, steadier adaptation once a context is well known).
const LIMIT: u32 = 255;

/// Interpolation points of the logistic function (lpaq1 squash table).
const SQUASH_T: [i32; 33] = [
    1, 2, 3, 6, 10, 16, 27, 45, 73, 120, 194, 310, 488, 747, 1101, 1546, 2047, 2549, 2994, 3348,
    3607, 3785, 3901, 3975, 4024, 4050, 4068, 4079, 4085, 4089, 4092, 4093, 4094,
];

/// 4096 / (1 + e^-d/256), d in -2047..2047, result 0..4095.
fn squash(d: i32) -> i32 {
    if d > 2047 {
        return 4095;
    }
    if d < -2047 {
        return 0;
    }
    let w = d & 127;
    let i = ((d >> 7) + 16) as usize;
    (SQUASH_T[i] * (128 - w) + SQUASH_T[i + 1] * w + 64) >> 7
}

/// Adaptive counter update: p += (target - p) * 2 / (2n + 3); n grows to LIMIT.
fn bump(e: &mut u32, y: u32) {
    let n = *e & 1023;
    let p = i64::from(*e >> 10);
    let target = i64::from(y) << 22;
    let np = (p + (target - p) * 2 / (2 * i64::from(n) + 3)).clamp(0, (1 << 22) - 1);
    *e = ((np as u32) << 10) | (n + 1).min(LIMIT);
}

struct Model {
    /// Adaptive counters: high 22 bits = probability of a 1, low 10 bits = how often seen.
    t: Vec<u32>,
    stretch: Vec<i16>,
    /// Mixer weights, 256 sets (selected by the partial byte) of N.
    w: Vec<i32>,
    /// Context hashes for the current byte (computed at each byte boundary).
    h: [u32; NC],
    /// Table slot of each model for the current bit.
    idx: [usize; NC],
    /// Every byte seen so far (dictionary first), for the match model.
    hist: Vec<u8>,
    /// Hash of the last MATCH_MIN bytes -> position just after them.
    mindex: Vec<u32>,
    /// Position in `hist` of the byte the match predicts, and the match length (0 = no match).
    mptr: usize,
    mlen: u32,
    /// The bit the match predicts for this bit (when mlen > 0), and its counter slot.
    mbit: u32,
    mslot: usize,
    /// Counters of the match model by (length bucket, predicted bit).
    msm: Vec<u32>,
    /// Stretched inputs of the current bit.
    x: [i32; N],
    /// Partial byte with a leading 1 (1..255).
    c0: u32,
    /// Last bytes, newest in the low 8 bits.
    c4: u64,
    /// Hash of the current alphabetic word.
    word: u32,
    /// Last mixer output (12-bit probability of a 1).
    pr: i32,
}

impl Model {
    fn new() -> Model {
        let mut stretch = vec![0i16; 4096];
        let mut pi = 0usize;
        for x in -2047..=2047 {
            let v = squash(x) as usize;
            for s in stretch.iter_mut().take(v + 1).skip(pi) {
                *s = x as i16;
            }
            pi = v + 1;
        }
        for s in stretch.iter_mut().skip(pi) {
            *s = 2047;
        }
        let mut m = Model {
            // Every counter starts at p = 1/2, count 0.
            t: vec![1u32 << 31; 1 << TABLE_BITS],
            stretch,
            w: vec![1 << 14; 2 * 256 * N],
            h: [0; NC],
            idx: [0; NC],
            hist: Vec::new(),
            mindex: vec![0; 1 << MATCH_BITS],
            mptr: 0,
            mlen: 0,
            mbit: 0,
            mslot: 0,
            msm: vec![1u32 << 31; 64],
            x: [0; N],
            c0: 1,
            c4: 0,
            word: 0,
            pr: 2048,
        };
        m.byte_contexts();
        m.predict();
        m
    }

    /// Recomputes the per-byte context hashes after a whole byte.
    fn byte_contexts(&mut self) {
        let c = self.c4;
        let mix = |v: u64, k: u32| -> u32 {
            let mut z = v.wrapping_add(u64::from(k).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (z ^ (z >> 31)) as u32
        };
        self.h = [
            mix(c & 0xff, 1),
            mix(c & 0xffff, 2),
            mix(c & 0xff_ffff, 3),
            mix(c & 0xffff_ffff, 4),
            mix(c & 0xffff_ffff_ffff, 6),
            mix(u64::from(self.word) | (1 << 40), 7),
            0, // order 0
        ];
    }

    /// The weight set: partial byte, and whether a match is active.
    fn wset(&self) -> usize {
        ((self.c0 as usize) + if self.mlen > 0 { 256 } else { 0 }) * N
    }

    fn predict(&mut self) {
        let c0 = self.c0;
        // Match model: the next bit of the byte that followed the same context last time.
        if self.mlen > 0 {
            let expected = u32::from(self.hist[self.mptr]) | 256;
            let bits_done = 31 - c0.leading_zeros(); // bits of this byte already coded
            if expected >> (8 - bits_done) == c0 {
                self.mbit = (expected >> (7 - bits_done)) & 1;
                self.mslot = (self.mlen.min(31) as usize) * 2 + self.mbit as usize;
                self.x[NC] = i32::from(self.stretch[(self.msm[self.mslot] >> 20) as usize]);
            } else {
                self.mlen = 0;
                self.x[NC] = 0;
            }
        } else {
            self.x[NC] = 0;
        }
        for i in 0..NC {
            let hi = self.h[i] ^ c0.wrapping_mul(0x2F0B_3C4D) ^ ((i as u32) << 27);
            let slot = (hi >> (32 - TABLE_BITS)) as usize;
            self.idx[i] = slot;
            let p12 = (self.t[slot] >> 20) as usize; // top 12 bits of the 22-bit probability
            self.x[i] = i32::from(self.stretch[p12]);
        }
        self.x[N - 1] = 256; // bias input
        let base = self.wset();
        let ws = &self.w[base..base + N];
        let dot: i64 = ws
            .iter()
            .zip(self.x.iter())
            .map(|(&w, &x)| i64::from(w) * i64::from(x))
            .sum();
        self.pr = squash((dot >> 16) as i32).clamp(1, 4095);
    }

    fn update(&mut self, y: u32) {
        // Mixer training: w += x * err * 2 / 65536 (lpaq1), err scaled by learning rate 6.
        let err = (((y as i32) << 12) - self.pr) * 6;
        let base = self.wset();
        for i in 0..N {
            let d = (i64::from(self.x[i]) * i64::from(err) * 2) >> 16;
            self.w[base + i] = (i64::from(self.w[base + i]) + d).clamp(-(1 << 22), 1 << 22) as i32;
        }
        // Counters: p += (target - p) * 2 / (2n + 3), n grows to LIMIT.
        if self.mlen > 0 {
            bump(&mut self.msm[self.mslot], y);
        }
        for i in 0..NC {
            bump(&mut self.t[self.idx[i]], y);
        }
        // Next bit / next byte.
        self.c0 = (self.c0 << 1) | y;
        if self.c0 >= 256 {
            let byte = (self.c0 & 255) as u8;
            self.c4 = (self.c4 << 8) | u64::from(byte);
            self.word = if byte.is_ascii_alphanumeric() || byte == b'_' {
                self.word
                    .wrapping_mul(0x01000193)
                    .wrapping_add(u32::from(byte.to_ascii_lowercase()))
            } else {
                0
            };
            self.c0 = 1;
            self.byte_seen(byte);
            self.byte_contexts();
        }
        self.predict();
    }

    /// Match model bookkeeping after a whole byte: extend the current match or look up a new one.
    fn byte_seen(&mut self, byte: u8) {
        self.hist.push(byte);
        let n = self.hist.len();
        if self.mlen > 0 && self.hist[self.mptr] == byte {
            self.mlen += 1;
            self.mptr += 1;
        } else {
            self.mlen = 0;
        }
        if n >= MATCH_MIN {
            let mut h: u32 = 0;
            for &b in &self.hist[n - MATCH_MIN..] {
                h = h.wrapping_mul(0x2F0B_3C4D).wrapping_add(u32::from(b) + 1);
            }
            let slot = (h >> (32 - MATCH_BITS)) as usize;
            if self.mlen == 0 {
                let cand = self.mindex[slot] as usize;
                if cand > 0 && cand < n {
                    // Count how far back the bytes really agree (hash collisions give 0).
                    let mut len = 0;
                    while len < 32
                        && len < cand
                        && self.hist[cand - 1 - len] == self.hist[n - 1 - len]
                    {
                        len += 1;
                    }
                    if len >= MATCH_MIN {
                        self.mlen = len as u32;
                        self.mptr = cand;
                    }
                }
            }
            self.mindex[slot] = n as u32;
        }
        if self.mlen > 0 && self.mptr >= n {
            self.mlen = 0;
        }
    }

    /// Probability (12-bit) that the next bit is 1.
    fn p(&self) -> u32 {
        self.pr as u32
    }

    /// Runs the model over `data` without coding (priming with the dictionary).
    fn prime(&mut self, data: &[u8]) {
        for &b in data {
            for k in (0..8).rev() {
                self.update(u32::from((b >> k) & 1));
            }
        }
    }
}

/// Compresses `data`, priming with `dict` (may be empty).
pub fn encode(data: &[u8], dict: &[u8]) -> Vec<u8> {
    let mut m = Model::new();
    m.prime(dict);
    let (mut x1, mut x2) = (0u32, u32::MAX);
    let mut out = Vec::with_capacity(data.len() / 3 + 8);
    for &b in data {
        for k in (0..8).rev() {
            let y = u32::from((b >> k) & 1);
            let xmid = x1 + ((x2 - x1) >> 12) * m.p();
            if y == 1 {
                x2 = xmid;
            } else {
                x1 = xmid + 1;
            }
            m.update(y);
            while (x1 ^ x2) & 0xff00_0000 == 0 {
                out.push((x2 >> 24) as u8);
                x1 <<= 8;
                x2 = (x2 << 8) | 255;
            }
        }
    }
    // Flush enough of x1 to pin the final interval.
    out.extend_from_slice(&x1.to_be_bytes());
    out
}

/// Decompresses exactly `len` bytes (the caller caps `len`).
/// @returns the bytes; a damaged stream gives wrong bytes, which the caller's SHA-256 check refuses.
pub fn decode(coded: &[u8], len: usize, dict: &[u8]) -> Vec<u8> {
    let mut m = Model::new();
    m.prime(dict);
    let (mut x1, mut x2) = (0u32, u32::MAX);
    let mut pos = 0usize;
    // SECURITY: bytes past the end read as 0, never out of bounds (CWE-125).
    let mut next = || {
        let b = coded.get(pos).copied().unwrap_or(0);
        pos += 1;
        b
    };
    let mut x = 0u32;
    for _ in 0..4 {
        x = (x << 8) | u32::from(next());
    }
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        let mut byte = 0u8;
        for _ in 0..8 {
            let xmid = x1 + ((x2 - x1) >> 12) * m.p();
            let y = u32::from(x <= xmid);
            if y == 1 {
                x2 = xmid;
            } else {
                x1 = xmid + 1;
            }
            m.update(y);
            byte = (byte << 1) | y as u8;
            while (x1 ^ x2) & 0xff00_0000 == 0 {
                x1 <<= 8;
                x2 = (x2 << 8) | 255;
                x = (x << 8) | u32::from(next());
            }
        }
        out.push(byte);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_various() {
        let dict = b"{\"format\":\"nexus-settings/1\",\"profile\":\"redacted\"}";
        let inputs: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"a".to_vec(),
            vec![0u8; 5000],
            (0..3000u32)
                .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
                .collect(),
            b"{\"format\":\"nexus-settings/1\",\"profile\":\"full\",\"sections\":{}}".repeat(20),
        ];
        for d in inputs {
            for di in [&b""[..], &dict[..]] {
                let c = encode(&d, di);
                assert_eq!(decode(&c, d.len(), di), d);
            }
        }
    }

    #[test]
    fn priming_helps_and_beats_raw_on_text() {
        let text = b"Validate all untrusted input with allow-lists (type, length, range, format) at trust boundaries. "
            .repeat(3);
        let with = encode(&text, &text[..text.len() / 3]);
        let without = encode(&text, b"");
        assert!(
            with.len() < without.len() / 2,
            "{} vs {}",
            with.len(),
            without.len()
        );
        assert!(without.len() < text.len() / 2);
    }

    #[test]
    fn damaged_stream_never_panics() {
        let c = encode(b"hello settings hello settings", b"");
        let mut bad = c.clone();
        bad[0] ^= 0xff;
        let _ = decode(&bad, 29, b"");
        let _ = decode(&[], 100, b"");
    }
}
