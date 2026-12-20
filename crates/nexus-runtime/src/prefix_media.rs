//! BSL-17: prefix-cache keys for prompts that hold pictures (opt-in, exact).
//!
//! Security references in this file: CWE-200, CWE-345, CWE-129, CWE-312, CWE-400, CWE-20 (cited in the comments below).
//!
//! Purpose: a prompt with pictures carries placeholder token ids at each picture's positions (the same ids for every
//! picture), so the prompt prefix cache (`engine.rs` `PrefixCache`) never served such prompts: a cached prefix could
//! belong to another picture. This module builds a **media key**: the prompt's ids with every picture position
//! replaced by a value derived from the SHA-256 of that picture's embeddings (and its token grid and DeepStack rows)
//! and the position inside the picture. With the key:
//!
//! * a follow-up that keeps the picture and changes the question reuses everything up to the question, including the
//!   picture's KV rows (Basalt's checkpoint after the media block);
//! * a follow-up that changes the last picture reuses everything before that picture (Basalt's extra checkpoint right
//!   before the final media block), because the cache matches the longest common prefix of keys.
//!
//! A picture's positions attend to each other in both directions, so a partial picture is never reused:
//! [`snap_to_spans`] moves a match that ends inside a picture back to the picture's first position. Media entries
//! keep every row, not only whole KV pages (a picture often ends mid-page; a shared partial page is copied before it
//! is written, as in speculative rollback). Output is unchanged: the reused rows are the rows this prompt would
//! compute, and every row after the match is computed as before.
//!
//! Setting: `NEXUS_PREFIX_MEDIA=1` (default off) with the prefix cache on (`NEXUS_PREFIX_CACHE`, or the server's
//! default). Plan: `docs/roadmap/BASALT-OPTIMIZATIONS-PLAN.md` (BSL-17); feature page `docs/features/prefix-media.md`.
//!
//! Attribution: design follows Basalt's media checkpoints (docs/architecture/serving.md "A prompt with multiple media
//! blocks also checkpoints immediately before the final block"; image keys from content and token position) at commit
//! 2b9ba7f, https://github.com/jesdga95/basalt, MIT, Copyright (c) 2026 Jesús Gulfo. Reimplemented in Rust, no code
//! copied. See `CREDITS.md`, `NOTICE`.
//!
//! Security (trust boundary: picture embeddings come from the user's image through the vision encoder):
//! * CWE-200 / CWE-345: a picture is identified by a SHA-256 of its exact embedding bits, grid and DeepStack rows, so a
//!   different picture cannot pick up another picture's KV (per position the key keeps 31 bits of an independent
//!   digest, and a picture of at least [`MIN_SPAN`] positions must match at every position: at least 248 bits).
//! * Key values have the top bit set ([`MEDIA_BIT`]); token ids never do (vocabularies are far below 2^31), so a key
//!   never equals a text token. Keys are used only for cache matching, never as model input (CWE-129).
//! * Entries holding picture keys are never written to the persistent prefix folder (NXDB-32): picture KV stays in RAM
//!   (CWE-312 on a shared disk).
//! * CWE-400: hashing is linear in the embedding bytes the prompt already holds; no new allocation beyond one key row.
//!
//! Dependencies: `sha2` (already a dependency of this crate, RustCrypto, used for every NEXUS integrity hash).

use sha2::{Digest, Sha256};

/// Top bit of every media key value (never set in a token id).
pub const MEDIA_BIT: u32 = 0x8000_0000;
/// Shortest picture span keyed; a prompt with a shorter span is not cached (fail safe: plain prefill).
pub const MIN_SPAN: usize = 8;

/// Whether `NEXUS_PREFIX_MEDIA=1` (or `on` / `true`) is set (default off).
pub fn enabled() -> bool {
    matches!(
        std::env::var("NEXUS_PREFIX_MEDIA")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "on" | "true"
    )
}

/// One picture as the key builder sees it: first position, rows (one per position), grid, DeepStack rows.
pub struct SpanView<'a> {
    pub start: usize,
    pub embeds: &'a [Vec<f32>],
    pub grid: Option<(usize, usize)>,
    pub deepstack: &'a [Vec<Vec<f32>>],
}

/// SHA-256 over a picture's exact content: row count and width, every f32's bits, grid, DeepStack shape and bits.
fn span_digest(s: &SpanView<'_>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"nexus-media-key-v1");
    h.update((s.embeds.len() as u64).to_le_bytes());
    for row in s.embeds {
        h.update((row.len() as u64).to_le_bytes());
        for x in row {
            h.update(x.to_bits().to_le_bytes());
        }
    }
    match s.grid {
        Some((r, c)) => {
            h.update([1u8]);
            h.update((r as u64).to_le_bytes());
            h.update((c as u64).to_le_bytes());
        }
        None => h.update([0u8]),
    }
    h.update((s.deepstack.len() as u64).to_le_bytes());
    for layer in s.deepstack {
        h.update((layer.len() as u64).to_le_bytes());
        for row in layer {
            h.update((row.len() as u64).to_le_bytes());
            for x in row {
                h.update(x.to_bits().to_le_bytes());
            }
        }
    }
    h.finalize().into()
}

/// The media key of a prompt: `prompt` with each picture's positions replaced by `MEDIA_BIT | 31 bits` of
/// SHA-256(picture digest, position in picture). Returns `None` (do not cache) when a span is shorter than
/// [`MIN_SPAN`], falls outside the prompt, or overlaps the one before it, or when a prompt id already has the top bit.
pub fn media_key(prompt: &[u32], spans: &[SpanView<'_>]) -> Option<Vec<u32>> {
    if prompt.iter().any(|&t| t & MEDIA_BIT != 0) {
        return None;
    }
    let mut key = prompt.to_vec();
    let mut last_end = 0usize;
    for s in spans {
        let end = s.start.checked_add(s.embeds.len())?;
        // SECURITY: spans inside the prompt, sorted, non-overlapping (CWE-20, CWE-129).
        if s.embeds.len() < MIN_SPAN || s.start < last_end || end > prompt.len() {
            return None;
        }
        let d = span_digest(s);
        for (i, slot) in key[s.start..end].iter_mut().enumerate() {
            let mut h = Sha256::new();
            h.update(d);
            h.update((i as u64).to_le_bytes());
            let w: [u8; 32] = h.finalize().into();
            *slot = MEDIA_BIT | (u32::from_le_bytes([w[0], w[1], w[2], w[3]]) & !MEDIA_BIT);
        }
        last_end = end;
    }
    Some(key)
}

/// Moves a reusable prefix length `k` back so it never ends inside a picture: while some span has
/// `start < k < end`, `k` becomes that span's start rounded down to a multiple of `page`. `spans` holds
/// `(start, end)` pairs. Returns a value `<= k` that is a multiple of `page` (when `k` was).
pub fn snap_to_spans(mut k: usize, spans: &[(usize, usize)], page: usize) -> usize {
    let page = page.max(1);
    loop {
        match spans.iter().find(|&&(s, e)| s < k && k < e) {
            Some(&(s, _)) => k = s / page * page,
            None => return k,
        }
    }
}

/// Whether a cached token row holds a media key (such entries are never written to disk).
pub fn has_media(tokens: &[u32]) -> bool {
    tokens.iter().any(|&t| t & MEDIA_BIT != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(n: usize, seed: f32) -> Vec<Vec<f32>> {
        (0..n).map(|i| vec![seed + i as f32, -seed, 0.5]).collect()
    }

    #[test]
    fn keys_bind_content_and_position_and_keep_text() {
        let prompt: Vec<u32> = (0..40).collect();
        let a = rows(10, 1.0);
        let b = rows(10, 2.0);
        let ka = media_key(
            &prompt,
            &[SpanView {
                start: 5,
                embeds: &a,
                grid: None,
                deepstack: &[],
            }],
        )
        .unwrap();
        let ka2 = media_key(
            &prompt,
            &[SpanView {
                start: 5,
                embeds: &a,
                grid: None,
                deepstack: &[],
            }],
        )
        .unwrap();
        let kb = media_key(
            &prompt,
            &[SpanView {
                start: 5,
                embeds: &b,
                grid: None,
                deepstack: &[],
            }],
        )
        .unwrap();
        let kg = media_key(
            &prompt,
            &[SpanView {
                start: 5,
                embeds: &a,
                grid: Some((2, 5)),
                deepstack: &[],
            }],
        )
        .unwrap();
        assert_eq!(ka, ka2);
        assert_eq!(&ka[..5], &prompt[..5]);
        assert_eq!(&ka[15..], &prompt[15..]);
        assert!(ka[5..15].iter().all(|&t| t & MEDIA_BIT != 0));
        // Different picture, or same picture with another grid: every picture position differs.
        assert!(ka[5..15].iter().zip(&kb[5..15]).all(|(x, y)| x != y));
        assert!(ka[5..15].iter().zip(&kg[5..15]).all(|(x, y)| x != y));
        // Same picture, one bit changed: differs.
        let mut c = a.clone();
        c[9][2] = f32::from_bits(c[9][2].to_bits() ^ 1);
        let kc = media_key(
            &prompt,
            &[SpanView {
                start: 5,
                embeds: &c,
                grid: None,
                deepstack: &[],
            }],
        )
        .unwrap();
        assert_ne!(ka[5..15], kc[5..15]);
        assert!(has_media(&ka) && !has_media(&prompt));
    }

    #[test]
    fn bad_spans_are_not_keyed() {
        let prompt: Vec<u32> = (0..40).collect();
        let short = rows(MIN_SPAN - 1, 1.0);
        let ok = rows(10, 1.0);
        assert!(media_key(
            &prompt,
            &[SpanView {
                start: 0,
                embeds: &short,
                grid: None,
                deepstack: &[]
            }]
        )
        .is_none());
        assert!(media_key(
            &prompt,
            &[SpanView {
                start: 35,
                embeds: &ok,
                grid: None,
                deepstack: &[]
            }]
        )
        .is_none());
        let two = [
            SpanView {
                start: 10,
                embeds: &ok,
                grid: None,
                deepstack: &[],
            },
            SpanView {
                start: 15,
                embeds: &ok,
                grid: None,
                deepstack: &[],
            },
        ];
        assert!(media_key(&prompt, &two).is_none());
        let mut high = prompt.clone();
        high[0] = MEDIA_BIT;
        assert!(media_key(&high, &[]).is_none());
    }

    #[test]
    fn snap_never_ends_inside_a_picture() {
        let spans = [(20, 40), (40, 70)];
        assert_eq!(snap_to_spans(16, &spans, 16), 16);
        assert_eq!(snap_to_spans(32, &spans, 16), 16);
        // Inside the second picture: back to its start (40) rounded to a page (32), which is inside the first
        // picture: back again to 16.
        assert_eq!(snap_to_spans(64, &spans, 16), 16);
        assert_eq!(snap_to_spans(80, &spans, 16), 80);
        assert_eq!(snap_to_spans(40, &spans, 16), 40);
    }
}
