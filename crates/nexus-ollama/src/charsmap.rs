// =============================================================================
// File: crates/nexus-ollama/src/charsmap.rs
// Purpose: checks the SentencePiece `precompiled_charsmap` of a unigram tokenizer (bge-m3, bge-reranker-v2-m3,
//          nomic-embed-text v2) before a tokenizer is built from it.
// Security controls: CWE-125 / CWE-129 (every index the table can produce is inside it), CWE-400 (bounded size and
//          work), CWE-20 / NIST SI-10 (a damaged table is refused, never guessed at).
// Inputs: the table as hex text from a model file or a `.nexus` manifest (untrusted).
// Outputs: the checked bytes, or an error that names no path.
// Trust boundary: model file -> `tokenizers` crate. Its `spm_precompiled` reader follows the offsets of this table
//          without checks, so a crafted file could stop the process with an out-of-range index.
// Dependencies: `hex` (already used by this crate). No unsafe code.
// =============================================================================
//! Validation of SentencePiece character maps.
//!
//! Layout (little-endian): `u32` length of the trie in bytes, the trie as `u32` units (a Darts double array), then the
//! replacement strings, each ended by a zero byte. A trie value is an offset into the strings.

use crate::error::{Error, Result};

/// Largest accepted table. The XLM-RoBERTa one has 237,539 bytes.
pub const MAX_CHARSMAP_BYTES: usize = 4 * 1024 * 1024;

/// Decodes a hex table and checks it with [`validate`].
///
/// # Errors
/// Not hex, too large, or a structure [`validate`] refuses.
pub fn decode(hex_text: &str) -> Result<Vec<u8>> {
    // SECURITY: size bound before the copy (CWE-400).
    if hex_text.len() > 2 * MAX_CHARSMAP_BYTES {
        return Err(bad("too large"));
    }
    let bytes = hex::decode(hex_text).map_err(|_| bad("not hexadecimal"))?;
    validate(&bytes)?;
    Ok(bytes)
}

fn bad(why: &str) -> Error {
    Error::Format(format!("tokenizer character map: {why}"))
}

/// Checks that no input text can lead a reader of the table outside of it.
///
/// Walks every node the trie can reach from its root. For each it checks that all 255 possible next bytes index a
/// unit inside the trie, that the unit holding a node's value exists, and that the value is the start of a character
/// in the replacement strings. Each node is visited once, so the work is bounded by the size of the table.
///
/// # Errors
/// The first rule that does not hold.
pub fn validate(bytes: &[u8]) -> Result<()> {
    if bytes.len() < 4 || bytes.len() > MAX_CHARSMAP_BYTES {
        return Err(bad("size out of range"));
    }
    let (len, rest) = bytes.split_at(4);
    let trie_len = u32::from_le_bytes([len[0], len[1], len[2], len[3]]) as usize;
    // SECURITY: the length field decides an allocation in the reader (CWE-400, CWE-789).
    if trie_len == 0 || !trie_len.is_multiple_of(4) || trie_len > rest.len() {
        return Err(bad("trie length does not fit the table"));
    }
    let (trie, strings) = rest.split_at(trie_len);
    let strings = std::str::from_utf8(strings).map_err(|_| bad("replacements are not UTF-8"))?;
    let units: Vec<usize> = trie
        .chunks(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as usize)
        .collect();
    // The field layout of a Darts unit, as `spm_precompiled` reads it.
    let offset = |u: usize| (u >> 10) << ((u & (1 << 9)) >> 6);
    let label = |u: usize| u & ((1 << 31) | 0xFF);
    let has_leaf = |u: usize| (u >> 8) & 1 == 1;

    let mut seen = vec![false; units.len()];
    let mut todo = vec![offset(units[0])];
    while let Some(base) = todo.pop() {
        // `base ^ byte` stays inside the block of 256 units around `base`.
        if base | 0xFF >= units.len() {
            return Err(bad("trie points outside of itself"));
        }
        if std::mem::replace(&mut seen[base], true) {
            continue;
        }
        for byte in 1..=255usize {
            let pos = base ^ byte;
            let unit = units[pos];
            if label(unit) != byte {
                continue;
            }
            let next = pos ^ offset(unit);
            if next >= units.len() {
                return Err(bad("trie points outside of itself"));
            }
            if has_leaf(unit) {
                let start = units[next] & ((1 << 31) - 1);
                if !strings.is_char_boundary(start) {
                    return Err(bad("a replacement starts outside of the strings"));
                }
            }
            todo.push(next);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A table with one rule, `a` -> `b`: root at unit 0, the node of `a` at `256 ^ 'a'`, its value at unit 512.
    fn table(value: u32, node_offset: usize) -> Vec<u8> {
        let mut units = vec![0u32; 768];
        units[0] = 256 << 10;
        let pos = 256 ^ usize::from(b'a');
        units[pos] = u32::from(b'a') | (1 << 8) | (((pos ^ node_offset) as u32) << 10);
        if let Some(u) = units.get_mut(node_offset) {
            *u = value | (1 << 31);
        }
        let mut out = (units.len() as u32 * 4).to_le_bytes().to_vec();
        out.extend(units.iter().flat_map(|u| u.to_le_bytes()));
        out.extend("b\0é\0".as_bytes());
        out
    }

    #[test]
    fn a_sound_table_is_accepted_and_a_crafted_one_refused() {
        let good = table(0, 512);
        validate(&good).unwrap();
        assert_eq!(decode(&hex::encode(&good)).unwrap(), good);
        // The value points past the strings, or into the middle of a character.
        assert!(validate(&table(500, 512)).is_err());
        assert!(validate(&table(3, 512)).is_err());
        // A node outside of the trie.
        assert!(validate(&table(0, 100_000)).is_err());
        // A length field larger than the table, an odd one, an empty table, cut-off strings, no hex.
        for len in [u32::MAX, 5, 0] {
            let mut t = good.clone();
            t[..4].copy_from_slice(&len.to_le_bytes());
            assert!(validate(&t).is_err(), "{len}");
        }
        assert!(validate(&[]).is_err());
        assert!(validate(&good[..good.len() - 2]).is_err());
        assert!(decode("zz").is_err());
    }
}
