// =============================================================================
// File: crates/nexus-ollama/src/spm.rs
// Purpose: Reads a SentencePiece `tokenizer.model` (a protobuf `ModelProto`)
//          into a NexusTokenizer, so a safetensors checkpoint that ships only
//          `tokenizer.model` (older Llama, Mistral, T5-style repositories)
//          compiles with its real vocabulary and scores instead of the
//          placeholder byte tokenizer (mock audit MA-20).
// Inputs:  the raw bytes of `tokenizer.model` next to the checkpoint
//          (untrusted, size-capped by the caller) and the parsed config.json.
// Outputs: a NexusTokenizer of kind "llama" (vocab, scores, bos/eos/unk ids,
//          add_space_prefix from the normalizer spec), or None when the bytes
//          are not a usable SentencePiece model.
// Trust boundary: the file comes from a downloaded model folder. It is parsed
//          as data only: a minimal protobuf wire-format reader, no code, no
//          reflection, no external protobuf runtime.
// Security controls:
//   - CWE-125 / CWE-190: every length and varint is bounds-checked with
//     checked arithmetic before slicing; truncated input returns None.
//   - CWE-400: at most MAX_PIECES pieces and MAX_PIECE_BYTES per piece; nested
//     messages are read one level deep only (no recursion on attacker data).
//   - CWE-20: pieces must be valid UTF-8; scores must be finite.
// Dependencies: none beyond std (the protobuf subset is small and fixed).
// =============================================================================

use crate::nexus_format::NexusTokenizer;

/// Most pieces accepted (the largest public SentencePiece vocabularies are
/// ~256k; this leaves room without letting a file claim millions).
pub const MAX_PIECES: usize = 1_048_576;

/// Longest piece accepted, in bytes.
pub const MAX_PIECE_BYTES: usize = 1024;

/// Largest `tokenizer.model` the compiler reads (real ones are 0.5–5 MB).
pub const MAX_SPM_BYTES: u64 = 64 * 1024 * 1024;

/// A cursor over protobuf wire-format bytes.
struct Wire<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Wire<'a> {
    fn varint(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = *self.b.get(self.i)?;
            self.i += 1;
            v |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(v);
            }
        }
        None // SECURITY: an over-long varint is malformed (CWE-190).
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.varint()?).ok()?;
        let end = self.i.checked_add(n)?;
        let s = self.b.get(self.i..end)?; // SECURITY: bounds-checked slice (CWE-125).
        self.i = end;
        Some(s)
    }

    fn fixed32(&mut self) -> Option<[u8; 4]> {
        let end = self.i.checked_add(4)?;
        let s: [u8; 4] = self.b.get(self.i..end)?.try_into().ok()?;
        self.i = end;
        Some(s)
    }

    /// Skips one field of the given wire type.
    fn skip(&mut self, wire_type: u64) -> Option<()> {
        match wire_type {
            0 => self.varint().map(|_| ()),
            1 => {
                self.i = self.i.checked_add(8).filter(|&e| e <= self.b.len())?;
                Some(())
            }
            2 => self.bytes().map(|_| ()),
            5 => self.fixed32().map(|_| ()),
            _ => None, // groups (3/4) are not used by SentencePiece
        }
    }

    fn done(&self) -> bool {
        self.i >= self.b.len()
    }

    /// Reads the next (field number, wire type) key.
    fn key(&mut self) -> Option<(u64, u64)> {
        let k = self.varint()?;
        Some((k >> 3, k & 7))
    }
}

/// The parts of a SentencePiece model the runtime needs.
#[derive(Debug, Default)]
struct Parsed {
    pieces: Vec<String>,
    scores: Vec<f32>,
    unk_id: Option<u32>,
    bos_id: Option<u32>,
    eos_id: Option<u32>,
    add_dummy_prefix: Option<bool>,
}

/// One `SentencePiece` message: piece (1, string), score (2, float).
fn parse_piece(b: &[u8]) -> Option<(String, f32)> {
    let mut w = Wire { b, i: 0 };
    let (mut piece, mut score) = (None, 0.0f32);
    while !w.done() {
        let (field, wt) = w.key()?;
        match (field, wt) {
            (1, 2) => {
                let s = w.bytes()?;
                if s.len() > MAX_PIECE_BYTES {
                    return None; // SECURITY: CWE-400
                }
                piece = Some(std::str::from_utf8(s).ok()?.to_string()); // SECURITY: CWE-20
            }
            (2, 5) => score = f32::from_le_bytes(w.fixed32()?),
            (_, wt) => w.skip(wt)?,
        }
    }
    if !score.is_finite() {
        return None;
    }
    Some((piece?, score))
}

/// Reads `int32` fields `unk_id` (40), `bos_id` (41), `eos_id` (42) of the
/// trainer spec. Negative ids (-1 = disabled) become None.
fn parse_trainer(b: &[u8], out: &mut Parsed) -> Option<()> {
    let mut w = Wire { b, i: 0 };
    while !w.done() {
        let (field, wt) = w.key()?;
        if wt == 0 && (40..=42).contains(&field) {
            let v = w.varint()? as i64 as i32; // protobuf int32 is sign-extended to 64 bits
            let id = u32::try_from(v).ok();
            match field {
                40 => out.unk_id = id,
                41 => out.bos_id = id,
                _ => out.eos_id = id,
            }
        } else {
            w.skip(wt)?;
        }
    }
    Some(())
}

/// Reads `add_dummy_prefix` (3, bool) of the normalizer spec.
fn parse_normalizer(b: &[u8], out: &mut Parsed) -> Option<()> {
    let mut w = Wire { b, i: 0 };
    while !w.done() {
        let (field, wt) = w.key()?;
        if (field, wt) == (3, 0) {
            out.add_dummy_prefix = Some(w.varint()? != 0);
        } else {
            w.skip(wt)?;
        }
    }
    Some(())
}

fn parse(b: &[u8]) -> Option<Parsed> {
    let mut w = Wire { b, i: 0 };
    let mut out = Parsed::default();
    while !w.done() {
        let (field, wt) = w.key()?;
        match (field, wt) {
            (1, 2) => {
                if out.pieces.len() >= MAX_PIECES {
                    return None; // SECURITY: CWE-400
                }
                let (p, s) = parse_piece(w.bytes()?)?;
                out.pieces.push(p);
                out.scores.push(s);
            }
            (2, 2) => parse_trainer(w.bytes()?, &mut out)?,
            (3, 2) => parse_normalizer(w.bytes()?, &mut out)?,
            (_, wt) => w.skip(wt)?,
        }
    }
    (!out.pieces.is_empty()).then_some(out)
}

/// Builds a NexusTokenizer from SentencePiece model bytes.
///
/// `config` (config.json) supplies `bos_token_id` / `eos_token_id` first, then
/// the trainer spec, then the SentencePiece defaults (1 and 2); `add_bos` comes from tokenizer_config.json
/// (`add_bos_token`, default true for SentencePiece Llama tokenizers).
///
/// # Security
/// Data-only protobuf parse with bounds and size checks (see the file header).
/// Returns None for anything malformed, so the caller can refuse or fall back.
pub fn tokenizer_from_spm(
    bytes: &[u8],
    config: Option<&serde_json::Value>,
    tokenizer_config: Option<&serde_json::Value>,
) -> Option<NexusTokenizer> {
    let p = parse(bytes)?;
    let n = p.pieces.len() as u32;
    let cfg_id = |k: &str| {
        config
            .and_then(|c| c.get(k))
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok())
    };
    // SECURITY: special ids must name a real piece (CWE-129).
    let in_range = |id: Option<u32>| id.filter(|&i| i < n);
    let add_bos = tokenizer_config
        .and_then(|c| c.get("add_bos_token"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    Some(NexusTokenizer {
        kind: "llama".to_string(),
        pre_tokenizer: None,
        add_bos: Some(add_bos),
        add_space_prefix: Some(p.add_dummy_prefix.unwrap_or(true)),
        vocab: p.pieces,
        scores: p.scores,
        merges: Vec::new(),
        // config.json names the ids the model was trained with; otherwise the trainer
        // spec, whose protobuf defaults (bos 1, eos 2) are not serialised when unchanged.
        bos_token_id: in_range(cfg_id("bos_token_id").or(p.bos_id).or(Some(1))),
        eos_token_id: in_range(cfg_id("eos_token_id").or(p.eos_id).or(Some(2))),
        unk_token_id: in_range(p.unk_id.or(Some(0))),
        stop_sequences: Vec::new(),
        chat_renderer: None,
        chat_template: tokenizer_config
            .and_then(|c| c.get("chat_template"))
            .and_then(|v| v.as_str())
            .filter(|t| t.len() <= 64 * 1024)
            .map(str::to_owned),
        system_prompt: None,
        charsmap_hex: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return;
            }
            out.push(b | 0x80);
        }
    }

    fn field_bytes(field: u64, data: &[u8], out: &mut Vec<u8>) {
        varint(field << 3 | 2, out);
        varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }

    fn piece(s: &str, score: f32) -> Vec<u8> {
        let mut p = Vec::new();
        field_bytes(1, s.as_bytes(), &mut p);
        varint(2 << 3 | 5, &mut p);
        p.extend_from_slice(&score.to_le_bytes());
        varint(3 << 3, &mut p);
        varint(1, &mut p);
        p
    }

    fn model() -> Vec<u8> {
        let mut m = Vec::new();
        for (s, sc) in [
            ("<unk>", 0.0),
            ("<s>", 0.0),
            ("</s>", 0.0),
            ("\u{2581}the", -1.5),
            ("<0x0A>", 0.0),
        ] {
            field_bytes(1, &piece(s, sc), &mut m);
        }
        let mut t = Vec::new();
        varint(3 << 3, &mut t); // model_type, skipped
        varint(1, &mut t);
        for (f, v) in [(40u64, 0u64), (41, 1), (42, 2)] {
            varint(f << 3, &mut t);
            varint(v, &mut t);
        }
        field_bytes(2, &t, &mut m);
        let mut n = Vec::new();
        varint(3 << 3, &mut n);
        varint(0, &mut n);
        field_bytes(3, &n, &mut m);
        m
    }

    #[test]
    fn reads_pieces_scores_ids_and_prefix() {
        let t = tokenizer_from_spm(&model(), None, None).unwrap();
        assert_eq!(t.kind, "llama");
        assert_eq!(
            t.vocab,
            vec!["<unk>", "<s>", "</s>", "\u{2581}the", "<0x0A>"]
        );
        assert_eq!(t.scores[3], -1.5);
        assert_eq!(
            (t.unk_token_id, t.bos_token_id, t.eos_token_id),
            (Some(0), Some(1), Some(2))
        );
        assert_eq!(t.add_space_prefix, Some(false));
        assert_eq!(t.add_bos, Some(true));
    }

    #[test]
    fn malformed_input_is_refused() {
        let m = model();
        // Every truncation either parses a prefix of whole pieces or is refused; it never panics.
        for cut in 0..m.len() {
            let _ = tokenizer_from_spm(&m[..cut], None, None);
        }
        assert!(tokenizer_from_spm(&[], None, None).is_none());
        assert!(tokenizer_from_spm(
            &[0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
            None,
            None
        )
        .is_none());
        // Invalid UTF-8 in a piece.
        let mut bad = Vec::new();
        let mut p = Vec::new();
        field_bytes(1, &[0xff, 0xfe], &mut p);
        field_bytes(1, &p, &mut bad);
        assert!(tokenizer_from_spm(&bad, None, None).is_none());
    }

    #[test]
    fn out_of_range_special_ids_are_dropped() {
        let mut m = Vec::new();
        field_bytes(1, &piece("a", 0.0), &mut m);
        let cfg = serde_json::json!({ "bos_token_id": 7, "eos_token_id": 0 });
        let t = tokenizer_from_spm(&m, Some(&cfg), None).unwrap();
        assert_eq!(t.bos_token_id, None);
        assert_eq!(t.eos_token_id, Some(0));
    }
}
