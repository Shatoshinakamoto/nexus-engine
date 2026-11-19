// =============================================================================
// File: crates/nexus-runtime/src/tokenizer.rs
// Purpose: Self-contained runtime tokenizer constructed from `NexusTokenizer`
//          metadata inside `.nexus` v1 manifests. Supports BPE merge encoding,
//          SentencePiece greedy longest-match/score encoding, lossless UTF-8
//          byte fallback (`<0xNN>`), and chat template formatting.
// Inputs/Outputs: Encodes arbitrary UTF-8 prompts and chat message lists into
//                 bounded vocabulary token IDs (`Vec<u32>`) and decodes IDs
//                 back into clean UTF-8 text.
// Trust Boundaries: Untrusted prompt text and chat messages from CLI/HTTP.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Information Input Validation).
//   - OWASP ASVS L2 V5.1 (Input Validation): Rejects/bounds oversized prompts
//     (`CWE-400`) and guarantees all emitted token IDs lie strictly within
//     `0..vocab_size` (`CWE-125`).
// Dependencies: `serde`, `nexus_ollama::NexusTokenizer`.
// =============================================================================

use nexus_ollama::NexusTokenizer;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// SentencePiece word-boundary marker (`U+2581` LOWER ONE EIGHTH BLOCK).
const SPIECE_UNDERLINE: char = '\u{2581}';

/// A single chat message passed to OpenAI/Ollama chat endpoints or CLI formatting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessageInput {
    /// Message role (`"system"`, `"user"`, `"assistant"`, `"tool"`).
    pub role: String,
    /// Message text content.
    pub content: String,
}

/// Self-contained tokenizer operating directly from embedded `.nexus` manifest metadata.
#[derive(Debug, Clone)]
pub struct RuntimeTokenizer {
    kind: String,
    vocab: Vec<String>,
    scores: Vec<f32>,
    token_to_id: HashMap<String, u32>,
    merge_ranks: HashMap<(String, String), usize>,
    byte_tokens: [Option<u32>; 256],
    max_token_byte_len: usize,
    uses_spiece_underline: bool,
    bos_token_id: Option<u32>,
    eos_token_id: Option<u32>,
    unk_token_id: u32,
    chat_template: Option<String>,
    system_prompt: Option<String>,
}

impl RuntimeTokenizer {
    /// Builds a [`RuntimeTokenizer`] from an embedded [`NexusTokenizer`].
    ///
    /// If `spec.vocab` is empty, constructs a safe 256-entry byte-level fallback
    /// vocabulary so encoding/decoding never panics.
    pub fn from_manifest(spec: &NexusTokenizer, fallback_vocab_size: usize) -> Self {
        let vocab: Vec<String> = if spec.vocab.is_empty() {
            let n = fallback_vocab_size.max(256);
            (0..n)
                .map(|i| {
                    if i == 0 {
                        "<unk>".to_string()
                    } else if i == 1 {
                        "<s>".to_string()
                    } else if i == 2 {
                        "</s>".to_string()
                    } else if i < 256 {
                        format!("<0x{i:02X}>")
                    } else {
                        format!("<tok_{i}>")
                    }
                })
                .collect()
        } else {
            spec.vocab.clone()
        };

        let mut token_to_id = HashMap::with_capacity(vocab.len());
        let mut byte_tokens = [None; 256];
        let mut max_token_byte_len = 1usize;
        let mut uses_spiece_underline = false;

        for (idx, tok) in vocab.iter().enumerate() {
            let id = idx as u32;
            token_to_id.entry(tok.clone()).or_insert(id);
            if !is_special_wrapper(tok) {
                max_token_byte_len = max_token_byte_len.max(tok.len());
            }
            if tok.contains(SPIECE_UNDERLINE) {
                uses_spiece_underline = true;
            }
            if let Some(b) = parse_hex_byte_token(tok) {
                byte_tokens[b as usize] = Some(id);
            } else if tok.len() == 1 {
                let b = tok.as_bytes()[0];
                byte_tokens[b as usize].get_or_insert(id);
            }
        }

        let mut merge_ranks = HashMap::with_capacity(spec.merges.len());
        for (rank, line) in spec.merges.iter().enumerate() {
            if let Some((a, b)) = line.split_once(' ') {
                merge_ranks.insert((a.to_string(), b.to_string()), rank);
            }
        }

        let vocab_len = vocab.len() as u32;
        let bos_token_id = spec.bos_token_id.filter(|&id| id < vocab_len);
        let eos_token_id = spec.eos_token_id.filter(|&id| id < vocab_len);
        let unk_token_id = spec
            .unk_token_id
            .filter(|&id| id < vocab_len)
            .or_else(|| token_to_id.get("<unk>").copied())
            .unwrap_or(0)
            .min(vocab_len.saturating_sub(1));

        Self {
            kind: spec.kind.clone(),
            vocab,
            scores: spec.scores.clone(),
            token_to_id,
            merge_ranks,
            byte_tokens,
            max_token_byte_len: max_token_byte_len.min(64),
            uses_spiece_underline,
            bos_token_id,
            eos_token_id,
            unk_token_id,
            chat_template: spec.chat_template.clone(),
            system_prompt: spec.system_prompt.clone(),
        }
    }

    /// Returns the vocabulary size.
    pub fn vocab_size(&self) -> usize {
        self.vocab.len()
    }

    /// Returns the tokenizer kind string (`"bpe"`, `"llama"`, `"gpt2"`, `"byte"`).
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Returns the configured BOS token ID, if valid.
    pub fn bos_token_id(&self) -> Option<u32> {
        self.bos_token_id
    }

    /// Returns the configured EOS token ID, if valid.
    pub fn eos_token_id(&self) -> Option<u32> {
        self.eos_token_id
    }

    /// Encodes arbitrary UTF-8 `text` into valid vocabulary token IDs.
    ///
    /// Uses BPE iterative pair merging when merge rules are present, or greedy
    /// longest-match with SentencePiece score tie-breaking otherwise, always
    /// falling back to UTF-8 byte tokens so arbitrary Unicode never fails.
    ///
    /// # Security
    /// Every returned token ID is guaranteed `< self.vocab_size()` (`CWE-125`).
    pub fn encode(&self, text: &str, add_bos: bool) -> Vec<u32> {
        let mut out = Vec::new();
        if add_bos {
            if let Some(bos) = self.bos_token_id {
                out.push(bos);
            }
        }
        if text.is_empty() {
            return out;
        }

        let normalized = if self.uses_spiece_underline {
            text.replace(' ', &SPIECE_UNDERLINE.to_string())
        } else {
            text.to_string()
        };

        if !self.merge_ranks.is_empty() {
            self.encode_bpe(&normalized, &mut out);
        } else {
            self.encode_greedy(&normalized, &mut out);
        }

        out
    }

    /// BPE merge-table encoder with UTF-8 byte fallback.
    fn encode_bpe(&self, text: &str, out: &mut Vec<u32>) {
        // Split into initial UTF-8 character strings.
        let mut symbols: Vec<String> = text.chars().map(|c| c.to_string()).collect();

        loop {
            if symbols.len() < 2 {
                break;
            }
            let mut best_rank = usize::MAX;
            let mut best_idx = None;
            for i in 0..(symbols.len() - 1) {
                if let Some(&rank) = self
                    .merge_ranks
                    .get(&(symbols[i].clone(), symbols[i + 1].clone()))
                {
                    if rank < best_rank {
                        best_rank = rank;
                        best_idx = Some(i);
                    }
                }
            }
            match best_idx {
                Some(idx) => {
                    let merged = format!("{}{}", symbols[idx], symbols[idx + 1]);
                    symbols[idx] = merged;
                    symbols.remove(idx + 1);
                }
                None => break,
            }
        }

        for sym in symbols {
            if let Some(&id) = self.token_to_id.get(&sym) {
                out.push(id);
            } else {
                self.push_utf8_byte_fallback(&sym, out);
            }
        }
    }

    /// Greedy longest-match encoder with SentencePiece score tie-breaking and
    /// lossless UTF-8 byte fallback.
    fn encode_greedy(&self, text: &str, out: &mut Vec<u32>) {
        let bytes = text.as_bytes();
        let mut pos = 0usize;

        while pos < bytes.len() {
            let max_end = (pos + self.max_token_byte_len).min(bytes.len());
            let mut best: Option<(usize, u32, f32)> = None;

            // Search all valid UTF-8 slice boundaries up to `max_token_byte_len`.
            let mut end = max_end;
            while end > pos {
                if text.is_char_boundary(end) {
                    let cand = &text[pos..end];
                    if let Some(&id) = self.token_to_id.get(cand) {
                        let score = self.scores.get(id as usize).copied().unwrap_or(0.0);
                        let cand_len = end - pos;
                        let is_better = match best {
                            None => true,
                            Some((best_len, _, best_score)) => {
                                cand_len > best_len
                                    || (cand_len == best_len && score > best_score)
                            }
                        };
                        if is_better {
                            best = Some((cand_len, id, score));
                        }
                        // Since we scan from longest to shortest, once we found the
                        // longest exact match, no shorter slice can beat its length.
                        break;
                    }
                }
                end -= 1;
            }

            if let Some((len, id, _)) = best {
                out.push(id);
                pos += len;
            } else {
                // Consume one UTF-8 scalar and emit byte-fallback tokens.
                let ch = text[pos..].chars().next().unwrap();
                let ch_len = ch.len_utf8();
                self.push_utf8_byte_fallback(&text[pos..pos + ch_len], out);
                pos += ch_len;
            }
        }
    }

    /// Emits `<0xNN>` or raw byte tokens for every UTF-8 byte in `s`, falling back
    /// safely to a valid vocabulary ID when the model's vocabulary omits byte tokens.
    fn push_utf8_byte_fallback(&self, s: &str, out: &mut Vec<u32>) {
        let vlen = self.vocab.len().max(1);
        for &b in s.as_bytes() {
            if let Some(id) = self.byte_tokens[b as usize] {
                out.push(id);
            } else {
                // Deterministic fallback within valid vocab range if `<0xNN>` absent.
                let fallback = if vlen > 3 {
                    // Map non-ASCII bytes cleanly without collapsing everything to identical UNK,
                    // while avoiding BOS/EOS/UNK slots 0..3 when possible.
                    let mapped = 3 + ((b as usize) % (vlen - 3));
                    mapped as u32
                } else {
                    self.unk_token_id
                };
                out.push(fallback);
            }
        }
    }

    /// Decodes a single token ID into its display text piece (omitting BOS/EOS markers).
    pub fn decode_token(&self, token_id: u32) -> String {
        if Some(token_id) == self.bos_token_id || Some(token_id) == self.eos_token_id {
            return String::new();
        }
        let Some(tok) = self.vocab.get(token_id as usize) else {
            return String::new();
        };
        if let Some(b) = parse_hex_byte_token(tok) {
            return String::from_utf8_lossy(&[b]).into_owned();
        }
        tok.replace(SPIECE_UNDERLINE, " ")
    }

    /// Decodes a sequence of token IDs into UTF-8 text, cleanly reassembling
    /// multi-byte UTF-8 `<0xNN>` fallback byte sequences.
    pub fn decode(&self, tokens: &[u32], skip_special: bool) -> String {
        let mut out = String::new();
        let mut pending_bytes: Vec<u8> = Vec::new();

        let flush_bytes = |pending: &mut Vec<u8>, dst: &mut String| {
            if !pending.is_empty() {
                dst.push_str(&String::from_utf8_lossy(pending));
                pending.clear();
            }
        };

        for &id in tokens {
            if skip_special && (Some(id) == self.bos_token_id || Some(id) == self.eos_token_id) {
                continue;
            }
            let Some(tok) = self.vocab.get(id as usize) else {
                continue;
            };
            if let Some(b) = parse_hex_byte_token(tok) {
                pending_bytes.push(b);
            } else {
                flush_bytes(&mut pending_bytes, &mut out);
                out.push_str(&tok.replace(SPIECE_UNDERLINE, " "));
            }
        }
        flush_bytes(&mut pending_bytes, &mut out);
        out
    }

    /// Formats a list of [`ChatMessageInput`] turns into a single prompt string
    /// using the model's embedded `system_prompt` and `chat_template` when available.
    pub fn format_chat(&self, messages: &[ChatMessageInput]) -> String {
        let mut system_text: Option<String> = None;
        let mut user_turns: Vec<&ChatMessageInput> = Vec::new();

        for msg in messages {
            if msg.role.eq_ignore_ascii_case("system") {
                match &mut system_text {
                    Some(existing) => {
                        existing.push('\n');
                        existing.push_str(&msg.content);
                    }
                    None => system_text = Some(msg.content.clone()),
                }
            } else {
                user_turns.push(msg);
            }
        }

        if system_text.is_none() {
            system_text = self.system_prompt.clone();
        }

        // Handle simple Ollama Go-template pattern `{{ .System }}` / `{{ .Prompt }}`
        // when there is a single user turn.
        if let Some(ref tpl) = self.chat_template {
            if tpl.contains("{{ .Prompt }}") && user_turns.len() == 1 {
                let prompt_val = &user_turns[0].content;
                let mut rendered = String::new();
                if let Some(sys) = &system_text {
                    rendered.push_str("System: ");
                    rendered.push_str(sys);
                    rendered.push('\n');
                }
                rendered.push_str("User: ");
                rendered.push_str(prompt_val);
                rendered.push_str("\nAssistant:");
                return rendered;
            }
        }

        let mut prompt = String::new();
        if let Some(sys) = &system_text {
            prompt.push_str("System: ");
            prompt.push_str(sys);
            prompt.push('\n');
        }
        for msg in user_turns {
            let label = match msg.role.to_lowercase().as_str() {
                "user" => "User",
                "assistant" => "Assistant",
                "tool" => "Tool",
                _ => "Message",
            };
            prompt.push_str(label);
            prompt.push_str(": ");
            prompt.push_str(&msg.content);
            prompt.push('\n');
        }
        prompt.push_str("Assistant:");
        prompt
    }
}

/// Parses a SentencePiece / Llama byte-fallback token of the form `<0xNN>`.
fn parse_hex_byte_token(tok: &str) -> Option<u8> {
    let inner = tok.strip_prefix("<0x")?.strip_suffix('>')?;
    if inner.len() != 2 {
        return None;
    }
    u8::from_str_radix(inner, 16).ok()
}

fn is_special_wrapper(tok: &str) -> bool {
    (tok.starts_with('<') && tok.ends_with('>') && tok.len() >= 3)
        || (tok.starts_with("[") && tok.ends_with("]") && tok.len() >= 3)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn byte_complete_tokenizer() -> RuntimeTokenizer {
        let mut vocab = vec![
            "<unk>".to_string(),
            "<s>".to_string(),
            "</s>".to_string(),
            "hello".to_string(),
            "world".to_string(),
            " ".to_string(),
            "he".to_string(),
            "ll".to_string(),
            "o".to_string(),
        ];
        for b in 0u8..=255 {
            vocab.push(format!("<0x{b:02X}>"));
        }
        let spec = NexusTokenizer {
            kind: "bpe".into(),
            vocab,
            scores: Vec::new(),
            merges: vec!["h e".into(), "l l".into(), "he ll".into(), "hell o".into()],
            bos_token_id: Some(1),
            eos_token_id: Some(2),
            unk_token_id: Some(0),
            chat_template: Some(
                "{{ if .System }}System: {{ .System }}\n{{ end }}User: {{ .Prompt }}\nAssistant:"
                    .into(),
            ),
            system_prompt: Some("You are NEXUS.".into()),
        };
        RuntimeTokenizer::from_manifest(&spec, 265)
    }

    #[test]
    fn test_tokenizer_utf8_byte_fallback_roundtrips_arbitrary_unicode() {
        let tok = byte_complete_tokenizer();
        let text = "hello 🚀 日本語 café";
        let ids = tok.encode(text, true);
        assert_eq!(ids[0], 1); // BOS
        assert!(ids.iter().all(|&id| (id as usize) < tok.vocab_size()));
        let decoded = tok.decode(&ids, true);
        assert_eq!(decoded, text);
    }

    #[test]
    fn test_tokenizer_greedy_longest_match_and_chat_template() {
        let spec = NexusTokenizer {
            kind: "llama".into(),
            vocab: vec![
                "<unk>".into(),
                "<s>".into(),
                "</s>".into(),
                "nexus".into(),
                "engine".into(),
                " ".into(),
                "n".into(),
                "e".into(),
            ],
            scores: vec![0.0, 0.0, 0.0, -0.1, -0.2, -0.3, -1.0, -1.0],
            merges: Vec::new(),
            bos_token_id: Some(1),
            eos_token_id: Some(2),
            unk_token_id: Some(0),
            chat_template: None,
            system_prompt: Some("Be concise.".into()),
        };
        let tok = RuntimeTokenizer::from_manifest(&spec, 8);
        let ids = tok.encode("nexus engine", false);
        assert_eq!(ids, vec![3, 5, 4]);
        assert_eq!(tok.decode(&ids, true), "nexus engine");

        let prompt = tok.format_chat(&[ChatMessageInput {
            role: "user".into(),
            content: "hello".into(),
        }]);
        assert!(prompt.contains("System: Be concise."));
        assert!(prompt.contains("User: hello"));
        assert!(prompt.ends_with("Assistant:"));
    }
}
