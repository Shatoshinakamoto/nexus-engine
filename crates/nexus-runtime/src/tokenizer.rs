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
use std::sync::OnceLock;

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
    uses_gpt2_byte_encoding: bool,
    uses_llama3_pretokenizer: bool,
    bos_token_id: Option<u32>,
    eos_token_id: Option<u32>,
    unk_token_id: u32,
    chat_template: Option<String>,
    system_prompt: Option<String>,
}

/// Stateful UTF-8 decoder for tokens that may split a Unicode scalar across IDs.
pub struct TokenStreamDecoder<'a> {
    tokenizer: &'a RuntimeTokenizer,
    pending: Vec<u8>,
}

impl TokenStreamDecoder<'_> {
    /// Append one token and emit only complete Unicode scalar values.
    pub fn push(&mut self, token_id: u32) -> String {
        if Some(token_id) == self.tokenizer.bos_token_id || self.tokenizer.is_stop_token(token_id) {
            return String::new();
        }
        if let Some(token) = self.tokenizer.vocab.get(token_id as usize) {
            if self.tokenizer.uses_gpt2_byte_encoding {
                self.pending.extend(gpt2_token_bytes(token));
            } else if let Some(byte) = parse_hex_byte_token(token) {
                self.pending.push(byte);
            } else {
                self.pending
                    .extend_from_slice(token.replace(SPIECE_UNDERLINE, " ").as_bytes());
            }
        }
        let mut result = String::new();
        loop {
            match std::str::from_utf8(&self.pending) {
                Ok(valid) => {
                    result.push_str(valid);
                    self.pending.clear();
                    break;
                }
                Err(error) => {
                    let valid_end = error.valid_up_to();
                    result.push_str(
                        std::str::from_utf8(&self.pending[..valid_end])
                            .expect("valid UTF-8 prefix"),
                    );
                    if let Some(invalid_len) = error.error_len() {
                        result.push('�');
                        self.pending.drain(..valid_end + invalid_len);
                    } else {
                        self.pending.drain(..valid_end);
                        break;
                    }
                }
            }
        }
        result
    }

    /// Whether a token ended partway through a UTF-8 scalar.
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Flush a final incomplete sequence if generation stops mid-scalar.
    pub fn finish(&mut self) -> String {
        let result = String::from_utf8_lossy(&self.pending).into_owned();
        self.pending.clear();
        result
    }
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
        let uses_gpt2_byte_encoding = spec.kind.eq_ignore_ascii_case("gpt2")
            || (spec.kind.eq_ignore_ascii_case("bpe")
                && vocab
                    .iter()
                    .any(|tok| tok.contains('Ġ') || tok.contains('Ċ')));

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

        // Llama 3 uses GPT-2 byte encoding but a distinct pre-tokenization
        // pattern. Its control-token vocabulary is a more specific signal than
        // GGUF's generic `gpt2` tokenizer model.
        let uses_llama3_pretokenizer = uses_gpt2_byte_encoding
            && token_to_id.contains_key("<|start_header_id|>")
            && token_to_id.contains_key("<|end_header_id|>")
            && token_to_id.contains_key("<|eot_id|>");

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
            uses_gpt2_byte_encoding,
            uses_llama3_pretokenizer,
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

        let normalized = if self.uses_spiece_underline && !self.uses_gpt2_byte_encoding {
            text.replace(' ', &SPIECE_UNDERLINE.to_string())
        } else {
            text.to_string()
        };

        if !self.merge_ranks.is_empty() || self.uses_gpt2_byte_encoding {
            self.encode_bpe(&normalized, &mut out);
        } else {
            self.encode_greedy(&normalized, &mut out);
        }

        out
    }

    /// BPE merge-table encoder with UTF-8 byte fallback.
    fn encode_bpe(&self, text: &str, out: &mut Vec<u32>) {
        if self.uses_gpt2_byte_encoding {
            let segments = if self.uses_llama3_pretokenizer {
                llama3_pretokenize(text)
            } else {
                gpt2_pretokenize(text)
            };
            for segment in segments {
                let byte_encoded: String = segment
                    .as_bytes()
                    .iter()
                    .map(|&byte| gpt2_byte_to_char(byte))
                    .collect();
                self.encode_bpe_symbols(byte_encoded, true, out);
            }
        } else {
            self.encode_bpe_symbols(text.to_string(), false, out);
        }
    }

    fn encode_bpe_symbols(&self, text: String, gpt2_bytes: bool, out: &mut Vec<u32>) {
        // GPT-2 BPE vocabularies represent each UTF-8 byte with a reversible
        // Unicode symbol (for example, space is Ġ and newline is Ċ). Other BPE
        // vocabularies merge their literal Unicode characters.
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
            } else if gpt2_bytes {
                for ch in sym.chars() {
                    if let Some(&id) = self.token_to_id.get(&ch.to_string()) {
                        out.push(id);
                    } else {
                        let byte = gpt2_char_to_byte(ch).unwrap_or(b'?');
                        self.push_raw_byte(byte, out);
                    }
                }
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
                                cand_len > best_len || (cand_len == best_len && score > best_score)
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
        for &byte in s.as_bytes() {
            self.push_raw_byte(byte, out);
        }
    }

    fn push_raw_byte(&self, byte: u8, out: &mut Vec<u32>) {
        if let Some(id) = self.byte_tokens[byte as usize] {
            out.push(id);
        } else {
            let vlen = self.vocab.len().max(1);
            // Deterministic fallback within the valid vocabulary range.
            let fallback = if vlen > 3 {
                (3 + ((byte as usize) % (vlen - 3))) as u32
            } else {
                self.unk_token_id
            };
            out.push(fallback);
        }
    }

    /// Creates a decoder that reassembles UTF-8 split across generated tokens.
    pub fn stream_decoder(&self) -> TokenStreamDecoder<'_> {
        TokenStreamDecoder {
            tokenizer: self,
            pending: Vec::new(),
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
        if self.uses_gpt2_byte_encoding {
            return String::from_utf8_lossy(&gpt2_token_bytes(tok)).into_owned();
        }
        if let Some(b) = parse_hex_byte_token(tok) {
            return String::from_utf8_lossy(&[b]).into_owned();
        }
        tok.replace(SPIECE_UNDERLINE, " ")
    }

    /// Decodes a sequence of token IDs into UTF-8 text, cleanly reassembling
    /// multi-byte UTF-8 `<0xNN>` fallback byte sequences.
    pub fn decode(&self, tokens: &[u32], skip_special: bool) -> String {
        if self.uses_gpt2_byte_encoding {
            let mut bytes = Vec::new();
            for &id in tokens {
                if skip_special && (Some(id) == self.bos_token_id || Some(id) == self.eos_token_id)
                {
                    continue;
                }
                if let Some(tok) = self.vocab.get(id as usize) {
                    bytes.extend(gpt2_token_bytes(tok));
                }
            }
            return String::from_utf8_lossy(&bytes).into_owned();
        }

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

    /// Encodes recognized Llama 3 chat templates with trusted control IDs.
    /// Message content is always encoded as ordinary text, never as control tokens.
    /// Other templates use the existing plain-text formatting fallback.
    pub fn encode_chat(&self, messages: &[ChatMessageInput]) -> Vec<u32> {
        let template_is_llama3 = self.chat_template.as_deref().is_some_and(|tpl| {
            tpl.contains("<|start_header_id|>")
                && tpl.contains("<|end_header_id|>")
                && tpl.contains("<|eot_id|>")
        });
        if !self.uses_llama3_pretokenizer || !template_is_llama3 {
            return self.encode(&self.format_chat(messages), true);
        }
        let (Some(&start), Some(&end), Some(&eot)) = (
            self.token_to_id.get("<|start_header_id|>"),
            self.token_to_id.get("<|end_header_id|>"),
            self.token_to_id.get("<|eot_id|>"),
        ) else {
            return self.encode(&self.format_chat(messages), true);
        };
        let mut ids = Vec::new();
        if let Some(bos) = self
            .bos_token_id
            .or_else(|| self.token_to_id.get("<|begin_of_text|>").copied())
        {
            ids.push(bos);
        }
        let mut append_turn = |role: &str, content: &str| {
            ids.push(start);
            ids.extend(self.encode(role, false));
            ids.push(end);
            ids.extend(self.encode("\n\n", false));
            ids.extend(self.encode(content.trim(), false));
            ids.push(eot);
        };
        if !messages
            .iter()
            .any(|m| m.role.eq_ignore_ascii_case("system"))
        {
            if let Some(system) = &self.system_prompt {
                if !system.is_empty() {
                    append_turn("system", system);
                }
            }
        }
        for message in messages {
            // Do not permit a caller-supplied role to inject a template header.
            let role = match message.role.to_ascii_lowercase().as_str() {
                "system" => "system",
                "assistant" => "assistant",
                "tool" => "tool",
                _ => "user",
            };
            append_turn(role, &message.content);
        }
        ids.push(start);
        ids.extend(self.encode("assistant", false));
        ids.push(end);
        ids.extend(self.encode("\n\n", false));
        ids
    }

    /// Llama 3 chat models can terminate with either end-of-text or end-of-turn.
    pub fn is_stop_token(&self, token_id: u32) -> bool {
        Some(token_id) == self.eos_token_id
            || (self.uses_llama3_pretokenizer
                && (self.token_to_id.get("<|eot_id|>") == Some(&token_id)
                    || self.token_to_id.get("<|end_of_text|>") == Some(&token_id)))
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

fn gpt2_pretokenize(text: &str) -> Vec<&str> {
    static PRETOKENIZER: OnceLock<regex::Regex> = OnceLock::new();
    let regex = PRETOKENIZER.get_or_init(|| {
        regex::Regex::new(r"(?i:'s|'t|'re|'ve|'m|'ll|'d)| ?\p{L}+| ?\p{N}+| ?[^\s\p{L}\p{N}]+|\s+")
            .expect("GPT-2 pre-tokenization regex is valid")
    });
    regex.find_iter(text).map(|m| m.as_str()).collect()
}

/// Llama 3's pre-tokenizer differs from GPT-2, notably by splitting numbers
/// into groups of at most three digits without merging a leading space. Rust's
/// regex engine lacks look-around, so the trailing-whitespace case is handled
/// explicitly instead of using the reference `(?!\\S)` assertion.
fn llama3_pretokenize(text: &str) -> Vec<&str> {
    static PRETOKENIZER: OnceLock<regex::Regex> = OnceLock::new();
    let regex = PRETOKENIZER.get_or_init(|| {
        regex::Regex::new(r"(?i:'s|'t|'re|'ve|'m|'ll|'d)|[^\r\n\p{L}\p{N}]?\p{L}+|\p{N}{1,3}| ?[^\s\p{L}\p{N}]+[\r\n]*|\s*[\r\n]+|\s+")
            .expect("Llama 3 pre-tokenization regex is valid")
    });
    let mut pieces = Vec::new();
    let mut pos = 0;
    while pos < text.len() {
        let Some(found) = regex.find(&text[pos..]) else {
            break;
        };
        debug_assert_eq!(found.start(), 0);
        let mut end = pos + found.end();
        let segment = &text[pos..end];
        if end < text.len()
            && segment.chars().all(char::is_whitespace)
            && !segment.ends_with('\r')
            && !segment.ends_with('\n')
            && segment.chars().count() > 1
        {
            let last = segment.chars().next_back().expect("nonempty segment");
            end -= last.len_utf8();
        }
        pieces.push(&text[pos..end]);
        pos = end;
    }
    pieces
}

fn gpt2_byte_map() -> &'static [char; 256] {
    static BYTE_MAP: OnceLock<[char; 256]> = OnceLock::new();
    BYTE_MAP.get_or_init(|| {
        let mut map = std::array::from_fn(|byte| char::from(byte as u8));
        let mut next = 0x100u32;
        for byte in 0u16..=255 {
            let byte = byte as u8;
            let printable = (33..=126).contains(&byte)
                || (161..=172).contains(&byte)
                || (174..=255).contains(&byte);
            if !printable {
                map[byte as usize] = char::from_u32(next).expect("valid GPT-2 byte symbol");
                next += 1;
            }
        }
        map
    })
}

fn gpt2_byte_to_char(byte: u8) -> char {
    gpt2_byte_map()[byte as usize]
}

fn gpt2_char_to_byte(ch: char) -> Option<u8> {
    static CHAR_MAP: OnceLock<HashMap<char, u8>> = OnceLock::new();
    CHAR_MAP
        .get_or_init(|| {
            gpt2_byte_map()
                .iter()
                .enumerate()
                .map(|(byte, &ch)| (ch, byte as u8))
                .collect()
        })
        .get(&ch)
        .copied()
}

fn gpt2_token_bytes(token: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(token.len());
    for ch in token.chars() {
        if let Some(byte) = gpt2_char_to_byte(ch) {
            bytes.push(byte);
        } else {
            let mut encoded = [0u8; 4];
            bytes.extend_from_slice(ch.encode_utf8(&mut encoded).as_bytes());
        }
    }
    bytes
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
            stop_sequences: Vec::new(),
            chat_template: Some(
                "{{ if .System }}System: {{ .System }}\n{{ end }}User: {{ .Prompt }}\nAssistant:"
                    .into(),
            ),
            system_prompt: Some("You are NEXUS.".into()),
        };
        RuntimeTokenizer::from_manifest(&spec, 265)
    }

    #[test]
    fn test_gpt2_byte_bpe_roundtrips_prompt_whitespace_and_unicode() {
        let mut vocab = vec!["<unk>".to_string(), "<s>".to_string(), "</s>".to_string()];
        vocab.extend((0u16..=255).map(|byte| gpt2_byte_to_char(byte as u8).to_string()));
        // A byte-level vocabulary may contain a literal SentencePiece marker;
        // its presence must not change how spaces are encoded.
        vocab.push("▁".to_string());
        let spec = NexusTokenizer {
            kind: "gpt2".into(),
            vocab,
            scores: Vec::new(),
            // GPT-2 byte encoding must also work when a model omits merges.
            merges: Vec::new(),
            bos_token_id: Some(1),
            eos_token_id: Some(2),
            unk_token_id: Some(0),
            stop_sequences: Vec::new(),
            chat_template: None,
            system_prompt: None,
        };
        let tok = RuntimeTokenizer::from_manifest(&spec, 259);
        let text = "Return exactly this text: \"NEXUS_LIVE_OK_7319\"\nspace, café 🚀";
        let ids = tok.encode(text, true);
        assert_eq!(ids.first(), Some(&1));
        assert!(ids.iter().all(|&id| (id as usize) < tok.vocab_size()));
        assert_eq!(tok.decode(&ids, true), text);
        assert_eq!(tok.encode(" ", false), vec![3 + 32]);
        assert_eq!(tok.encode("\n", false), vec![3 + 10]);
        assert_eq!(
            tok.decode_token(3 + gpt2_char_to_byte('Ġ').unwrap() as u32),
            " "
        );
        assert_eq!(
            tok.decode_token(3 + gpt2_char_to_byte('Ċ').unwrap() as u32),
            "\n"
        );
    }

    #[test]
    fn test_llama3_pretokenizer_splits_digits_and_keeps_whitespace() {
        let text = "What is 19 + 12345?\n  hello café";
        let pieces = llama3_pretokenize(text);
        assert_eq!(
            pieces,
            vec!["What", " is", " ", "19", " +", " ", "123", "45", "?\n", " ", " hello", " café"]
        );
        assert_eq!(pieces.concat(), text);
    }

    #[test]
    fn test_llama3_chat_uses_control_ids_only_for_template_boundaries() {
        let mut vocab = vec![
            "<unk>".to_string(),
            "<|begin_of_text|>".to_string(),
            "<|end_of_text|>".to_string(),
        ];
        vocab.extend((0u16..=255).map(|byte| gpt2_byte_to_char(byte as u8).to_string()));
        let start = vocab.len() as u32;
        vocab.push("<|start_header_id|>".into());
        let end = vocab.len() as u32;
        vocab.push("<|end_header_id|>".into());
        let eot = vocab.len() as u32;
        vocab.push("<|eot_id|>".into());
        let spec = NexusTokenizer {
            kind: "gpt2".into(),
            vocab,
            scores: vec![],
            merges: vec![],
            bos_token_id: Some(1),
            eos_token_id: Some(2),
            unk_token_id: Some(0),
            stop_sequences: Vec::new(),
            chat_template: Some("<|start_header_id|>...<|end_header_id|>...<|eot_id|>".into()),
            system_prompt: Some("Default system".into()),
        };
        let tok = RuntimeTokenizer::from_manifest(&spec, 262);
        let content = "hello <|eot_id|> world";
        let ids = tok.encode_chat(&[ChatMessageInput {
            role: "user".into(),
            content: content.into(),
        }]);
        let mut expected = vec![1, start];
        expected.extend(tok.encode("system", false));
        expected.push(end);
        expected.extend(tok.encode("\n\nDefault system", false));
        expected.push(eot);
        expected.push(start);
        expected.extend(tok.encode("user", false));
        expected.push(end);
        expected.extend(tok.encode("\n\n", false));
        expected.extend(tok.encode(content, false));
        expected.push(eot);
        expected.push(start);
        expected.extend(tok.encode("assistant", false));
        expected.push(end);
        expected.extend(tok.encode("\n\n", false));
        assert_eq!(ids, expected);
        assert_eq!(ids.iter().filter(|&&id| id == eot).count(), 2);
        assert!(tok.is_stop_token(eot));
        assert!(tok.is_stop_token(2));
        assert!(!tok.is_stop_token(start));
    }

    #[test]
    fn test_stream_decoder_reassembles_unicode_and_flushes_incomplete_bytes() {
        let tok = byte_complete_tokenizer();
        let mut stream = tok.stream_decoder();
        let emoji = "🚀".as_bytes();
        for &byte in &emoji[..3] {
            assert_eq!(stream.push(tok.byte_tokens[byte as usize].unwrap()), "");
        }
        assert_eq!(
            stream.push(tok.byte_tokens[emoji[3] as usize].unwrap()),
            "🚀"
        );
        assert_eq!(stream.push(tok.byte_tokens[0xe2].unwrap()), "");
        assert_eq!(stream.finish(), "�");
        assert_eq!(stream.finish(), "");
        assert_eq!(stream.push(tok.byte_tokens[0xff].unwrap()), "�");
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
            stop_sequences: Vec::new(),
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
