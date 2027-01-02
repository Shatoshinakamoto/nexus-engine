// =============================================================================
// Security references in this file: CWE-20, CWE-400, CWE-532, CWE-59, CWE-754 (cited in the comments below).
//
// File: crates/nexus-runtime/src/image_diffusion_sana/text.rs
// @security CWE-400 (bounded prompt and files), CWE-532 (the prompt is never logged), CWE-754 (fail closed)
// Purpose: LTX-E31 step 1: turns a prompt into the text states Sana-Sprint was trained on: the final hidden states
//          of the language model Gemma 2 2B, run by the runtime's own text engine.
// How:     the model reads a fixed instruction followed by the prompt. Only the states of the first token and of
//          the prompt's tokens reach the picture model. The instruction (about 200 tokens) is the same for every
//          prompt, so its keys and values are computed once at load and every prompt starts from a copy of them.
//          The weights are held in the engine's 8-bit form (about 2.6 GB), half of what the file holds.
// Inputs:  the folders `text_encoder` and `tokenizer` of a Sana folder; prompts (untrusted).
// Outputs: `[tokens, 2304]` states, row by row.
// Trust boundary: prompts come from a client; weights, config and tokenizer from disk (untrusted data).
// Security controls:
//   - CWE-400: tokenizer file and prompt sizes are capped; at most 300 tokens reach the picture model.
//   - CWE-59: a symlinked tokenizer file is refused.
//   - CWE-20: only a Gemma 2 text model of the expected width is accepted.
//   - CWE-532 / CWE-209: neither the prompt nor a path appears in a log line or an error.
//   - CWE-74: the prompt is encoded as plain text; words that look like control tokens stay what the reference
//     makes of them, and nothing is generated from them (the model only reads).
// Credits: the instruction text is part of the Sana project (NVIDIA, Apache-2.0) and is needed word for word,
//   because the picture model was trained with it.
// Dependencies: the runtime's own engine; tokenizers (already in the workspace).
// =============================================================================

use std::path::Path;

use tokenizers::Tokenizer;

use super::transformer::MAX_TEXT_TOKENS;
use crate::engine::{InferenceState, NexusEngine};

/// What the language model reads in front of every prompt (Sana, Apache-2.0; see the header).
const INSTRUCTION: &str = "\
Given a user prompt, generate an 'Enhanced prompt' that provides detailed visual descriptions suitable for image \
generation. Evaluate the level of detail in the user prompt:
- If the prompt is simple, focus on adding specifics about colors, shapes, sizes, textures, and spatial relationships \
to create vivid and concrete scenes.
- If the prompt is already detailed, refine and enhance the existing details slightly without overcomplicating.
Here are examples of how to transform or refine prompts:
- User Prompt: A cat sleeping -> Enhanced: A small, fluffy white cat curled up in a round shape, sleeping peacefully \
on a warm sunny windowsill, surrounded by pots of blooming red flowers.
- User Prompt: A busy city street -> Enhanced: A bustling city street scene at dusk, featuring glowing street lamps, \
a diverse crowd of people in colorful clothing, and a double-decker bus passing by towering glass skyscrapers.
Please generate only the enhanced description for the prompt below and avoid including any additional commentary or \
evaluations:
User Prompt: ";

/// Largest tokenizer file accepted (Gemma's is 34 MB; CWE-400).
const MAX_TOKENIZER_BYTES: u64 = 64 * 1024 * 1024;
/// Longest prompt in bytes; the route's own limit is lower (CWE-400).
const MAX_PROMPT_BYTES: usize = 16 * 1024;

/// A fixed error code: no path, no prompt (CWE-209, CWE-532).
fn failed(_: impl std::fmt::Display) -> String {
    "text-encoder-failed".into()
}

/// The text encoder.
pub struct TextEncoder {
    engine: NexusEngine,
    tokenizer: Tokenizer,
    /// The instruction's tokens that every prompt shares.
    start: Vec<u32>,
    /// The engine's state after `start`.
    after_start: InferenceState,
    /// The first token's hidden state.
    first: Vec<f32>,
}

impl TextEncoder {
    /// Loads the tokenizer and the language model of the Sana folder `dir` and reads the instruction once.
    ///
    /// # Errors
    /// Fixed codes for a missing, oversized or linked file, and for a model that is not Gemma 2 with states of
    /// `width` numbers.
    pub fn load(dir: &Path, width: usize) -> Result<Self, String> {
        let file = dir.join("tokenizer").join("tokenizer.json");
        // SECURITY: a regular file of bounded size, not a link (CWE-59, CWE-400).
        let meta = std::fs::symlink_metadata(&file).map_err(|_| "tokenizer-missing".to_string())?;
        if !meta.file_type().is_file() || meta.len() > MAX_TOKENIZER_BYTES {
            return Err("tokenizer-too-large-or-not-a-file".into());
        }
        let bytes = std::fs::read(&file).map_err(|_| "tokenizer-unreadable".to_string())?;
        let mut tokenizer =
            Tokenizer::from_bytes(bytes).map_err(|_| "tokenizer-invalid".to_string())?;
        // The file may ask for padding or cutting; this engine does both itself.
        tokenizer.with_padding(None);
        tokenizer
            .with_truncation(None)
            .map_err(|_| "tokenizer-invalid".to_string())?;

        let engine = NexusEngine::load_universal(dir.join("text_encoder"), None).map_err(failed)?;
        let arch = &engine.manifest().architecture;
        // SECURITY: another model would load and paint noise; refuse it by name (CWE-20, CWE-754).
        if arch.family != "gemma2" || arch.hidden_size != width {
            return Err("text-encoder-is-not-gemma-2".into());
        }
        let vocabulary = arch.vocab_size;

        let mut start = encode(&tokenizer, INSTRUCTION, vocabulary)?;
        // The last token (a space) can join the prompt's first word, so it belongs to the prompt.
        start.pop();
        let mut after_start = engine.new_state().map_err(failed)?;
        let first = engine
            .final_hidden_states(&start, 0, &mut after_start)
            .map_err(failed)?
            .swap_remove(0);
        Ok(Self {
            engine,
            tokenizer,
            start,
            after_start,
            first,
        })
    }

    /// The states of `prompt`: the first token's, then one per prompt token.
    ///
    /// # Errors
    /// A fixed code for an empty or oversized prompt, and when the engine fails.
    pub fn encode(&self, prompt: &str) -> Result<Vec<f32>, String> {
        // The reference trims and lower-cases every prompt.
        let prompt = prompt.trim().to_lowercase();
        if prompt.is_empty() || prompt.len() > MAX_PROMPT_BYTES {
            return Err("prompt-length-invalid".into());
        }
        let vocabulary = self.engine.manifest().architecture.vocab_size;
        let ids = encode(
            &self.tokenizer,
            &format!("{INSTRUCTION}{prompt}"),
            vocabulary,
        )?;
        // SECURITY: the shared part must be the one the kept state was computed from (CWE-754).
        let Some(own) = ids.strip_prefix(self.start.as_slice()) else {
            return Err("text-encoder-failed".into());
        };
        let own = &own[..own.len().min(MAX_TEXT_TOKENS - 1)];
        let mut state = self.after_start.clone();
        let rows = self
            .engine
            .final_hidden_states(own, self.start.len(), &mut state)
            .map_err(failed)?;
        let mut states = self.first.clone();
        states.extend(rows.into_iter().flatten());
        Ok(states)
    }
}

/// The tokens of `text` with the start token in front.
///
/// SECURITY: every id must exist in the model (CWE-125), because the tokenizer is a file of its own.
fn encode(tokenizer: &Tokenizer, text: &str, vocabulary: usize) -> Result<Vec<u32>, String> {
    let ids = tokenizer
        .encode(text, true)
        .map_err(failed)?
        .get_ids()
        .to_vec();
    if ids.is_empty() || ids.iter().any(|&i| i as usize >= vocabulary) {
        return Err("tokenizer-does-not-fit-the-model".into());
    }
    Ok(ids)
}
