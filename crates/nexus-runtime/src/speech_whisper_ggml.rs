// =============================================================================
// File: crates/nexus-runtime/src/speech_whisper_ggml.rs
// @security CWE-20, CWE-125, CWE-190, CWE-400; NIST SI-10, SI-7; OWASP ASVS V5, V12: see "Security" below.
// Purpose: NFL-7: reads a whisper.cpp model file (`ggml-tiny.bin`, `ggml-base.en-q5_1.bin`, ...) so that the native
//          speech recogniser runs it without converting. The single file holds what a Hugging Face folder keeps in
//          three: sizes, word list and weights.
// Inputs:  the file's bytes (UNTRUSTED), already size-capped by the caller.
// Outputs: the `Config`, the weights under their Hugging Face names, and a decode-only tokenizer.
// Format:  magic, eleven i32 sizes, the mel filter table, the word list, then tensors one after another without padding
//          (whisper.cpp `whisper_model_load`, MIT; clean-room reader of the documented layout).
// Security:
//   - CWE-125 / CWE-190: one bounds-checked cursor; all sizes are range-checked and multiplied with overflow checks.
//   - CWE-400: layer, word and tensor counts are capped; nothing is allocated from a size the file cannot back.
//   - CWE-20: an unknown tensor name, a repeated tensor, an unknown element type or a missing weight is refused.
// Dependencies: candle (tensors), tokenizers (byte-level decoder), nexus-ollama (`dequantize`, the engine's own decoder
//          of GGML block types, so Q4/Q5/Q8 files work too). No new crate.
// =============================================================================

use std::collections::HashMap;

use candle_core::{Device, Tensor};
use candle_transformers::models::whisper::{Config, EOT_TOKEN};
use nexus_ollama::quant::{dequantize, GgmlType};
use tokenizers::models::bpe::BPE;
use tokenizers::{AddedToken, Tokenizer};

/// `ggml` as the little-endian number whisper.cpp writes.
const MAGIC: u32 = 0x6767_6d6c;
/// Language codes in token order (openai/whisper `tokenizer.py` LANGUAGES, MIT); a file has the first 99 or all 100.
const LANGUAGES: &str = "en zh de es ru ko fr ja pt tr pl ca nl ar sv it id hi fi vi he uk el ms cs ro da hu ta no th \
ur hr bg lt la mi ml cy sk te fa lv bn sr az sl kn et mk br eu is hy ne mn bs kk sq sw gl mr pa si km sn yo so af oc \
ka be tg sd gu am yi lo uz fo ht ps tk nn mt sa lb my bo tl mg as tt haw ln ha ba jw su yue";

/// The three parts a load needs.
pub(crate) struct GgmlWhisper {
    pub config: Config,
    pub weights: HashMap<String, Tensor>,
    pub tokenizer: Tokenizer,
}

/// Bounds-checked reader.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        // SECURITY: never past the end of the file, no overflow (CWE-125, CWE-190).
        let end = self
            .pos
            .checked_add(len)
            .filter(|&e| e <= self.data.len())
            .ok_or("ggml-truncated")?;
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A size between 1 and `max`.
    fn size(&mut self, max: usize) -> Result<usize, String> {
        let v = self.u32()? as usize;
        if (1..=max).contains(&v) {
            Ok(v)
        } else {
            Err("ggml-size-out-of-range".into())
        }
    }
}

/// True when `head` starts like a whisper.cpp file.
pub(crate) fn has_ggml_magic(head: &[u8]) -> bool {
    head.starts_with(&MAGIC.to_le_bytes())
}

/// The Hugging Face name of an OpenAI Whisper tensor, or `None` for a name Whisper does not have.
fn hf_name(name: &str) -> Option<String> {
    let (side, rest) = name.split_once('.')?;
    if !matches!(side, "encoder" | "decoder") {
        return None;
    }
    let mapped = match rest {
        "positional_embedding" => "embed_positions.weight".to_string(),
        "token_embedding.weight" if side == "decoder" => "embed_tokens.weight".to_string(),
        "conv1.weight" | "conv1.bias" | "conv2.weight" | "conv2.bias" if side == "encoder" => {
            rest.to_string()
        }
        _ => {
            let (module, kind) = rest.rsplit_once('.')?;
            if !matches!(kind, "weight" | "bias") {
                return None;
            }
            match (side, module) {
                ("encoder", "ln_post") | ("decoder", "ln") => format!("layer_norm.{kind}"),
                _ => {
                    let (layer, part) = module.strip_prefix("blocks.")?.split_once('.')?;
                    let layer: usize = layer.parse().ok()?;
                    let part = match part {
                        "attn_ln" => "self_attn_layer_norm".to_string(),
                        "cross_attn_ln" => "encoder_attn_layer_norm".to_string(),
                        "mlp_ln" => "final_layer_norm".to_string(),
                        "mlp.0" => "fc1".to_string(),
                        "mlp.2" => "fc2".to_string(),
                        _ => {
                            let (attn, proj) = part.split_once('.')?;
                            let attn = match attn {
                                "attn" => "self_attn",
                                "cross_attn" => "encoder_attn",
                                _ => return None,
                            };
                            let proj = match proj {
                                "query" => "q_proj",
                                "key" => "k_proj",
                                "value" => "v_proj",
                                "out" => "out_proj",
                                _ => return None,
                            };
                            format!("{attn}.{proj}")
                        }
                    };
                    format!("layers.{layer}.{part}.{kind}")
                }
            }
        }
    };
    Some(format!("model.{side}.{mapped}"))
}

/// The printable character GPT-2's byte-level vocabulary uses for each byte.
fn byte_chars() -> Vec<char> {
    let plain = |b: u32| matches!(b, 0x21..=0x7e | 0xa1..=0xac | 0xae..=0xff);
    let mut next = 256u32;
    (0..256u32)
        .map(|b| {
            let c = if plain(b) {
                b
            } else {
                next += 1;
                next - 1
            };
            char::from_u32(c).unwrap_or('?')
        })
        .collect()
}

/// The names of the tokens after the word list, in order.
fn special_tokens(vocab: usize) -> Result<Vec<String>, String> {
    let multilingual = vocab >= 51_865;
    // The same count whisper.cpp derives; English-only files reserve the 99 language slots too.
    let languages = vocab
        .checked_sub(51_765 + usize::from(multilingual))
        .filter(|n| (99..=100).contains(n))
        .ok_or("ggml-vocab-unsupported")?;
    let mut names = vec![EOT_TOKEN.to_string(), "<|startoftranscript|>".into()];
    names.extend(
        LANGUAGES
            .split_whitespace()
            .take(languages)
            .map(|l| format!("<|{l}|>")),
    );
    names.extend(
        [
            "<|translate|>",
            "<|transcribe|>",
            "<|startoflm|>",
            "<|startofprev|>",
            "<|nospeech|>",
            "<|notimestamps|>",
        ]
        .map(String::from),
    );
    Ok(names)
}

/// Builds the tokenizer from the file's word list. It only has to name and decode tokens: speech recognition never
/// encodes text, and the file does not hold the merge rules that encoding would need.
fn build_tokenizer(words: Vec<Vec<u8>>, vocab: usize) -> Result<Tokenizer, String> {
    let first_special = if vocab >= 51_865 { 50_257 } else { 50_256 };
    if words.len() < first_special {
        return Err("ggml-word-list-short".into());
    }
    let chars = byte_chars();
    let mut ids = tokenizers::models::bpe::Vocab::default();
    for (id, w) in words.iter().take(first_special).enumerate() {
        let mut key: String = w.iter().map(|b| chars[usize::from(*b)]).collect();
        // An empty or repeated word still needs its id, under a name no text can produce.
        if key.is_empty() || ids.contains_key(&key) {
            key = format!("<|unused {id}|>");
        }
        ids.insert(key, id as u32);
    }
    let special = special_tokens(vocab)?;
    let added: Vec<AddedToken> = special
        .iter()
        .map(|n| AddedToken::from(n.clone(), true))
        .collect();
    for (i, n) in special.iter().enumerate() {
        ids.insert(n.clone(), (first_special + i) as u32);
    }
    let bpe = BPE::builder()
        .vocab_and_merges(ids, Vec::new())
        .build()
        .map_err(|_| "ggml-word-list-invalid".to_string())?;
    let mut t = Tokenizer::new(bpe);
    t.with_decoder(Some(tokenizers::decoders::byte_level::ByteLevel::default()));
    t.add_special_tokens(added)
        .map_err(|_| "ggml-word-list-invalid".to_string())?;
    Ok(t)
}

/// The tokens Whisper must not write (sound marks, brackets, speaker tags), found the way openai/whisper's
/// `non_speech_tokens` does. The file does not list them; a Hugging Face folder has them in `config.json`.
fn suppressed(words: &[Vec<u8>], limit: usize) -> Vec<u32> {
    let ids: HashMap<&[u8], u32> = words
        .iter()
        .take(limit)
        .enumerate()
        .map(|(i, w)| (w.as_slice(), i as u32))
        .collect();
    let id = |s: &str| ids.get(s.as_bytes()).copied();
    let mut out: Vec<u32> = [" -", " '"].into_iter().filter_map(id).collect();
    let singles = "\"#()*+/:;<=>@[\\]^_`{|}~「」『』"
        .chars()
        .map(String::from);
    let groups = "<< >> <<< >>> -- --- -( -[ (' (\" (( )) ((( ))) [[ ]] {{ }} ♪♪ ♪♪♪"
        .split(' ')
        .map(String::from);
    // A mark that is one token, with or without a space in front.
    for s in singles.chain(groups) {
        out.extend(id(&s));
        out.extend(id(&format!(" {s}")));
    }
    // Musical notes are more than one token; their shared first token is suppressed.
    for note in "♩♪♫♬♭♮♯".chars() {
        for text in [note.to_string(), format!(" {note}")] {
            let b = text.as_bytes();
            out.extend((1..=b.len()).rev().find_map(|n| ids.get(&b[..n]).copied()));
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Entry point of the fuzz target `fuzz_whisper_ggml` (`UNX-SR-18`: no parser without hostile tests). Returns whether
/// `data` was accepted.
#[doc(hidden)]
#[must_use]
pub fn fuzz_whisper_ggml(data: &[u8]) -> bool {
    read_ggml(data).is_ok()
}

/// Reads a whole whisper.cpp file.
///
/// # Errors
/// A short reason without any path (CWE-209).
pub(crate) fn read_ggml(data: &[u8]) -> Result<GgmlWhisper, String> {
    let mut c = Cursor { data, pos: 0 };
    if c.u32()? != MAGIC {
        return Err("ggml-magic-invalid".into());
    }
    // SECURITY: every size has a ceiling well above whisper-large (CWE-400).
    let vocab = c.size(60_000)?;
    let audio_ctx = c.size(8192)?;
    let state = c.size(4096)?;
    let audio_heads = c.size(64)?;
    let audio_layers = c.size(64)?;
    let text_ctx = c.size(8192)?;
    let text_state = c.size(4096)?;
    let text_heads = c.size(64)?;
    let text_layers = c.size(64)?;
    let mels = c.size(256)?;
    let _file_type = c.u32()?;
    if text_state != state || state % audio_heads != 0 || state % text_heads != 0 {
        return Err("ggml-sizes-inconsistent".into());
    }
    // The mel filter table; the recogniser computes the same one itself.
    let (rows, cols) = (c.size(256)?, c.size(4096)?);
    c.take(rows * cols * 4)?;
    let word_count = c.size(60_000)?;
    let mut words = Vec::with_capacity(word_count);
    for _ in 0..word_count {
        let len = c.u32()? as usize;
        // SECURITY: a word is short (CWE-400).
        if len > 1024 {
            return Err("ggml-word-too-long".into());
        }
        words.push(c.take(len)?.to_vec());
    }
    let mut weights = HashMap::new();
    while c.pos < data.len() {
        let rank = c.size(4)?;
        let name_len = c.size(256)?;
        let type_id = c.u32()?;
        // The file lists the fastest dimension first; the engine wants it last.
        let mut shape = (0..rank)
            .map(|_| c.size(1 << 24))
            .collect::<Result<Vec<_>, _>>()?;
        shape.reverse();
        let name = std::str::from_utf8(c.take(name_len)?).map_err(|_| "ggml-name-invalid")?;
        let key = hf_name(name).ok_or("ggml-tensor-unknown")?;
        let n = shape
            .iter()
            .try_fold(1usize, |a, &d| a.checked_mul(d))
            .ok_or("ggml-tensor-too-large")?;
        let ty = GgmlType::from_id(type_id).map_err(|_| "ggml-type-unknown")?;
        let raw = c.take(ty.byte_size(n).map_err(|_| "ggml-tensor-size-invalid")?)?;
        let values = dequantize(ty, raw, n).map_err(|_| "ggml-tensor-undecodable")?;
        // whisper.cpp stores the bias of a convolution as a column.
        if key.ends_with(".bias") {
            shape = vec![n];
        }
        let t = Tensor::from_vec(values, shape, &Device::Cpu).map_err(|_| "ggml-tensor-invalid")?;
        // SECURITY: one meaning per name (CWE-694).
        if weights.insert(key, t).is_some() {
            return Err("ggml-tensor-repeated".into());
        }
    }
    let first_special = if vocab >= 51_865 { 50_257 } else { 50_256 };
    let config = Config {
        num_mel_bins: mels,
        max_source_positions: audio_ctx,
        d_model: state,
        encoder_attention_heads: audio_heads,
        encoder_layers: audio_layers,
        vocab_size: vocab,
        max_target_positions: text_ctx,
        decoder_attention_heads: text_heads,
        decoder_layers: text_layers,
        suppress_tokens: suppressed(&words, first_special),
    };
    Ok(GgmlWhisper {
        config,
        weights,
        tokenizer: build_tokenizer(words, vocab)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words() -> Vec<Vec<u8>> {
        // Single bytes first, then a few marks, then fillers up to the special tokens.
        let mut w: Vec<Vec<u8>> = (0..=255u8).map(|b| vec![b]).collect();
        for s in [" -", "((", "♪", " hello", "é"] {
            w.push(s.as_bytes().to_vec());
        }
        while w.len() < 50_257 {
            w.push(format!("filler{}", w.len()).into_bytes());
        }
        w
    }

    fn file(tensors: &[(&str, &[u32], u32, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        for v in [MAGIC, 51_865, 1500, 384, 6, 4, 448, 384, 6, 4, 80, 1, 2, 3] {
            out.extend(v.to_le_bytes());
        }
        out.extend([0u8; 24]);
        let w = words();
        out.extend((w.len() as u32).to_le_bytes());
        for x in &w {
            out.extend((x.len() as u32).to_le_bytes());
            out.extend(x);
        }
        for (name, dims, ty, data) in tensors {
            for v in [dims.len() as u32, name.len() as u32, *ty] {
                out.extend(v.to_le_bytes());
            }
            dims.iter().for_each(|d| out.extend(d.to_le_bytes()));
            out.extend(name.as_bytes());
            out.extend(data);
        }
        out
    }

    fn floats(v: &[f32]) -> Vec<u8> {
        v.iter().flat_map(|x| x.to_le_bytes()).collect()
    }

    #[test]
    fn names_follow_the_hugging_face_layout() {
        for (a, b) in [
            ("encoder.conv1.bias", "model.encoder.conv1.bias"),
            ("encoder.ln_post.weight", "model.encoder.layer_norm.weight"),
            (
                "decoder.blocks.3.cross_attn.query.weight",
                "model.decoder.layers.3.encoder_attn.q_proj.weight",
            ),
            (
                "encoder.blocks.0.mlp.2.bias",
                "model.encoder.layers.0.fc2.bias",
            ),
            (
                "decoder.token_embedding.weight",
                "model.decoder.embed_tokens.weight",
            ),
        ] {
            assert_eq!(hf_name(a).as_deref(), Some(b));
        }
        for bad in [
            "",
            "x.y",
            "encoder.blocks.x.attn.key.weight",
            "encoder.blocks.0.attn.k.weight",
        ] {
            assert_eq!(hf_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_file_gives_sizes_words_and_weights() {
        let f = file(&[
            ("encoder.conv1.bias", &[1, 3], 0, floats(&[1.0, 2.0, 3.0])),
            (
                "decoder.blocks.0.mlp.0.weight",
                &[2, 3],
                0,
                floats(&[0.0, 1.0, 2.0, 3.0, 4.0, 5.0]),
            ),
        ]);
        let g = read_ggml(&f).unwrap();
        assert_eq!((g.config.d_model, g.config.vocab_size), (384, 51_865));
        assert_eq!(g.weights["model.encoder.conv1.bias"].dims(), [3]);
        assert_eq!(
            g.weights["model.decoder.layers.0.fc1.weight"].dims(),
            [3, 2]
        );
        // The published ids of the multilingual models.
        for (name, id) in [
            ("<|endoftext|>", 50_257),
            ("<|startoftranscript|>", 50_258),
            ("<|en|>", 50_259),
            ("<|su|>", 50_357),
            ("<|translate|>", 50_358),
            ("<|transcribe|>", 50_359),
            ("<|notimestamps|>", 50_363),
        ] {
            assert_eq!(g.tokenizer.token_to_id(name), Some(id), "{name}");
        }
        // " hello" and "é" as one word, then a letter given as two separate bytes.
        assert_eq!(
            g.tokenizer.decode(&[259, 260, 0xc3, 0xa9], true).unwrap(),
            " helloéé"
        );
        assert!([256, 257, 258]
            .iter()
            .all(|i| g.config.suppress_tokens.contains(i)));
        assert!(!g.config.suppress_tokens.contains(&259));
    }

    #[test]
    fn hostile_files_are_refused_without_a_panic() {
        let one = (
            "encoder.conv1.bias",
            &[3u32][..],
            0,
            floats(&[1.0, 2.0, 3.0]),
        );
        let good = file(std::slice::from_ref(&one));
        assert!(read_ggml(&good).is_ok());
        // Cut anywhere in the header or in the only tensor (16 header bytes, 18 of name, 12 of data).
        for cut in (0..200).chain(good.len() - 45..good.len()) {
            assert!(read_ggml(&good[..cut]).is_err(), "cut at {cut}");
        }
        assert!(
            read_ggml(&file(&[one.clone(), one.clone()])).is_err(),
            "repeated"
        );
        assert!(read_ggml(&file(&[("encoder.evil.weight", &[1], 0, floats(&[1.0]))])).is_err());
        assert!(read_ggml(&file(&[("encoder.conv1.bias", &[3], 99, vec![0; 12])])).is_err());
        assert!(read_ggml(&file(&[("encoder.conv1.bias", &[u32::MAX; 4], 0, vec![])])).is_err());
        let mut big = good.clone();
        big[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(read_ggml(&big).is_err());
    }

    /// Real files: `NEXUS_NFL7_WHISPER` is the Hugging Face folder of a model, `NEXUS_NFL7_GGML` its whisper.cpp files
    /// (`,` between them) and `NEXUS_NFL7_WAV` a recording. Both must give the same words, tokens and settings.
    #[test]
    #[ignore = "needs downloaded models"]
    fn real_whisper_cpp_files_match_the_hugging_face_folder() {
        use crate::speech_asr_candle::{decode_wav_to_mono_16k, WhisperAsr};
        let var = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("set {k}"));
        let folder = std::path::PathBuf::from(var("NEXUS_NFL7_WHISPER"));
        let pcm = decode_wav_to_mono_16k(&std::fs::read(var("NEXUS_NFL7_WAV")).unwrap()).unwrap();
        let reference = Tokenizer::from_file(folder.join("tokenizer.json")).unwrap();
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(folder.join("config.json")).unwrap()).unwrap();
        let said = WhisperAsr::load(&folder)
            .unwrap()
            .transcribe(&pcm.samples, Some("en"))
            .unwrap();
        for file in var("NEXUS_NFL7_GGML").split(',') {
            let g = read_ggml(&std::fs::read(file).unwrap()).unwrap();
            for id in 0..g.config.vocab_size as u32 {
                let (a, b) = (g.tokenizer.id_to_token(id), reference.id_to_token(id));
                // Time marks are named by neither side; the one empty word has no name in the file.
                if id < 50_364 && a.as_deref() != b.as_deref() {
                    println!("NFL7 token {id}: {a:?} here, {b:?} there");
                }
            }
            let theirs: Vec<u32> = config["suppress_tokens"]
                .as_array()
                .map(|v| {
                    v.iter()
                        .filter_map(|x| x.as_u64())
                        .map(|x| x as u32)
                        .collect()
                })
                .unwrap_or_default();
            let theirs: Vec<u32> = theirs.into_iter().filter(|t| *t < 50_257).collect();
            println!(
                "NFL7 suppressed: {} here, {} there",
                g.config.suppress_tokens.len(),
                theirs.len()
            );
            assert_eq!(g.config.suppress_tokens, theirs);
            let ours = WhisperAsr::load(std::path::Path::new(file))
                .unwrap()
                .transcribe(&pcm.samples, Some("en"))
                .unwrap();
            println!("NFL7 {file}: {ours}");
            assert_eq!(ours, said);
        }
    }
}
