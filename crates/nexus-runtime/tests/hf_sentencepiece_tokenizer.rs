// =============================================================================
// File: crates/nexus-runtime/tests/hf_sentencepiece_tokenizer.rs
// @security CWE-20 (a word list is read as what its file says it is), CWE-400 (bounded), NIST SI-10
// Purpose: LTX-E31 side finding: a model folder from Hugging Face whose tokenizer.json holds a SentencePiece word list
//          (Gemma, Llama 2, Mistral, Phi-3) must be split into tokens as Hugging Face's own tokenizer does it. Before,
//          a list that contains the letter U+0120 was taken for a GPT-2 list: prompts were split wrongly, and spaces
//          in answers were shown as U+2581.
// Inputs:  small word lists made here; for the ignored test NEXUS_HF_TOKENIZERS, folders separated by `:` that hold a
//          tokenizer.json each (public word lists, untrusted data, read only).
// Outputs: assertions only. The ignored test prints how many texts it compared.
// Trust boundary: test code; temporary files in a folder of its own.
// Security controls: files are parsed as data by the product's own readers; no network.
// Dependencies: nexus-ollama (the reader under test), tokenizers (Hugging Face's implementation, the yardstick),
//          serde_json; all in the workspace already.
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use nexus_ollama::safetensors::SafetensorsModel;
use nexus_runtime::RuntimeTokenizer;
use serde_json::json;

/// A new folder of its own that goes away with the value.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "nexus-hf-tokenizer-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        // SECURITY: `create_dir` fails on an existing folder or link instead of writing into it (CWE-59, CWE-377).
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The runtime's tokenizer for the `tokenizer.json` in `from`, read as part of a model folder with one tiny tensor.
fn from_folder(from: &Path) -> RuntimeTokenizer {
    let folder = Folder::new();
    let header = br#"{"t":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}"#;
    let mut file = (header.len() as u64).to_le_bytes().to_vec();
    file.extend_from_slice(header);
    file.extend_from_slice(&1f32.to_le_bytes());
    std::fs::write(folder.path().join("model.safetensors"), file).unwrap();
    std::fs::write(folder.path().join("config.json"), "{}").unwrap();
    std::fs::copy(
        from.join("tokenizer.json"),
        folder.path().join("tokenizer.json"),
    )
    .unwrap();
    let spec = SafetensorsModel::open(folder.path())
        .unwrap()
        .extract_tokenizer()
        .unwrap();
    RuntimeTokenizer::from_manifest(&spec, spec.vocab.len())
}

/// Tokens of `text` without the start token, by the runtime and by Hugging Face's code.
fn both(
    ours: &RuntimeTokenizer,
    theirs: &tokenizers::Tokenizer,
    text: &str,
) -> (Vec<u32>, Vec<u32>) {
    (
        ours.encode(text, false),
        theirs.encode(text, false).unwrap().get_ids().to_vec(),
    )
}

/// A SentencePiece word list in the layout of Gemma (`prefix` false) or Llama 2 (`prefix` true), with the letter
/// U+0120 in it, every byte, and every way to build a piece in the merge list.
fn word_list(prefix: bool) -> serde_json::Value {
    let mut words: Vec<String> = vec!["<unk>".into(), "<s>".into()];
    words.extend((0..256).map(|b| format!("<0x{b:02X}>")));
    words.extend(["\u{2581}", "a", "b", "c", "\u{120}", "\u{10a}"].map(String::from));
    let mut merges = Vec::new();
    for (a, b) in [
        ("\u{2581}", "a"),
        ("a", "b"),
        ("\u{2581}a", "b"),
        ("\u{2581}", "ab"),
        ("b", "c"),
        ("ab", "c"),
        ("a", "bc"),
    ] {
        let word = format!("{a}{b}");
        if !words.contains(&word) {
            words.push(word);
        }
        merges.push(json!([a, b]));
    }
    let replace = json!({"type": "Replace", "pattern": {"String": " "}, "content": "\u{2581}"});
    let normalizer = if prefix {
        json!({"type": "Sequence", "normalizers": [{"type": "Prepend", "prepend": "\u{2581}"}, replace]})
    } else {
        replace
    };
    let vocab: serde_json::Map<_, _> = words
        .iter()
        .enumerate()
        .map(|(i, w)| (w.clone(), json!(i)))
        .collect();
    json!({
        "version": "1.0", "truncation": null, "padding": null, "added_tokens": [],
        "normalizer": normalizer, "pre_tokenizer": null, "post_processor": null,
        "decoder": {"type": "Sequence", "decoders": [
            {"type": "Replace", "pattern": {"String": "\u{2581}"}, "content": " "},
            {"type": "ByteFallback"}, {"type": "Fuse"}]},
        "model": {"type": "BPE", "dropout": null, "unk_token": "<unk>", "continuing_subword_prefix": null,
            "end_of_word_suffix": null, "fuse_unk": true, "byte_fallback": true, "ignore_merges": false,
            "vocab": vocab, "merges": merges},
    })
}

#[test]
fn a_sentencepiece_list_with_gpt2_letters_is_split_as_hugging_face_does_it() {
    for prefix in [false, true] {
        for listed_in_full in [true, false] {
            let mut list = word_list(prefix);
            if !listed_in_full {
                // Without one way to build `abc`, the merge list itself decides, not scores made from it.
                list["model"]["merges"].as_array_mut().unwrap().pop();
            }
            let folder = Folder::new();
            let file = folder.path().join("tokenizer.json");
            std::fs::write(&file, list.to_string()).unwrap();
            let theirs = tokenizers::Tokenizer::from_file(&file).unwrap();
            let ours = from_folder(folder.path());
            for text in [
                "ab abc a  b",
                "\u{120} is a letter",
                "abcabc\nab",
                "caf\u{e9} \u{1f600}",
            ] {
                let (got, want) = both(&ours, &theirs, text);
                assert_eq!(got, want, "prefix {prefix}, {text:?}");
            }
            // An answer shows spaces, not the mark that stands for them.
            let ids = ours.encode("ab abc", false);
            assert_eq!(ours.decode(&ids, true).trim_start(), "ab abc");
        }
    }
}

#[test]
fn a_gpt2_list_stays_a_gpt2_list() {
    // SECURITY: only what the file states changes the reading (CWE-20).
    let mut list = word_list(false);
    list["normalizer"] = json!(null);
    list["pre_tokenizer"] =
        json!({"type": "ByteLevel", "add_prefix_space": false, "trim_offsets": true});
    list["model"]["vocab"] = json!({"a": 0, "b": 1, "\u{120}": 2, "\u{120}a": 3});
    list["model"]["merges"] = json!([["\u{120}", "a"]]);
    let folder = Folder::new();
    std::fs::write(folder.path().join("tokenizer.json"), list.to_string()).unwrap();
    let ours = from_folder(folder.path());
    assert_eq!(ours.encode("a a", false), [0, 3]);
    assert_eq!(ours.decode(&[0, 3], true), "a a");
}

#[test]
#[ignore = "needs NEXUS_HF_TOKENIZERS: folders with public tokenizer.json files"]
fn public_word_lists_are_split_as_hugging_face_does_it() {
    let folders = std::env::var("NEXUS_HF_TOKENIZERS").expect("NEXUS_HF_TOKENIZERS");
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
    let mut texts: Vec<String> = [
        "What is the capital of France? Answer in one word.",
        "  two  spaces   three    four \n\n\n three lines\n\ttabs\t\there ",
        "fn main() {\n    println!(\"{}\", 1_000 + 2);\n}\n",
        "Il-Malti: \u{121}entili \u{127}afna, \u{120}ur\u{121}, \u{10b}i\u{10b}\u{10b}, \u{10a}ensu",
        "\u{4f60}\u{597d}\u{ff0c}\u{4e16}\u{754c}\u{3002} \u{3053}\u{3093}\u{306b}\u{3061}\u{306f} \u{645}\u{631}\u{62d}\u{628}\u{627} \u{1f600}\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}",
        "3.14159 1,234,567 0xDEADBEEF 2026-12-22T18:00:00Z user@example.com",
        "a",
        " ",
    ]
    .map(String::from)
    .to_vec();
    for page in ["README.md", "features/native-sdxl.md", "SECURITY-LOG.md"] {
        let text = std::fs::read_to_string(docs.join(page)).unwrap();
        // Paragraphs; control words that the pages quote are left out, because the runtime never takes them from text.
        texts.extend(
            text.split("\n\n")
                .filter(|p| !p.contains('<') && !p.trim().is_empty())
                .take(150)
                .map(String::from),
        );
    }
    for folder in folders.split(':') {
        let folder = Path::new(folder);
        let mut theirs = tokenizers::Tokenizer::from_file(folder.join("tokenizer.json")).unwrap();
        theirs.with_padding(None);
        theirs.with_truncation(None).unwrap();
        let ours = from_folder(folder);
        // Newer Mistral files say "first": no extra space mark before a text that begins with a space itself. The
        // original SentencePiece program and every GGUF file of the same model always add the mark, and so does
        // NEXUS, so that one model reads a prompt the same way from both kinds of file. Such texts are left out here.
        let file: serde_json::Value =
            serde_json::from_slice(&std::fs::read(folder.join("tokenizer.json")).unwrap()).unwrap();
        let first_only = file["pre_tokenizer"]["prepend_scheme"] == "first";
        let (mut differ, mut tokens, mut left_out) = (Vec::new(), 0, 0);
        for text in &texts {
            if first_only && text.starts_with(' ') {
                left_out += 1;
                continue;
            }
            let (got, want) = both(&ours, &theirs, text);
            tokens += want.len();
            if got != want {
                differ.push(text.chars().take(80).collect::<String>());
            }
        }
        println!(
            "{}: {} texts, {tokens} tokens, {left_out} left out, {} texts differ {:?}",
            folder.file_name().unwrap().to_string_lossy(),
            texts.len() - left_out,
            differ.len(),
            &differ[..differ.len().min(5)]
        );
        assert!(differ.is_empty());
    }
}
