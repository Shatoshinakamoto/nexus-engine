// =============================================================================
// File: crates/nexus-runtime/examples/ogec_wer.rs
// Purpose: OGEC-6 comparison helper: transcribes WAV files made by any speech
//          engine (for example Piper, run outside NEXUS) with the native Whisper
//          and prints the word error rate against the text that was spoken, so
//          native speech and Piper are scored the same way.
// Synopsis: ogec_wer <whisper-dir> <text>=<wav-path> [<text>=<wav-path> ...]
// Inputs:  a Whisper folder installed by the person; WAV files on local disk.
// Outputs: one JSON line per file on stdout (text, transcript, wer, seconds).
// Security: development tool, never shipped; at most 32 files, each at most
//          64 MiB (CWE-400); WAVs parsed by the checked decoder in
//          `speech_asr_candle` (CWE-20); nothing is written.
// Dependencies: the crate itself, serde_json.
// =============================================================================

use std::path::Path;

use nexus_runtime::speech_asr_candle::{decode_wav_to_mono_16k, WhisperAsr};

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 3 || a.len() > 34 {
        die("usage: ogec_wer <whisper-dir> <text>=<wav-path> ... (1 to 32 files)");
    }
    let mut asr = WhisperAsr::load(Path::new(&a[1])).unwrap_or_else(|e| die(&e));
    for pair in &a[2..] {
        let (text, path) = pair
            .rsplit_once('=')
            .unwrap_or_else(|| die("each file is <text>=<wav-path>"));
        let meta = std::fs::metadata(path).unwrap_or_else(|_| die("wav missing"));
        // SECURITY: CWE-400 - size cap before reading.
        if meta.len() > 64 * 1024 * 1024 {
            die("wav too large");
        }
        let bytes = std::fs::read(path).unwrap_or_else(|_| die("wav unreadable"));
        let pcm = decode_wav_to_mono_16k(&bytes).unwrap_or_else(|e| die(e));
        let hyp = asr
            .transcribe(&pcm.samples, Some("en"))
            .unwrap_or_else(|e| die(&e));
        let wer = nexus_runtime::speech::score_pair(text, &hyp)
            .map(|p| p.wer)
            .unwrap_or(1.0);
        println!(
            "{}",
            serde_json::json!({
                "text": text, "file": Path::new(path).file_name().map(|f| f.to_string_lossy().to_string()),
                "transcript": hyp, "wer": (wer * 1000.0).round() / 1000.0,
                "audio_s": (pcm.input_secs * 100.0).round() / 100.0,
            })
        );
    }
}
