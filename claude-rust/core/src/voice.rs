//! File: claude-rust/core/src/voice.rs
//!
//! Purpose: dictation in NEXUS Desktop (plan DEV-29). The window records the microphone only while the person
//! holds a recording open, encodes it as a small WAV file, and the shell sends that file to the local NEXUS
//! runtime's `/v1/audio/transcriptions`. This module holds the pure parts: the microphone grant that the window's
//! permission handler reads, the WAV check and the reading of the runtime's answer. The bridge methods
//! (`voice.arm`, `voice.transcribe`) live in voice_bridge.rs.
//!
//! Inputs: a recording from the window (untrusted bytes); the runtime's reply (local service, still checked).
//! Outputs: whether the web view may open the microphone now; checked WAV bytes; transcript text.
//!
//! Security controls:
//! - The microphone is denied by default (window.rs). It is allowed only inside a short window that the shell
//!   opens after the person allowed dictation in a native dialog (once per app run) and that closes when the
//!   recording ends or after [`ARM_SECS`] (NIST AC-3, AC-6; CWE-250). Each arm is recorded in Activity.
//! - Recordings must be 16-bit PCM WAV, 1 or 2 channels, 8 to 48 kHz, at most [`MAX_SECONDS`] seconds and
//!   [`MAX_WAV_BYTES`] bytes; anything else is refused before it leaves the shell (CWE-20, CWE-400).
//! - Audio goes only to the local runtime on 127.0.0.1 (crate::http); it is never stored and never logged
//!   (CWE-532, privacy). The transcript is returned as plain text without control characters.
//!
//! Dependencies: none beyond std and serde_json.

use serde_json::Value;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// How long one arm keeps the microphone available (a recording is at most MAX_SECONDS).
pub const ARM_SECS: u64 = 130;
/// Longest recording.
pub const MAX_SECONDS: f64 = 120.0;
/// Largest WAV accepted (120 s of 16 kHz mono 16-bit is 3.84 MB).
pub const MAX_WAV_BYTES: usize = 4 * 1024 * 1024;
/// Longest transcript returned.
pub const MAX_TRANSCRIPT_CHARS: usize = 20_000;

/// Milliseconds since the Unix epoch until which the microphone may be opened (0 = closed).
static MIC_UNTIL_MS: AtomicU64 = AtomicU64::new(0);
/// Whether the person allowed dictation in this app run (native dialog).
static ALLOWED_THIS_RUN: AtomicBool = AtomicBool::new(false);

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// True while a recording window is open. Read by the shell's web permission handler (window.rs).
pub fn mic_allowed() -> bool {
    now_ms() < MIC_UNTIL_MS.load(Ordering::SeqCst)
}

/// Whether the person already allowed dictation in this run.
pub fn allowed_this_run() -> bool {
    ALLOWED_THIS_RUN.load(Ordering::SeqCst)
}

/// Records the person's yes for this run.
pub fn allow_this_run() {
    ALLOWED_THIS_RUN.store(true, Ordering::SeqCst);
}

/// Opens the microphone window for ARM_SECS.
pub fn arm() {
    MIC_UNTIL_MS.store(now_ms() + ARM_SECS * 1000, Ordering::SeqCst);
}

/// Closes the microphone window (the recording ended).
pub fn disarm() {
    MIC_UNTIL_MS.store(0, Ordering::SeqCst);
}

/// Facts of a checked recording.
#[derive(Debug, PartialEq)]
pub struct WavInfo {
    pub channels: u16,
    pub sample_rate: u32,
    pub seconds: f64,
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

/// Checks a recording: RIFF/WAVE, a `fmt ` chunk with PCM 16-bit, 1-2 channels, 8-48 kHz, and a `data` chunk that
/// fits the file and lasts at most MAX_SECONDS. Chunks are walked with bounds checks (CWE-125).
/// @returns the facts, or a message for the person.
pub fn check_wav(b: &[u8]) -> Result<WavInfo, String> {
    check_wav_within(b, MAX_WAV_BYTES, MAX_SECONDS)
}

/// Read aloud (DEV-29b): at most this many characters per `voice.speak` call (the UI splits longer answers at
/// sentence ends). Well below the runtime's 4096 so one call stays short.
pub const MAX_SPEAK_CHARS: usize = 1000;
/// Cap on one synthesised reply from the runtime (about two minutes of 22 kHz mono PCM16); base64 of it stays under
/// the 8 MiB bridge reply budget.
pub const MAX_SPEECH_WAV_BYTES: usize = 5 * 1024 * 1024;
/// Longest synthesised audio accepted from the runtime.
pub const MAX_SPEECH_SECONDS: f64 = 300.0;

/// Cleans text to read aloud: control characters other than newlines become spaces, Markdown code fences and
/// runs of whitespace are collapsed. Refuses empty text and text over MAX_SPEAK_CHARS (CWE-20, CWE-400).
pub fn speak_text(t: &str) -> Result<String, String> {
    let mut out = String::with_capacity(t.len().min(MAX_SPEAK_CHARS * 4));
    let mut space = false;
    for c in t.replace("```", " ").chars() {
        let c = if c.is_control() || c.is_whitespace() { ' ' } else { c };
        if c == ' ' {
            if !space && !out.is_empty() {
                out.push(' ');
            }
            space = true;
        } else {
            out.push(c);
            space = false;
        }
    }
    let out = out.trim().to_string();
    if out.is_empty() {
        return Err("There is no text to read aloud.".into());
    }
    if out.chars().count() > MAX_SPEAK_CHARS {
        return Err(format!("Read aloud takes at most {MAX_SPEAK_CHARS} characters at a time."));
    }
    Ok(out)
}

/// Checks the audio the runtime synthesised (same walk as check_wav, larger limits).
pub fn check_speech_wav(b: &[u8]) -> Result<WavInfo, String> {
    check_wav_within(b, MAX_SPEECH_WAV_BYTES, MAX_SPEECH_SECONDS)
        .map_err(|_| "The runtime's audio is not a playable 16-bit WAV.".to_string())
}

/// check_wav with explicit size and length limits.
fn check_wav_within(b: &[u8], max_bytes: usize, max_seconds: f64) -> Result<WavInfo, String> {
    if b.len() > max_bytes {
        return Err("The recording is too long. Keep it under two minutes.".into());
    }
    if b.len() < 44 || &b[0..4] != b"RIFF" || &b[8..12] != b"WAVE" {
        return Err("The recording is not a WAV file.".into());
    }
    let mut i = 12usize;
    let mut fmt: Option<(u16, u16, u32, u16)> = None;
    while i + 8 <= b.len() {
        let id = &b[i..i + 4];
        let size = u32_at(b, i + 4).ok_or("The recording is damaged.")? as usize;
        let body = i + 8;
        let end = body.checked_add(size).ok_or("The recording is damaged.")?;
        if id == b"fmt " {
            if size < 16 || end > b.len() {
                return Err("The recording is damaged.".into());
            }
            fmt = Some((
                u16_at(b, body).unwrap_or(0),
                u16_at(b, body + 2).unwrap_or(0),
                u32_at(b, body + 4).unwrap_or(0),
                u16_at(b, body + 14).unwrap_or(0),
            ));
        } else if id == b"data" {
            let (format, channels, rate, bits) = fmt.ok_or("The recording is damaged.")?;
            if format != 1 || bits != 16 || !(1..=2).contains(&channels) || !(8_000..=48_000).contains(&rate) {
                return Err("Recordings must be 16-bit PCM, mono or stereo, 8 to 48 kHz.".into());
            }
            if end > b.len() {
                return Err("The recording is damaged.".into());
            }
            let seconds = size as f64 / (rate as f64 * channels as f64 * 2.0);
            if seconds > max_seconds {
                return Err("The recording is too long. Keep it under two minutes.".into());
            }
            if seconds < 0.2 {
                return Err("The recording is too short.".into());
            }
            return Ok(WavInfo { channels, sample_rate: rate, seconds });
        }
        // Chunks are padded to an even size.
        i = end + (size & 1);
    }
    Err("The recording has no audio data.".into())
}

/// Reads the transcript from the runtime's OpenAI-shaped answer (`{text}`; verbose answers also carry `text`).
/// Control characters other than newlines are dropped; the text is cut to MAX_TRANSCRIPT_CHARS.
pub fn transcript_of(answer: &Value) -> Option<String> {
    let t = answer.get("text")?.as_str()?;
    let clean: String = t
        .chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .take(MAX_TRANSCRIPT_CHARS)
        .collect();
    Some(clean.trim().to_string())
}

/// The runtime's error message, cut and cleaned, for a failed transcription.
pub fn runtime_error_of(answer: &Value) -> Option<String> {
    let m = answer.get("error")?.get("message")?.as_str()?;
    Some(m.chars().filter(|c| !c.is_control()).take(300).collect())
}

#[cfg(test)]
pub(crate) fn test_wav(rate: u32, channels: u16, seconds: f64) -> Vec<u8> {
    let n = (rate as f64 * seconds) as usize * channels as usize;
    let data = n * 2;
    let mut b = Vec::with_capacity(44 + data);
    b.extend_from_slice(b"RIFF");
    b.extend_from_slice(&((36 + data) as u32).to_le_bytes());
    b.extend_from_slice(b"WAVEfmt ");
    b.extend_from_slice(&16u32.to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&channels.to_le_bytes());
    b.extend_from_slice(&rate.to_le_bytes());
    b.extend_from_slice(&(rate * channels as u32 * 2).to_le_bytes());
    b.extend_from_slice(&(channels * 2).to_le_bytes());
    b.extend_from_slice(&16u16.to_le_bytes());
    b.extend_from_slice(b"data");
    b.extend_from_slice(&(data as u32).to_le_bytes());
    b.resize(44 + data, 0);
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn read_aloud_text_is_cleaned_and_capped() {
        assert_eq!(speak_text("  Hello\n\n```rust\nfn x()```\tthere\u{7}! ").unwrap(), "Hello rust fn x() there !");
        assert!(speak_text(" \n\t ").is_err());
        assert!(speak_text(&"a".repeat(MAX_SPEAK_CHARS)).is_ok());
        assert!(speak_text(&"a".repeat(MAX_SPEAK_CHARS + 1)).is_err());
    }

    #[test]
    fn synthesised_audio_gets_larger_limits_but_the_same_format_checks() {
        // 3 minutes at 8 kHz mono is too long to dictate but fine to play.
        let long = test_wav(8_000, 1, 180.0);
        assert!(check_wav(&long).is_err());
        assert_eq!(check_speech_wav(&long).unwrap().seconds, 180.0);
        // Over the time cap, over the size cap, and not a WAV.
        assert!(check_speech_wav(&test_wav(8_000, 1, MAX_SPEECH_SECONDS + 10.0)).is_err());
        assert!(check_speech_wav(&vec![0u8; MAX_SPEECH_WAV_BYTES + 1]).is_err());
        assert!(check_speech_wav(b"RIFF....WAVEjunk").is_err());
    }

    #[test]
    fn wav_checks_accept_dictation_and_refuse_everything_else() {
        assert_eq!(check_wav(&test_wav(16_000, 1, 2.0)).unwrap(), WavInfo { channels: 1, sample_rate: 16_000, seconds: 2.0 });
        assert!(check_wav(&test_wav(16_000, 1, 121.0)).is_err(), "too long");
        assert!(check_wav(&test_wav(16_000, 1, 0.1)).is_err(), "too short");
        assert!(check_wav(&test_wav(96_000, 1, 1.0)).is_err(), "rate");
        assert!(check_wav(&test_wav(16_000, 3, 1.0)).is_err(), "channels");
        let mut float = test_wav(16_000, 1, 1.0);
        float[20] = 3; // IEEE float
        assert!(check_wav(&float).is_err());
        let mut lying = test_wav(16_000, 1, 1.0);
        lying[40..44].copy_from_slice(&u32::MAX.to_le_bytes()); // data size beyond the file
        assert!(check_wav(&lying).is_err());
        let mut odd = test_wav(16_000, 1, 1.0);
        odd[16..20].copy_from_slice(&u32::MAX.to_le_bytes()); // fmt size overflows
        assert!(check_wav(&odd).is_err());
        assert!(check_wav(b"OggS not a wav file at all, long enough to pass the length check....").is_err());
        assert!(check_wav(&vec![0u8; MAX_WAV_BYTES + 1]).is_err());
    }

    #[test]
    fn transcripts_are_plain_text() {
        assert_eq!(transcript_of(&json!({"text": " hello\u{1b}[31m world\n "})).as_deref(), Some("hello[31m world"));
        assert_eq!(transcript_of(&json!({"error": {"message": "x"}})), None);
        assert_eq!(runtime_error_of(&json!({"error": {"message": "no speech backend\u{7}"}})).as_deref(), Some("no speech backend"));
    }
}
