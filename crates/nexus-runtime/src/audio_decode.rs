// =============================================================================
// File: crates/nexus-runtime/src/audio_decode.rs
// @security NIST SP 800-53 SI-10 / SC-5, NIST SSDF PW.4 / PW.5, OWASP ASVS L2 V12.1,
//           CWE-20 / CWE-400 / CWE-409 / CWE-770
// Purpose: decode non-WAV speech uploads (FLAC, MP3, Ogg Vorbis, MP4/M4A AAC) into the
//          16-bit mono WAV the native Whisper path already reads (UNX-RUN-06 / UNX-API-07,
//          2026-12-08). Transcription, translation and the voice cascade call it when
//          `speech::sniff_audio` names a compressed container.
// Inputs:  upload bytes (UNTRUSTED, already capped at the route's 25 MiB) and the sniffed
//          container name.
// Outputs: WAV bytes (PCM s16le, mono, the source sample rate) or a named refusal.
// Security controls:
//   - CWE-409 / CWE-400: decoding stops as soon as the decoded duration passes
//     `speech_asr_candle::MAX_AUDIO_SECS` (a tiny compressed file cannot expand into
//     unbounded memory); the sample rate and channel count are range-checked.
//   - CWE-20: only the sniffed container is probed (hint by extension) and only the
//     codecs compiled in are available; WebM/Opus and anything else is refused by name.
//   - Decoder errors are reported as fixed reason strings; no decoder internals or
//     upload bytes reach the client (CWE-209).
// Dependencies: `symphonia` =0.6.1 (pure Rust, MPL-2.0, used unmodified; default features
//          off, only flac/mp3/ogg/vorbis/isomp4/aac/pcm/wav). OSV.dev: no advisories
//          (checked 2026-12-08).
// =============================================================================

use symphonia::core::codecs::audio::AudioDecoderOptions;
use symphonia::core::errors::Error as SymErr;
use symphonia::core::formats::probe::Hint;
use symphonia::core::formats::{FormatOptions, TrackType};
use symphonia::core::io::MediaSourceStream;
use symphonia::core::meta::MetadataOptions;

/// Containers this module decodes (as named by `speech::sniff_audio`).
pub const DECODED_CONTAINERS: [&str; 4] = ["flac", "mp3", "ogg", "mp4"];

/// Whether `container` (a `sniff_audio` name) is decoded here.
pub fn decodes(container: &str) -> bool {
    DECODED_CONTAINERS.contains(&container)
}

/// Decodes a compressed upload into a mono 16-bit PCM WAV at the source sample rate.
///
/// # Errors
/// A fixed reason: `audio-container-unsupported`, `audio-probe-failed`, `audio-no-track`,
/// `audio-codec-unsupported`, `audio-sample-rate-unsupported`, `audio-channels-unsupported`,
/// `audio-too-long`, `audio-decode-failed` or `audio-no-samples`.
///
/// # Security
/// Bounded by the duration cap while decoding (CWE-409); see the file header.
pub fn decode_to_wav(bytes: Vec<u8>, container: &str) -> Result<Vec<u8>, &'static str> {
    if !decodes(container) {
        return Err("audio-container-unsupported");
    }
    let mut hint = Hint::new();
    hint.with_extension(match container {
        "mp4" => "m4a",
        other => other,
    });
    let mss = MediaSourceStream::new(Box::new(std::io::Cursor::new(bytes)), Default::default());
    let mut format = symphonia::default::get_probe()
        .probe(
            &hint,
            mss,
            FormatOptions::default(),
            MetadataOptions::default(),
        )
        .map_err(|_| "audio-probe-failed")?;
    let track = format
        .default_track(TrackType::Audio)
        .ok_or("audio-no-track")?;
    let track_id = track.id;
    let params = track
        .codec_params
        .as_ref()
        .and_then(|p| p.audio())
        .ok_or("audio-codec-unsupported")?;
    let mut decoder = symphonia::default::get_codecs()
        .make_audio_decoder(params, &AudioDecoderOptions::default())
        .map_err(|_| "audio-codec-unsupported")?;

    let mut rate: u32 = 0;
    let mut mono: Vec<i16> = Vec::new();
    let mut interleaved: Vec<f32> = Vec::new();
    let mut max_frames: usize = usize::MAX;
    loop {
        let packet = match format.next_packet() {
            Ok(Some(p)) => p,
            Ok(None) => break,
            // A truncated tail ends the stream; what was decoded so far is kept.
            Err(SymErr::IoError(_)) => break,
            Err(_) => return Err("audio-decode-failed"),
        };
        if packet.track_id != track_id {
            continue;
        }
        let buf = match decoder.decode(&packet) {
            Ok(b) => b,
            // A corrupt packet is skipped, as players do; a fatal error stops.
            Err(SymErr::DecodeError(_)) => continue,
            Err(_) => return Err("audio-decode-failed"),
        };
        let spec = buf.spec();
        let ch = spec.channels().count();
        if rate == 0 {
            rate = spec.rate();
            // SECURITY: the WAV path accepts 8..192 kHz; checked here before any allocation grows.
            if !(8_000..=192_000).contains(&rate) {
                return Err("audio-sample-rate-unsupported");
            }
            max_frames = (rate as f64 * crate::speech_asr_candle::MAX_AUDIO_SECS) as usize;
        } else if spec.rate() != rate {
            return Err("audio-sample-rate-unsupported");
        }
        if !(1..=8).contains(&ch) {
            return Err("audio-channels-unsupported");
        }
        let frames = buf.frames();
        // SECURITY: decompression bomb guard - stop before the decoded audio passes the duration cap (CWE-409).
        if mono.len().saturating_add(frames) > max_frames {
            return Err("audio-too-long");
        }
        interleaved.resize(frames * ch, 0.0);
        buf.copy_to_slice_interleaved(&mut interleaved);
        for f in interleaved.chunks_exact(ch) {
            let avg = f.iter().sum::<f32>() / ch as f32;
            mono.push((avg.clamp(-1.0, 1.0) * 32767.0).round() as i16);
        }
    }
    if mono.is_empty() || rate == 0 {
        return Err("audio-no-samples");
    }
    Ok(wav_s16_mono(&mono, rate))
}

/// Any supported upload (WAV, FLAC, MP3, Ogg Vorbis, MP4/M4A AAC) to mono 16 kHz samples: WAV goes straight to
/// the bounded WAV decoder, compressed containers are decoded here first.
///
/// # Errors
/// `unknown-audio-format`, any [`decode_to_wav`] reason, or a WAV decoder reason.
pub fn decode_any_to_mono_16k(
    bytes: Vec<u8>,
) -> Result<crate::speech_asr_candle::Pcm16k, &'static str> {
    let container = crate::speech::sniff_audio(&bytes).map_err(|_| "unknown-audio-format")?;
    let wav = if container == "wav" {
        bytes
    } else {
        decode_to_wav(bytes, container)?
    };
    crate::speech_asr_candle::decode_wav_to_mono_16k(&wav)
}

/// A canonical 44-byte-header PCM s16le mono WAV.
fn wav_s16_mono(samples: &[i16], rate: u32) -> Vec<u8> {
    let data_len = (samples.len() * 2) as u32;
    let mut out = Vec::with_capacity(44 + samples.len() * 2);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&1u16.to_le_bytes()); // mono
    out.extend_from_slice(&rate.to_le_bytes());
    out.extend_from_slice(&(rate * 2).to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    for s in samples {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_what_it_does_not_decode() {
        assert_eq!(
            decode_to_wav(vec![0; 64], "webm"),
            Err("audio-container-unsupported")
        );
        assert_eq!(
            decode_to_wav(vec![0; 64], "wav"),
            Err("audio-container-unsupported")
        );
        assert!(decode_to_wav(b"fLaC garbage that is not a stream".to_vec(), "flac").is_err());
        assert!(decode_to_wav(vec![0xFF; 4096], "mp3").is_err());
    }

    #[test]
    fn wav_header_is_canonical() {
        let w = wav_s16_mono(&[0, 1, -1], 16_000);
        assert_eq!(&w[0..4], b"RIFF");
        assert_eq!(&w[8..12], b"WAVE");
        assert_eq!(w.len(), 44 + 6);
        let p = crate::speech_asr_candle::decode_wav_to_mono_16k(&w).unwrap();
        assert_eq!(p.samples.len(), 3);
    }
}
