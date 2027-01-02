// =============================================================================
// File: crates/nexus-runtime/src/media_pack_descriptors.rs
// Purpose: Opt-in deny-by-default descriptor catalog for ultra-light audio,
//          edge TTS, and GPU-gated local video packs from the 2026-12-31
//          18-video research dossier.
// Security controls (CCR-2, CCR-5; CWE-494, CWE-754; NIST CM-7/SA-11):
//   - Every descriptor sets `default_enabled: false` and
//     `silent_download_allowed: false`.
//   - Tracks mandatory third-party license/NOTICE obligations (`CMUDICT-LICENSE`).
// =============================================================================

//! Opt-in descriptors for light audio/TTS/video media packs (zero silent downloads).

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct MediaPackDescriptor {
    pub id: &'static str,
    pub title: &'static str,
    pub kind: &'static str,
    pub license: &'static str,
    pub required_notices: &'static [&'static str],
    pub approx_size_mb: u32,
    pub default_enabled: bool,
    pub silent_download_allowed: bool,
    pub study_only: bool,
    pub caveats: &'static str,
}

#[must_use]
pub fn default_media_pack_descriptors() -> Vec<MediaPackDescriptor> {
    vec![
        MediaPackDescriptor {
            id: "stt-cohere-transcribe-2-nano",
            title: "Cohere Transcribe 2.0 Nano (8-bit Offline STT)",
            kind: "stt",
            license: "Apache-2.0",
            required_notices: &["LICENSE"],
            approx_size_mb: 568,
            default_enabled: false,
            silent_download_allowed: false,
            study_only: false,
            caveats: "0.61% HushBench silence hallucination; no streaming, no diarization, weak on <4s auto-lang and noisy radio. Keep Whisper fallback.",
        },
        MediaPackDescriptor {
            id: "tts-kanti-tiny-c99",
            title: "Kanti Tiny Plain-C99 English TTS (Zero Heap / WASM)",
            kind: "tts",
            license: "Apache-2.0",
            required_notices: &["LICENSE", "NOTICE", "CMUDICT-LICENSE"],
            approx_size_mb: 1,
            default_enabled: false,
            silent_download_allowed: false,
            study_only: false,
            caveats: "254 KB engine+weights; English-only; misses ~20% rare words and >33% rare names. Slow on MCU hardware.",
        },
        MediaPackDescriptor {
            id: "video-wan22-sparkdiffusion-exp",
            title: "Wan 2.2 + SparkDiffusion + comfyui-mcp (RTX Linux Opt-In)",
            kind: "video",
            license: "MIT (comfyui-mcp); verify Wan2.2/SparkDiffusion upstream terms",
            required_notices: &["LICENSE"],
            approx_size_mb: 0,
            default_enabled: false,
            silent_download_allowed: false,
            study_only: false,
            caveats: "Paper 25s/5s speed is 720p on RTX 5090 Linux; free speed file is 480p silent. Strong NVIDIA GPU required.",
        },
        MediaPackDescriptor {
            id: "spatial-bloodshot-study",
            title: "Bloodshot Code-Driven 3D Film Studio (Study Reference)",
            kind: "spatial_video",
            license: "Verify upstream anomalyco/bloodshot terms (Blood is MIT)",
            required_notices: &["LICENSE"],
            approx_size_mb: 0,
            default_enabled: false,
            silent_download_allowed: false,
            study_only: true,
            caveats: "Pre-alpha, macOS 15 + Apple Silicon only; study reference for U39 Nexus-Spatial-Core.",
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_media_packs_are_deny_by_default_and_carry_required_notices() {
        let items = default_media_pack_descriptors();
        assert_eq!(items.len(), 4);
        assert!(items
            .iter()
            .all(|d| !d.default_enabled && !d.silent_download_allowed));
        let kanti = items.iter().find(|d| d.id == "tts-kanti-tiny-c99").unwrap();
        assert!(kanti.required_notices.contains(&"CMUDICT-LICENSE"));
        assert!(kanti.required_notices.contains(&"NOTICE"));
    }
}
