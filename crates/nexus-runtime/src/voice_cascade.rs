//! `UNX-RUN-07`: the cascade voice pipeline - speech in, speech out,
//! through a language model.
//!
//! The cascade is three stages in a fixed order: **transcribe** (the
//! speech-to-text worker, `UNX-RUN-06`), **generate** (the neutral chat
//! surface), **synthesize** (the text-to-speech worker, `UNX-RUN-06`).
//! The orchestration contract lands here as a pure planner and recorder:
//! every stage names where its artifact came from (supplied by the caller,
//! the native chat route, the isolated worker) and what it awaits, and the
//! whole run is refused - never silently degraded - when a stage has
//! neither an artifact nor a wired backend. Voice cloning is refused
//! without a consent record at the planning stage (`UNX-D10`,
//! `UNX-SEC-15`) exactly as the task contract gates it.
//!
//! The done-when - "speech in, speech out through a language model" -
//! completes when the isolated workers and a loaded model serve the
//! stages; the orchestration, the record shape and every refusal are
//! testable today with supplied artifacts.

use serde::{Deserialize, Serialize};
use serde_json::json;

/// Most characters one supplied transcript may carry (`CWE-400`).
pub const MAX_TRANSCRIPT_CHARS: usize = 2048;
/// Most characters one supplied response may carry (`CWE-400`).
pub const MAX_RESPONSE_CHARS: usize = 4096;
/// Most characters one voice name may carry.
pub const MAX_VOICE_CHARS: usize = 128;

/// One cascade stage, in execution order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CascadeStage {
    /// The stage id, in pipeline order.
    pub stage: &'static str,
    /// What the stage consumes and produces.
    pub meaning: &'static str,
    /// Who serves it.
    pub server: &'static str,
    /// The honest state today (`ready` | `awaiting-model` | `awaiting-backend`).
    pub state: &'static str,
}

/// The declared cascade stages, in order.
pub fn cascade_stages() -> &'static [CascadeStage] {
    static STAGES: &[CascadeStage] = &[
        CascadeStage {
            stage: "transcribe",
            meaning: "audio bytes become a transcript (speech-to-text worker)",
            server: "the isolated speech worker (UNX-RUN-06 whisper.cpp dialect)",
            state: "awaiting-backend",
        },
        CascadeStage {
            stage: "generate",
            meaning: "the transcript (plus the conversation context) becomes an answer through the language model",
            server: "the native chat surface (POST /v1/chat/completions)",
            state: "awaiting-model",
        },
        CascadeStage {
            stage: "synthesize",
            meaning: "the answer becomes speech (text-to-speech worker)",
            server: "the isolated speech worker (Piper voice pair, UNX-FMT-10)",
            state: "awaiting-backend",
        },
    ];
    STAGES
}

/// Where a stage's artifact came from in one run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum ArtifactSource {
    /// Supplied by the caller (the dry-run step mode, or a wired worker).
    #[serde(rename = "supplied")]
    Supplied,
    /// The native chat route serves it (with a loaded model).
    #[serde(rename = "native-route")]
    NativeRoute,
    /// The isolated worker serves it.
    #[serde(rename = "isolated-worker")]
    IsolatedWorker,
}

/// One recorded stage of a planned run.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StageRecord {
    pub stage: &'static str,
    pub source: ArtifactSource,
    /// What the stage awaits, when it is not ready (`empty` when done).
    pub awaits: String,
    /// Bounded artifact facts (chars, handle id - never bytes).
    pub detail: String,
}

/// The cascade request (everything optional; the planner names what is
/// missing rather than guessing).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CascadeRequest {
    /// The uploaded audio handle (`media/uploads/<32hex>.<ext>` from
    /// `UNX-API-14`), when speech comes in.
    #[serde(default)]
    pub audio_handle: Option<String>,
    /// A supplied transcript skips the transcribe stage.
    #[serde(default)]
    pub transcript: Option<String>,
    /// A supplied response skips the generate stage.
    #[serde(default)]
    pub response: Option<String>,
    /// The voice id for the synthesize stage (a Piper voice pair).
    #[serde(default)]
    pub voice: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    /// Voice cloning is a distinct, consent-gated request.
    #[serde(default)]
    pub voice_cloning: bool,
}

/// The planned cascade run.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CascadePlan {
    /// The stage records, in order.
    pub stages: Vec<StageRecord>,
    /// Named refusals; non-empty means the run must not proceed.
    pub refusals: Vec<String>,
    /// True when every stage has an artifact source.
    pub complete: bool,
    /// The declared stages, for the caller's reference.
    pub stage_table: &'static [CascadeStage],
}

impl CascadePlan {
    pub fn loadable(&self) -> bool {
        self.refusals.is_empty()
    }
}

/// Validates the media handle form (`media/uploads/<32hex>.<ext>`).
fn valid_audio_handle(handle: &str) -> bool {
    let path = handle.trim();
    if let Some(rest) = path.strip_prefix("media/uploads/") {
        let (stem, ext) = match rest.rsplit_once('.') {
            Some(pair) => pair,
            None => return false,
        };
        return stem.len() == 32
            && stem.bytes().all(|b| b.is_ascii_hexdigit())
            && !ext.is_empty()
            && ext.len() <= 8
            && ext.bytes().all(|b| b.is_ascii_alphanumeric());
    }
    false
}

/// Builds the cascade plan for one request. Pure: no stage is executed,
/// nothing is decoded; the plan is the record the run follows.
pub fn plan_cascade(request: &CascadeRequest) -> Result<CascadePlan, String> {
    let mut refusals: Vec<String> = Vec::new();
    let mut stages: Vec<StageRecord> = Vec::new();

    if request.voice_cloning {
        // The consent gate fires at planning time (`UNX-D10`, `UNX-SEC-15`):
        // without a written per-person per-purpose consent record the run
        // is refused before any stage executes.
        return Ok(CascadePlan {
            stages: vec![StageRecord {
                stage: "transcribe",
                source: ArtifactSource::IsolatedWorker,
                awaits: "consent-required".to_string(),
                detail: "voice cloning requires a written per-person per-purpose consent record (UNX-SEC-15); none is on file".to_string(),
            }],
            refusals: vec!["consent-required:voice-cloning".to_string()],
            complete: false,
            stage_table: cascade_stages(),
        });
    }

    // Stage 1: transcribe.
    match (&request.audio_handle, &request.transcript) {
        (Some(handle), _) => {
            if !valid_audio_handle(handle) {
                return Err(format!("audio-handle-invalid:{handle}"));
            }
            if let Some(t) = &request.transcript {
                let _ = t;
                refusals.push("input-ambiguous:audio-handle-and-transcript".to_string());
            }
            stages.push(StageRecord {
                stage: "transcribe",
                source: ArtifactSource::IsolatedWorker,
                awaits: "awaiting-backend".to_string(),
                detail: format!("audio:{handle}"),
            });
        }
        (None, Some(transcript)) => {
            let chars = transcript.chars().count();
            if chars > MAX_TRANSCRIPT_CHARS {
                return Err(format!(
                    "transcript-too-long:{}>{}",
                    chars, MAX_TRANSCRIPT_CHARS
                ));
            }
            stages.push(StageRecord {
                stage: "transcribe",
                source: ArtifactSource::Supplied,
                awaits: "none".to_string(),
                detail: format!("transcript-chars:{chars}"),
            });
        }
        (None, None) => {
            refusals.push("input-required:audio-handle-or-transcript".to_string());
        }
    }

    // Stage 2: generate.
    match &request.response {
        Some(response) => {
            let chars = response.chars().count();
            if chars > MAX_RESPONSE_CHARS {
                return Err(format!(
                    "response-too-long:{}>{}",
                    chars, MAX_RESPONSE_CHARS
                ));
            }
            if response.trim().is_empty() {
                refusals.push("response-empty".to_string());
            }
            stages.push(StageRecord {
                stage: "generate",
                source: ArtifactSource::Supplied,
                awaits: "none".to_string(),
                detail: format!("response-chars:{chars}"),
            });
        }
        None => {
            stages.push(StageRecord {
                stage: "generate",
                source: ArtifactSource::NativeRoute,
                awaits: "awaiting-model".to_string(),
                detail: "the native chat surface generates when a model is loaded (QA-03)"
                    .to_string(),
            });
        }
    }

    // Stage 3: synthesize.
    match &request.voice {
        Some(voice) => {
            let trimmed = voice.trim();
            if trimmed.is_empty() {
                refusals.push("voice-empty".to_string());
            } else if trimmed.chars().count() > MAX_VOICE_CHARS {
                return Err(format!(
                    "voice-too-long:{}>{}",
                    trimmed.chars().count(),
                    MAX_VOICE_CHARS
                ));
            } else if trimmed.chars().any(|c| c.is_control()) {
                refusals.push("voice-not-display-safe".to_string());
            }
            stages.push(StageRecord {
                stage: "synthesize",
                source: ArtifactSource::IsolatedWorker,
                awaits: "awaiting-backend".to_string(),
                detail: format!("voice:{trimmed}"),
            });
        }
        None => {
            refusals.push("voice-required-for-speech-out".to_string());
        }
    }

    // "Complete" means every stage has its final artifact now - a stage
    // that awaits a backend is planned but not resolved, so the run is
    // honestly incomplete until the workers serve it.
    let complete = refusals.is_empty() && stages.iter().all(|s| s.awaits == "none");
    Ok(CascadePlan {
        complete,
        refusals,
        stages,
        stage_table: cascade_stages(),
    })
}

/// The contract served on `GET /v1/nexus/voice/cascade`.
pub fn contract_json() -> serde_json::Value {
    json!({
        "stages": cascade_stages(),
        "request_fields": {
            "audio_handle": "media/uploads/<32hex>.<ext> (UNX-API-14) - speech in",
            "transcript": "a supplied transcript skips the transcribe stage",
            "response": "a supplied response skips the generate stage",
            "voice": "the Piper voice id - required for speech out",
            "language": "optional ISO 639-1 hint for the transcribe stage",
            "voice_cloning": "consent-gated (UNX-D10, UNX-SEC-15): refused without a written per-person per-purpose consent record",
        },
        "done_when": "speech in, speech out through a language model - the stages complete when the isolated workers and a loaded model serve them; the orchestration and every refusal are testable today",
        "caps": {
            "max_transcript_chars": MAX_TRANSCRIPT_CHARS,
            "max_response_chars": MAX_RESPONSE_CHARS,
            "max_voice_chars": MAX_VOICE_CHARS,
        },
    })
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_full_supplied_cascade_plans_to_one_honest_await() {
        let request = CascadeRequest {
            audio_handle: Some("media/uploads/0123456789abcdef0123456789abcdef.wav".to_string()),
            transcript: Some("what is the weather".to_string()),
            response: Some("It is sunny today.".to_string()),
            voice: Some("en_US-amy-medium".to_string()),
            language: Some("en".to_string()),
            voice_cloning: false,
        };
        let plan = plan_cascade(&request).expect("plan");
        // An audio handle AND a transcript is ambiguous.
        assert!(
            plan.refusals.iter().any(|r| r.contains("input-ambiguous")),
            "refusals: {:?}",
            plan.refusals
        );
        // Without the ambiguity: transcribe + generate supplied,
        // synthesize awaiting the worker.
        let request2 = CascadeRequest {
            audio_handle: None,
            transcript: request.transcript.clone(),
            response: request.response.clone(),
            voice: request.voice.clone(),
            language: request.language.clone(),
            voice_cloning: false,
        };
        let plan2 = plan_cascade(&request2).expect("plan");
        assert!(plan2.loadable(), "refusals: {:?}", plan2.refusals);
        assert_eq!(plan2.stages.len(), 3);
        assert_eq!(plan2.stages[0].source, ArtifactSource::Supplied);
        assert_eq!(plan2.stages[1].source, ArtifactSource::Supplied);
        assert_eq!(plan2.stages[2].source, ArtifactSource::IsolatedWorker);
        assert_eq!(plan2.stages[2].awaits, "awaiting-backend");
        // The plan is not "complete" while a stage awaits a backend.
        assert!(!plan2.complete);
    }

    #[test]
    fn missing_pieces_are_named_refusals_not_guesses() {
        // Nothing supplied at all.
        let plan = plan_cascade(&CascadeRequest::default()).expect("plan");
        assert!(
            plan.refusals
                .contains(&"input-required:audio-handle-or-transcript".to_string()),
            "refusals: {:?}",
            plan.refusals
        );
        // No voice means no speech out.
        let plan = plan_cascade(&CascadeRequest {
            transcript: Some("hello".to_string()),
            ..Default::default()
        })
        .expect("plan");
        assert!(plan
            .refusals
            .contains(&"voice-required-for-speech-out".to_string()));
        // A malformed audio handle is refused with the value.
        assert!(plan_cascade(&CascadeRequest {
            audio_handle: Some("../escape.wav".to_string()),
            ..Default::default()
        })
        .unwrap_err()
        .contains("audio-handle-invalid:../escape.wav"));
        // An empty response is a named refusal.
        let plan = plan_cascade(&CascadeRequest {
            transcript: Some("hi".to_string()),
            response: Some("   ".to_string()),
            voice: Some("v".to_string()),
            ..Default::default()
        })
        .expect("plan");
        assert!(plan.refusals.contains(&"response-empty".to_string()));
        // Caps are named with both numbers.
        assert!(plan_cascade(&CascadeRequest {
            transcript: Some("x".repeat(MAX_TRANSCRIPT_CHARS + 1)),
            ..Default::default()
        })
        .unwrap_err()
        .contains(&format!(
            "transcript-too-long:{}>{}",
            MAX_TRANSCRIPT_CHARS + 1,
            MAX_TRANSCRIPT_CHARS
        )));
    }

    #[test]
    fn voice_cloning_is_refused_at_planning_time() {
        let request = CascadeRequest {
            voice_cloning: true,
            transcript: Some("hello".to_string()),
            voice: Some("cloned-voice".to_string()),
            ..Default::default()
        };
        let plan = plan_cascade(&request).expect("plan");
        assert!(!plan.loadable());
        assert_eq!(
            plan.refusals,
            vec!["consent-required:voice-cloning".to_string()]
        );
        assert_eq!(plan.stages.len(), 1);
        assert!(plan.stages[0].detail.contains("per-person per-purpose"));
    }

    #[test]
    fn the_contract_names_the_stages_and_the_done_when() {
        let contract = contract_json();
        let stages = contract["stages"].as_array().unwrap();
        assert_eq!(stages.len(), 3);
        assert_eq!(stages[0]["stage"], "transcribe");
        assert_eq!(stages[1]["stage"], "generate");
        assert_eq!(stages[2]["stage"], "synthesize");
        assert_eq!(stages[1]["state"], "awaiting-model");
        assert!(contract["done_when"]
            .as_str()
            .unwrap()
            .contains("speech out"));
        assert!(contract["request_fields"]["voice_cloning"]
            .as_str()
            .unwrap()
            .contains("UNX-SEC-15"));
        assert_eq!(contract["caps"]["max_response_chars"], 4096);
    }
}
