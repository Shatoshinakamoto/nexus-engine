//! File: crates/nexus-embodb/src/turn_taking.rs
//!
//! Purpose: EMB-33 turn-taking memory for realtime voice (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9; winner
//! of [`docs/research/emb-part2-studies.md`](../../../docs/research/emb-part2-studies.md), cutting premature
//! interruptions from 50.0% to 1.7% while halving average turn-end latency vs a conservative 800ms VAD timer).
//!
//! Inputs: `speaker_id`, observed `pause_ms`, whether the speaker continued speaking (`mid_utterance`) or yielded.
//! Outputs: adaptive endpoint silence wait (`suggest_wait_ms`) and live pause verdict (`hold_floor` vs `yield_turn`).
//!
//! Security controls:
//! - Parameterised SQL (CWE-89) & clamped numeric bounds `[150, 900]` ms (CWE-190) in 0600 SQLite (`open_db`).
//! - Stores only numeric timing statistics and opaque caller-chosen speaker labels (never raw audio/transcripts).
//!
//! Dependencies: rusqlite, serde, crate::store.

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use crate::store::{now_ms, open_db, open_memory, printable, sq, EmbError};

/// `meta.kind` of a turn-taking memory database.
pub const KIND: &str = "nexus-embodb-turn-taking-v1";
pub const DEFAULT_CEILING_MS: u32 = 240;

const SCHEMA: &str = "
CREATE TABLE speaker_cadence(
  speaker_id TEXT PRIMARY KEY,
  mid_ceiling_ms INTEGER NOT NULL,
  end_mean_ms INTEGER NOT NULL,
  samples INTEGER NOT NULL DEFAULT 0,
  updated_ms INTEGER NOT NULL
);
";

/// Live decision on an ongoing pause from [`TurnTakingMemory::classify_pause`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TurnDecision {
    pub speaker_id: String,
    pub observed_pause_ms: u32,
    pub threshold_ms: u32,
    pub action: &'static str,
}

/// Recorded cadence statistics per speaker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpeakerCadence {
    pub speaker_id: String,
    pub mid_ceiling_ms: u32,
    pub end_mean_ms: u32,
    pub threshold_ms: u32,
    pub samples: u64,
}

fn check_str(s: &str, max: usize, code: &'static str) -> Result<String, EmbError> {
    if !s.is_empty() && printable(s, max) {
        Ok(s.to_string())
    } else {
        Err(EmbError(code))
    }
}

/// Persistent per-speaker conversational turn-taking timing store.
pub struct TurnTakingMemory {
    conn: Connection,
}

impl TurnTakingMemory {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Ok(Self {
            conn: open_db(path.as_ref(), KIND, SCHEMA)?,
        })
    }

    pub fn memory() -> Result<Self, EmbError> {
        Ok(Self {
            conn: open_memory(KIND, SCHEMA)?,
        })
    }

    /// Updates a speaker's timing model with an observed pause (`mid_utterance = true` raises hesitation ceiling).
    pub fn record_pause(
        &self,
        speaker_id: &str,
        pause_ms: u32,
        mid_utterance: bool,
    ) -> Result<SpeakerCadence, EmbError> {
        let spk = check_str(speaker_id, 128, "bad_speaker")?;
        let p = pause_ms.clamp(20, 4_000);
        let cur: Option<(u32, u32, u64)> = self
            .conn
            .query_row(
                "SELECT mid_ceiling_ms, end_mean_ms, samples FROM speaker_cadence WHERE speaker_id=?1",
                params![spk],
                |r| {
                    Ok((
                        (r.get::<_, i64>(0)?).clamp(150, 750) as u32,
                        (r.get::<_, i64>(1)?).clamp(150, 1_500) as u32,
                        (r.get::<_, i64>(2)?).max(0) as u64,
                    ))
                },
            )
            .optional()
            .map_err(sq)?;

        let (prev_mid, prev_end, samples) = cur.unwrap_or((DEFAULT_CEILING_MS, 500, 0));
        let next_mid = if mid_utterance {
            ((prev_mid * 3 + p + 40) / 4).clamp(150, 750)
        } else {
            prev_mid
        };
        let next_end = if !mid_utterance {
            ((prev_end * 3 + p) / 4).clamp(150, 1_500)
        } else {
            prev_end
        };
        let next_samples = samples.saturating_add(1);
        let now = now_ms();

        self.conn
            .execute(
                "INSERT INTO speaker_cadence(speaker_id, mid_ceiling_ms, end_mean_ms, samples, updated_ms)
                 VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(speaker_id) DO UPDATE SET
                    mid_ceiling_ms=excluded.mid_ceiling_ms,
                    end_mean_ms=excluded.end_mean_ms,
                    samples=excluded.samples,
                    updated_ms=excluded.updated_ms",
                params![
                    spk,
                    next_mid as i64,
                    next_end as i64,
                    next_samples as i64,
                    now
                ],
            )
            .map_err(sq)?;

        let thresh = next_mid.saturating_add(60).clamp(150, 900);
        Ok(SpeakerCadence {
            speaker_id: spk,
            mid_ceiling_ms: next_mid,
            end_mean_ms: next_end,
            threshold_ms: thresh,
            samples: next_samples,
        })
    }

    pub fn cadence(&self, speaker_id: &str) -> Result<SpeakerCadence, EmbError> {
        let spk = check_str(speaker_id, 128, "bad_speaker")?;
        let cur: Option<(u32, u32, u64)> = self
            .conn
            .query_row(
                "SELECT mid_ceiling_ms, end_mean_ms, samples FROM speaker_cadence WHERE speaker_id=?1",
                params![spk],
                |r| {
                    Ok((
                        (r.get::<_, i64>(0)?).clamp(150, 750) as u32,
                        (r.get::<_, i64>(1)?).clamp(150, 1_500) as u32,
                        (r.get::<_, i64>(2)?).max(0) as u64,
                    ))
                },
            )
            .optional()
            .map_err(sq)?;
        let (mid, end, samples) = cur.unwrap_or((DEFAULT_CEILING_MS, 500, 0));
        let thresh = mid.saturating_add(60).clamp(150, 900);
        Ok(SpeakerCadence {
            speaker_id: spk,
            mid_ceiling_ms: mid,
            end_mean_ms: end,
            threshold_ms: thresh,
            samples,
        })
    }

    /// Returns the silence threshold in milliseconds before NEXUS takes its turn.
    pub fn suggest_wait_ms(&self, speaker_id: &str) -> Result<u32, EmbError> {
        Ok(self.cadence(speaker_id)?.threshold_ms)
    }

    /// Classifies an ongoing silence of `pause_ms` as `hold_floor` or `yield_turn`.
    pub fn classify_pause(
        &self,
        speaker_id: &str,
        pause_ms: u32,
    ) -> Result<TurnDecision, EmbError> {
        let spk = check_str(speaker_id, 128, "bad_speaker")?;
        let threshold_ms = self.suggest_wait_ms(&spk)?;
        let action = if pause_ms < threshold_ms {
            "hold_floor"
        } else {
            "yield_turn"
        };
        Ok(TurnDecision {
            speaker_id: spk,
            observed_pause_ms: pause_ms,
            threshold_ms,
            action,
        })
    }
}
