//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/audio_decoder_ring.rs
// Purpose: RCR-12 — ring of Whisper and MusicGen decoder sessions over one
//          loaded model, tracking sliding audio window boundaries (Whisper) and
//          mid-piece text-condition epoch changes (MusicGen).
// Inputs / trust boundaries: Session IDs, window sizes, and condition text
//          hashes are UNTRUSTED inputs validated before ring mutation.
// Security controls:
//   - CWE-400 (resource exhaustion): caps concurrent ring slots
//     (`MAX_RING_SESSIONS = 16`) and window duration (`MAX_WINDOW_MS = 30_000`).
//   - CWE-639 / CWE-203: session lookups/retires check ownership uniformly.
//   - CCR-1 / CCR-5: zero background threads; deterministic round-robin cursor.
//   - NIST SP 800-53 SC-5 / SI-10; OWASP ASVS L2 V5.1.
// Dependencies: `std`, `serde`, `thiserror` (workspace pins only).
// =============================================================================

//! Multi-session Whisper/MusicGen decoder ring (`RCR-12`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum decoder sessions sharing one loaded audio model (`CWE-400`).
pub const MAX_RING_SESSIONS: usize = 16;
/// Maximum Whisper streaming audio window length in ms (`30 s`, `CWE-400`).
pub const MAX_WINDOW_MS: u64 = 30_000;

/// Audio decoder mode sharing the ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioDecoderKind {
    WhisperWindow,
    MusicGenStream,
}

/// Errors returned by [`AudioDecoderRing`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AudioRingError {
    #[error("invalid identifier")]
    InvalidId,
    #[error("ring capacity reached ({limit})")]
    RingFull { limit: usize },
    #[error("window_ms must be in 100..={MAX_WINDOW_MS}")]
    InvalidWindow,
    #[error("session not found")]
    NotFound,
}

/// Active session state inside the ring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioSessionSlot {
    pub id: String,
    pub owner: String,
    pub kind: AudioDecoderKind,
    pub window_ms: u64,
    pub step_index: u64,
    pub condition_epoch: u64,
    pub condition_label: String,
}

/// Deterministic round-robin ring multiplexing one loaded Whisper or MusicGen engine.
#[derive(Debug)]
pub struct AudioDecoderRing {
    max_sessions: usize,
    cursor: usize,
    slots: Vec<AudioSessionSlot>,
}

impl Default for AudioDecoderRing {
    fn default() -> Self {
        Self::new(MAX_RING_SESSIONS)
    }
}

fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

impl AudioDecoderRing {
    /// Creates a ring clamping capacity to `1..=MAX_RING_SESSIONS`.
    #[must_use]
    pub fn new(max_sessions: usize) -> Self {
        let cap = if max_sessions == 0 || max_sessions > MAX_RING_SESSIONS {
            MAX_RING_SESSIONS
        } else {
            max_sessions
        };
        Self {
            max_sessions: cap,
            cursor: 0,
            slots: Vec::new(),
        }
    }

    /// Registers a new Whisper or MusicGen session in the ring.
    pub fn add_session(
        &mut self,
        id: &str,
        owner: &str,
        kind: AudioDecoderKind,
        window_ms: u64,
        condition_label: &str,
    ) -> Result<AudioSessionSlot, AudioRingError> {
        // SECURITY: validate identifiers, window bounds, and ring capacity (CWE-20, CWE-400).
        if !valid_id(id) || !valid_id(owner) {
            return Err(AudioRingError::InvalidId);
        }
        if !(100..=MAX_WINDOW_MS).contains(&window_ms) {
            return Err(AudioRingError::InvalidWindow);
        }
        if self.slots.len() >= self.max_sessions || self.slots.iter().any(|s| s.id == id) {
            return Err(AudioRingError::RingFull {
                limit: self.max_sessions,
            });
        }
        let slot = AudioSessionSlot {
            id: id.into(),
            owner: owner.into(),
            kind,
            window_ms,
            step_index: 0,
            condition_epoch: 0,
            condition_label: condition_label.trim().chars().take(128).collect(),
        };
        self.slots.push(slot.clone());
        Ok(slot)
    }

    /// Selects the next session in round-robin order and advances its step boundary.
    pub fn next_step(&mut self) -> Option<AudioSessionSlot> {
        if self.slots.is_empty() {
            return None;
        }
        let idx = self.cursor % self.slots.len();
        self.cursor = (idx + 1) % self.slots.len();
        self.slots[idx].step_index = self.slots[idx].step_index.saturating_add(1);
        Some(self.slots[idx].clone())
    }

    /// Schedules a mid-piece MusicGen text-condition change at the next step boundary (`CWE-639`).
    pub fn update_condition(
        &mut self,
        owner: &str,
        id: &str,
        new_label: &str,
    ) -> Result<AudioSessionSlot, AudioRingError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.id == id && s.owner == owner)
            .ok_or(AudioRingError::NotFound)?;
        slot.condition_epoch = slot.condition_epoch.saturating_add(1);
        slot.condition_label = new_label.trim().chars().take(128).collect();
        Ok(slot.clone())
    }

    /// Removes an owner-matched session from the ring (`CWE-639`).
    pub fn remove(&mut self, owner: &str, id: &str) -> Result<AudioSessionSlot, AudioRingError> {
        let pos = self
            .slots
            .iter()
            .position(|s| s.id == id && s.owner == owner)
            .ok_or(AudioRingError::NotFound)?;
        let removed = self.slots.remove(pos);
        if self.slots.is_empty() {
            self.cursor = 0;
        } else {
            self.cursor %= self.slots.len();
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_robins_sessions_and_isolates_condition_updates() {
        let mut ring = AudioDecoderRing::new(2);
        ring.add_session("w1", "u1", AudioDecoderKind::WhisperWindow, 4_000, "en")
            .unwrap();
        ring.add_session("m1", "u2", AudioDecoderKind::MusicGenStream, 8_000, "calm")
            .unwrap();
        assert!(matches!(
            ring.add_session("x", "u1", AudioDecoderKind::WhisperWindow, 1_000, ""),
            Err(AudioRingError::RingFull { limit: 2 })
        ));
        assert_eq!(ring.next_step().unwrap().id, "w1");
        assert_eq!(ring.next_step().unwrap().id, "m1");
        assert_eq!(ring.next_step().unwrap().step_index, 2);

        // Cross-owner condition update fails closed (CWE-639).
        assert_eq!(
            ring.update_condition("u1", "m1", "hijack"),
            Err(AudioRingError::NotFound)
        );
        let updated = ring.update_condition("u2", "m1", "upbeat").unwrap();
        assert_eq!(updated.condition_epoch, 1);
        assert_eq!(updated.condition_label, "upbeat");
        assert!(ring.remove("u2", "m1").is_ok());
    }
}
