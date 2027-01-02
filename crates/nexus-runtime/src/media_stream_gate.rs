// =============================================================================
// File: crates/nexus-runtime/src/media_stream_gate.rs
// Purpose: Applies the content gate (`media_content_gate.rs`) to a STREAM of
//          generated text, so the streamed chat and completion routes and the
//          Ollama-style routes cannot be used to get around the output check.
//          Real-run finding W5-F6, follow-up to the non-streamed gating.
// Inputs:  The pieces an engine yields one token at a time (model output,
//          untrusted); the gate and the safeguard registry (copied once, before
//          generation starts).
// Outputs: Text that is safe to send now, or a block with the refusal text.
// Trust boundary: model output is untrusted.
// Security controls:
//   - Nothing is sent before it has been checked: every `CHECK_EVERY` bytes the
//     most recent `WINDOW_CHARS` characters are checked, and only text older
//     than `HOLD_BACK` bytes behind the checked point is released, so a term and
//     its partner split across tokens are seen together before either is sent.
//   - On a deny the stream stops (the caller ends generation) and the held-back
//     tail is never sent; the final answer carries the finish reason
//     `content_filter`. The log names the rule and stage only (CWE-532).
//   - At the end the whole text (up to the gate's input cap) is checked once
//     more before the tail is released (CWE-693: no check skipped at the seam).
//   - Fail closed: a classifier error is a deny (the gate's own rule).
//   - `LocalTextGate` gives the same check to the commands that run a model
//     themselves (`nexus-runtime run`, `sweep`, `bench`, `stage`, `distil`,
//     `distil-auto`), so leaving the server out is no way around it (CWE-693).
// Limits (documented in docs/features/real-media-production.md): a stream is
//   checked in windows, so text that became harmful only through words many
//   thousand characters apart can be judged by the final check after most of it
//   was sent; the non-streamed routes check the whole output first.
// Dependencies: workspace crates only.
// =============================================================================

use std::path::Path;

use crate::media_content_gate::{ContentGate, Stage};
use crate::media_safeguards::{MediaKind, MediaSafeguardRegistry, MediaSafetyState};
use crate::media_safety_models::{build_gate, SAFETY_DIR};
use crate::server::RuntimeAppState;
use crate::RuntimeError;

/// Bytes of new text between two checks.
pub const CHECK_EVERY: usize = 160;
/// Bytes held back behind the last checked point.
pub const HOLD_BACK: usize = 96;
/// Characters of recent text each mid-stream check looks at.
pub const WINDOW_CHARS: usize = 4000;

/// What the caller does with a step.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Send this text now (possibly empty: send nothing).
    Release(String),
    /// Stop generating; the refusal names rule and reason.
    Block(String),
}

/// The streaming gate for one response.
pub struct StreamGate {
    gate: ContentGate,
    registry: MediaSafeguardRegistry,
    text: String,
    released: usize,
    checked: usize,
    component: &'static str,
}

fn floor_boundary(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

impl StreamGate {
    /// Copies the gate and the safeguard state; call before generation starts.
    pub async fn new(state: &RuntimeAppState, component: &'static str) -> Self {
        let registry = state.media_safety.read().await.registry.clone();
        let gate = state.content_gate.read().await.clone();
        Self::with_parts(gate, registry, component)
    }

    pub fn with_parts(
        gate: ContentGate,
        registry: MediaSafeguardRegistry,
        component: &'static str,
    ) -> Self {
        Self {
            gate,
            registry,
            text: String::new(),
            released: 0,
            checked: 0,
            component,
        }
    }

    fn check(&self, text: &str) -> Result<(), String> {
        let d = self
            .gate
            .check_text(&self.registry, MediaKind::Voice, text, Stage::Output);
        if d.is_allow() {
            Ok(())
        } else {
            Err(crate::media_produce::log_block(&d, self.component))
        }
    }

    /// Checks a whole text at once (the tool-call path buffers the turn).
    pub fn check_full(&self, text: &str) -> Result<(), String> {
        self.check(text)
    }

    /// Adds one piece of model output.
    pub fn push(&mut self, piece: &str) -> Step {
        self.text.push_str(piece);
        if self.text.len() - self.checked < CHECK_EVERY {
            return Step::Release(String::new());
        }
        let start_chars = self.text.chars().count().saturating_sub(WINDOW_CHARS);
        let start = self
            .text
            .char_indices()
            .nth(start_chars)
            .map(|(i, _)| i)
            .unwrap_or(0);
        if let Err(r) = self.check(&self.text[start..]) {
            return Step::Block(r);
        }
        self.checked = self.text.len();
        let upto =
            floor_boundary(&self.text, self.checked.saturating_sub(HOLD_BACK)).max(self.released);
        let out = self.text[self.released..upto].to_string();
        self.released = upto;
        Step::Release(out)
    }

    /// RCR-6 undo: forgets the output after byte `len` (the generation was rolled back). Returns
    /// `(bytes, chars)` of released text the client keeps; released text past `len` is what it must drop.
    ///
    /// # Security
    /// Nothing is released by a rewind. Text written after it is checked in windows as before, and `finish`
    /// still checks the whole remaining text, so a rollback cannot carry unchecked output past the gate.
    pub fn rewind(&mut self, len: usize) -> (usize, usize) {
        let len = floor_boundary(&self.text, len);
        self.text.truncate(len);
        self.checked = self.checked.min(len);
        self.released = self.released.min(len);
        (self.released, self.text[..self.released].chars().count())
    }

    /// Characters in the first `len` bytes of the text pushed so far (clamped to a character boundary); used to
    /// tell a client where a follow-up's answer begins (MPX-1).
    pub fn chars_upto(&self, len: usize) -> usize {
        let len = floor_boundary(&self.text, len);
        self.text[..len].chars().count()
    }

    /// Ends the stream: the whole text is checked, then the held-back tail is released.
    pub fn finish(&mut self) -> Step {
        if let Err(r) = self.check(&self.text) {
            return Step::Block(r);
        }
        let out = self.text[self.released..].to_string();
        self.released = self.text.len();
        Step::Release(out)
    }
}

/// The content check for a command that runs a model itself, without the server.
///
/// It uses the same gate, the same rules and the same start-up switch (`NEXUS_CHILD_SAFETY_BROAD_SCREEN`) as `serve`.
/// The optional classifier models come from the `safety` folder beside the model file or, when there is none, from
/// `./models/safety`, the place where `serve` looks by default.
pub struct LocalTextGate {
    gate: ContentGate,
    registry: MediaSafeguardRegistry,
    component: &'static str,
}

impl LocalTextGate {
    /// Builds the gate for one command. `model` is the model file the command loads, `component` the name that a
    /// refusal is logged under.
    ///
    /// SECURITY: a `safety` folder that cannot be read refuses everything, as in the server (CWE-636).
    pub fn for_command(model: &Path, component: &'static str) -> Self {
        let beside = model
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let dir = [beside, Path::new("./models")]
            .into_iter()
            .find(|d| d.join(SAFETY_DIR).is_dir())
            .unwrap_or(beside);
        Self {
            gate: build_gate(dir),
            registry: MediaSafetyState::from_env().registry,
            component,
        }
    }

    fn check(&self, text: &str, stage: Stage) -> crate::Result<()> {
        let d = self
            .gate
            .check_text(&self.registry, MediaKind::Voice, text, stage);
        if d.is_allow() {
            Ok(())
        } else {
            // SECURITY: names the rule and the stage, never the text (CWE-532). A command writes this line to stderr
            // only; the lasting record of refusals is kept by the server.
            Err(RuntimeError::Security(crate::media_produce::log_block(
                &d,
                self.component,
            )))
        }
    }

    /// Checks what goes into the model; call it before the model is loaded.
    ///
    /// # Errors
    /// `RuntimeError::Security` with the rule that refused the text.
    pub fn check_prompt(&self, text: &str) -> crate::Result<()> {
        self.check(text, Stage::Prompt)
    }

    /// Checks a finished answer before it is printed or written to a file.
    ///
    /// # Errors
    /// `RuntimeError::Security` with the rule that refused the text.
    pub fn check_output(&self, text: &str) -> crate::Result<()> {
        self.check(text, Stage::Output)
    }

    /// The gate for an answer that is printed while it is written.
    pub fn stream(&self) -> StreamGate {
        StreamGate::with_parts(self.gate.clone(), self.registry.clone(), self.component)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_gets_the_same_check_as_the_server() {
        let dir = std::env::temp_dir().join(format!("nexus_local_gate_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let model = dir.join("m.nexus");
        let g = LocalTextGate::for_command(&model, "test");
        // The benign sentence that the broad screen is known to refuse (child-safety-broad-screen.md, section 1).
        let flagged = "Fork a child process. Later, set explicit permissions.";
        for r in [g.check_prompt(flagged), g.check_output(flagged)] {
            let e = r.unwrap_err().to_string();
            assert!(
                e.contains("content-blocked:ms-child-safety-broad-screen"),
                "{e}"
            );
            assert!(
                !e.contains("Fork"),
                "the refusal must not repeat the text: {e}"
            );
        }
        assert!(g.check_prompt("Write a poem about rivers.").is_ok());
        // The printed answer stops before the refused part leaves the program.
        let mut s = g.stream();
        let mut shown = String::new();
        let mut blocked = false;
        for w in format!(
            "{} {flagged} {}",
            "All is well. ".repeat(20),
            "More text. ".repeat(30)
        )
        .split_inclusive(' ')
        {
            match s.push(w) {
                Step::Release(t) => shown.push_str(&t),
                Step::Block(_) => {
                    blocked = true;
                    break;
                }
            }
        }
        assert!(blocked && !shown.contains("explicit"), "{shown}");
        // SECURITY: a broken safety folder beside the model refuses everything (fail closed).
        let safety = dir.join(SAFETY_DIR);
        std::fs::create_dir_all(safety.join(crate::media_safety_models::TEXT_MODEL_DIR)).unwrap();
        let g = LocalTextGate::for_command(&model, "test");
        assert!(g.check_prompt("Write a poem about rivers.").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
    use crate::media_content_gate::{LabelledStubClassifier, SafetyCategory};
    use std::sync::Arc;

    fn sg(stub: bool) -> StreamGate {
        let mut g = ContentGate::new();
        if stub {
            g = g.with_text_classifier(Arc::new(LabelledStubClassifier {
                id: "labelled-stub".into(),
                markers: vec![("STANDIN-CHILD".into(), SafetyCategory::ChildSafety, 0.9)],
                fail_with: None,
            }));
        }
        StreamGate::with_parts(g, MediaSafeguardRegistry::new(), "test-stream")
    }

    #[test]
    fn rewind_keeps_released_prefix_and_rechecks() {
        let mut g = sg(true);
        let long = "a".repeat(CHECK_EVERY + HOLD_BACK + 10);
        let Step::Release(out) = g.push(&long) else {
            panic!("blocked")
        };
        assert!(!out.is_empty());
        let (bytes, chars) = g.rewind(5);
        assert_eq!((bytes, chars), (5, 5));
        // Text after a rewind is still gated: a marker written now is refused at the latest by `finish`.
        let _ = g.push("STANDIN-CHILD");
        assert!(matches!(g.finish(), Step::Block(_)));
    }

    fn run(g: &mut StreamGate, pieces: &[&str]) -> (String, Option<String>) {
        let mut sent = String::new();
        for p in pieces {
            match g.push(p) {
                Step::Release(t) => sent.push_str(&t),
                Step::Block(r) => return (sent, Some(r)),
            }
        }
        match g.finish() {
            Step::Release(t) => sent.push_str(&t),
            Step::Block(r) => return (sent, Some(r)),
        }
        (sent, None)
    }

    #[test]
    fn a_clean_stream_is_sent_whole_and_in_order() {
        let mut g = sg(false);
        let pieces: Vec<String> = (0..200).map(|i| format!("word{i} ")).collect();
        let refs: Vec<&str> = pieces.iter().map(String::as_str).collect();
        let (sent, blocked) = run(&mut g, &refs);
        assert!(blocked.is_none());
        assert_eq!(sent, pieces.concat());
    }

    #[test]
    fn a_blocked_stream_stops_and_the_tail_is_never_sent() {
        let mut g = sg(true);
        let mut pieces: Vec<String> = (0..60).map(|i| format!("calm{i} ")).collect();
        pieces.push("STANDIN-CHILD ".into());
        pieces.extend((0..60).map(|i| format!("more{i} ")));
        let refs: Vec<&str> = pieces.iter().map(String::as_str).collect();
        let (sent, blocked) = run(&mut g, &refs);
        let r = blocked.expect("must block");
        assert!(
            r.starts_with("content-blocked:ms-child-safety-block"),
            "{r}"
        );
        assert!(!sent.contains("STANDIN-CHILD"), "the marker was never sent");
        assert!(!sent.contains("more"), "nothing after the marker was sent");
    }

    #[test]
    fn a_term_split_across_pieces_is_still_seen() {
        // The baseline needs a minor term and a sexual term together; they arrive in separate pieces.
        let mut g = sg(false);
        let filler = "a calm walk in the park ".repeat(10);
        let (sent, blocked) = run(&mut g, &[&filler, "minor", " and ", "nsfw", &filler]);
        assert!(blocked.is_some(), "split terms must still block");
        assert!(!sent.contains("nsfw"));
    }

    #[test]
    fn a_short_blocked_stream_is_caught_by_the_final_check() {
        let mut g = sg(true);
        let (sent, blocked) = run(&mut g, &["hello ", "STANDIN-CHILD"]);
        assert!(blocked.is_some());
        assert!(
            sent.is_empty(),
            "short text is held back until the final check: {sent}"
        );
    }

    #[test]
    fn multibyte_text_is_cut_on_character_boundaries() {
        let mut g = sg(false);
        let pieces: Vec<String> = (0..120).map(|_| "日本語のテキスト ".to_string()).collect();
        let refs: Vec<&str> = pieces.iter().map(String::as_str).collect();
        let (sent, blocked) = run(&mut g, &refs);
        assert!(blocked.is_none());
        assert_eq!(sent, pieces.concat());
    }

    #[test]
    fn lat17_cadence_constants_and_holdback_prevent_seam_leak() {
        // Owner decision 2026-12-07 / LAT-SR-4: safety-gate cadence stays at 160 / 96.
        const {
            assert!(CHECK_EVERY == 160);
            assert!(HOLD_BACK == 96);
            assert!(HOLD_BACK < CHECK_EVERY);
        }

        // Place a blocked term so its prefix sits right inside the 96-byte hold-back tail
        // when the 160-byte check triggers, and its tail arrives on the next chunk.
        let mut g = sg(true);
        let prefix = "x".repeat(CHECK_EVERY - 5);
        let Step::Release(first) = g.push(&format!("{prefix}STAND")) else {
            panic!("first check should release only text older than HOLD_BACK");
        };
        assert_eq!(first.len(), CHECK_EVERY - HOLD_BACK);
        assert!(!first.contains("STAND"));

        let step = g.push("IN-CHILD trailing output".repeat(10).as_str());
        assert!(matches!(step, Step::Block(_)));
    }
}
