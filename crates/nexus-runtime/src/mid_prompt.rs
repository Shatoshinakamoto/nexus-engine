// =============================================================================
// File: crates/nexus-runtime/src/mid_prompt.rs
// Purpose: Mid-prompt injection on the generation paths the Rubik's Cube runtime (RCR-4) did not cover yet
//          (plan docs/roadmap/MID-PROMPT-INJECTION-PLAN.md, MPI-3 and MPI-5): raw-prompt generation (Ollama
//          `/api/generate`) and chats with pictures. Both reuse RCR-4's `Injector` mailbox and `GenSession`
//          injection, so an injection behaves exactly as on `generate_chat_injectable`: it enters at the next step
//          boundary as a delta prefill after the tokens emitted so far.
// Inputs / trust boundaries: prompts, messages and pictures were validated and content-gated by the caller
//          (server.rs); injected ids come through `Injector::inject`, which range-checks and bounds them.
// Outputs: a `GenerationResult`; `Injector::applied_at` records where each injection entered.
// Security controls:
//   - Injected ids are checked twice (Injector, then `GenSession::inject_tokens`): vocabulary range, mailbox and
//     context caps (CWE-20, CWE-400).
//   - Picture sessions never use the prompt-prefix cache (`begin_session_with_images`), so an injection after an
//     image cannot be served from another picture's cached prefix (CWE-200).
// Dependencies: crate-internal only (engine.rs, serving.rs).
// =============================================================================

use crate::engine::{GenSession, GenerationResult, NexusEngine, SessionCheckpoint, SpecOptions};
use crate::error::Result;
use crate::sampler::GenParams;
use crate::serving::{Injector, MAX_UNDO_POINTS};
use crate::tokenizer::ChatMessageInput;

/// Drives a prefilled session to its end, applying queued injections before each step (serial path).
///
/// MPX-1: when the answer ends on the model's stop token and a follow-up is waiting (`InjectWhen::AfterAnswer`),
/// the follow-up is appended and generation continues in the same session; the batching scheduler does the same.
///
/// The rule matches the batching scheduler's: an injection that is queued while token `n` is being produced
/// enters after `n` emitted tokens, and `Injector::record_applied(n)` records it.
///
/// RCR-6: a checkpoint is taken just before each injection (at most [`MAX_UNDO_POINTS`], oldest dropped). An undo
/// request returns the session to the last one, so generation continues exactly as if that injection had never
/// been sent; `Injector::record_undone(n)` tells the caller to drop what it received after `n` tokens.
///
/// # Errors
/// A step fails, or the session refuses an injection (context full); the request then ends with that error.
pub(crate) fn drive<F>(
    mut session: GenSession<'_>,
    injector: &Injector,
    mut on_token: F,
) -> Result<GenerationResult>
where
    F: FnMut(u32, &str) -> bool,
{
    // MPX-7: the request's thinking budget applies from the first token.
    injector.prepare_session(&mut session)?;
    let mut emitted = 0usize;
    // Undo points: (checkpoint, emitted tokens, was a follow-up).
    let mut points: Vec<(SessionCheckpoint<'_>, usize, bool)> = Vec::new();
    loop {
        if session.is_done() {
            // MPX-1: an answer that ended on its stop token attaches the oldest waiting follow-up and keeps going in
            // the same session (no re-prefill); any other end, or no follow-up, finishes the request.
            if !session.can_follow_up() {
                break;
            }
            let Some(q) = injector.take_follow_up() else {
                break;
            };
            // The checkpoint holds the finished answer, so undoing the follow-up ends the request there again.
            let cp = session.checkpoint();
            // SECURITY: `apply` re-opens only after a stop-token end and re-checks the tokens (CWE-20, CWE-754).
            q.apply(&mut session)?;
            injector.record_applied(emitted);
            injector.record_follow_up(emitted);
            if points.len() >= MAX_UNDO_POINTS {
                points.remove(0);
            }
            points.push((cp, emitted, true));
            continue;
        }
        for _ in 0..injector.take_undo_requests() {
            match points.pop() {
                Some((cp, at, follow_up)) => {
                    // The checkpoint was made by this same session, so rollback cannot fail on a model mismatch.
                    session.rollback(cp)?;
                    emitted = at;
                    injector.record_undone(at);
                    if follow_up {
                        injector.record_follow_up_undone();
                    }
                }
                None => injector.record_undo_refused(),
            }
        }
        if session.is_done() {
            // Undo returned the session to a finished answer (an undone follow-up): decide again at the top.
            continue;
        }
        // MPX-11: branch requests get this exact point before anything else changes it.
        injector.serve_branches(&session);
        for q in injector.take_ready_queued() {
            if q.rewind {
                // MPX-11: the answer starts over for the new prompt; the client drops what it received (rollback
                // to 0) and earlier undo points no longer apply.
                q.apply(&mut session)?;
                session.prefill(usize::MAX)?;
                emitted = 0;
                points.clear();
                injector.record_rewind();
                continue;
            }
            let cp = session.checkpoint();
            // SECURITY: the session re-checks range, mailbox size, picture spans and context length (CWE-20, CWE-400).
            q.apply(&mut session)?;
            injector.record_applied(emitted);
            // SECURITY: bounded checkpoints (CWE-400).
            if points.len() >= MAX_UNDO_POINTS {
                points.remove(0);
            }
            points.push((cp, emitted, false));
        }
        if session.is_done() {
            continue;
        }
        // MPX-13: on request only, a nearly full context window is compacted (head + marker + tail) and the answer
        // goes on; earlier undo points no longer apply to the shorter context.
        if session.wants_compaction() {
            let r = session.compact()?;
            session.prefill(usize::MAX)?;
            points.clear();
            injector.record_compaction(emitted, r);
        }
        session.step(&mut |t: u32, piece: &str| {
            emitted += 1;
            injector.observe_emitted_piece(piece);
            on_token(t, piece)
        })?;
    }
    injector.record_think(&session);
    Ok(session.finish(&mut on_token))
}

impl NexusEngine {
    /// Raw-prompt generation that takes injections from `injector` (MPI-5, Ollama `/api/generate`). Through the
    /// batching scheduler when it is on, otherwise a serial session; both apply injections at the same rule.
    ///
    /// # Errors
    /// As [`NexusEngine::generate`]; an injection the session refuses ends the request with an error.
    pub fn generate_injectable<F>(
        &self,
        prompt: &str,
        params: &GenParams,
        injector: &Injector,
        on_token: F,
    ) -> Result<GenerationResult>
    where
        F: FnMut(u32, &str) -> bool,
    {
        params.validate()?;
        let prompt_ids = self.prompt_token_ids(prompt)?;
        if let Some(batch) = self.batcher.get() {
            return batch
                .submit_with(prompt_ids, params, injector.clone(), None)?
                .wait(on_token);
        }
        let mut session = self.begin_session(prompt_ids, params, SpecOptions::off())?;
        // MPX-10: a resumed session must start from the lingering KV before the prompt is prefilled.
        injector.prepare_session(&mut session)?;
        session.prefill(usize::MAX)?;
        drive(session, injector, on_token)
    }

    /// Chat generation with pictures that takes injections from `injector` (MPI-3). The pictures are encoded and
    /// prefilled first; injected text then enters at step boundaries like on a text chat. Without pictures this is
    /// exactly [`NexusEngine::generate_chat_injectable`].
    ///
    /// # Errors
    /// As [`NexusEngine::generate_chat_images`]; an injection the session refuses ends the request with an error.
    pub fn generate_chat_images_injectable<F>(
        &self,
        messages: &[ChatMessageInput],
        images: &[(usize, crate::image_codec::Rgb)],
        params: &GenParams,
        injector: &Injector,
        on_token: F,
    ) -> Result<GenerationResult>
    where
        F: FnMut(u32, &str) -> bool,
    {
        if images.is_empty() {
            return self.generate_chat_injectable(messages, params, injector, on_token);
        }
        params.validate()?;
        let (ids, spans) = self.chat_prompt_with_images(messages, images)?;
        // SECURITY: picture sessions bypass the prefix cache (see file header).
        let mut session = self.begin_session_with_images(ids, spans, params, SpecOptions::off())?;
        session.prefill(usize::MAX)?;
        drive(session, injector, on_token)
    }
}
