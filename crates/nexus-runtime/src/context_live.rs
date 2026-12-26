// =============================================================================
// File: crates/nexus-runtime/src/context_live.rs
// Purpose: Puts context folding on the chat path (fourth mode CAP-415 and CAP-437, Domain XI).
//          With `NEXUS_CONTEXT_FOLD_WORDS=<n>` a chat request of more than <n> words is shortened
//          before the model reads it, so a conversation or a document too long for the model's
//          window is still answered. Unset (the default), nothing changes.
//            CAP-437: a long last message is read as "material, blank line, question"; only the
//                     lines of the material that the question is about are kept.
//            CAP-415: a long history keeps the system messages and the last 3 turns exact; older
//                     turns keep their FACT: / VERIFIED: / DECISION: / MILESTONE: lines, and the
//                     lines the last message is about (the CAP-437 routing).
// Inputs/outputs: the request's chat messages (untrusted text), rewritten in place.
// Security controls: every message has passed the content gate before this runs, and folding only
//          removes or repeats its text. The archive is in memory and dropped with the request, so
//          nothing a person typed is kept (CWE-359). Bounds of `context_fold` apply (CWE-400,
//          NIST SP 800-53 SC-5).
// Dependencies: crate::context_fold, nexus-store (in-memory database).
// =============================================================================

use nexus_store::NexusStore;

use crate::context_fold::{fold, ElasticContext, Turn, ACTIVE_WORDS, EXACT_TURNS};
use crate::error::{Result, RuntimeError};
use crate::ChatMessageInput;

/// The switch: the word count above which a chat request is folded. Off when unset.
pub const CONTEXT_FOLD_VAR: &str = "NEXUS_CONTEXT_FOLD_WORDS";
/// Smallest accepted limit; anything below would leave no room for the kept lines.
const MIN_WORDS: usize = 64;
/// Longer lines are wrapped before indexing, so one huge line cannot be selected whole.
const WRAP_CHARS: usize = 240;

fn words(s: &str) -> usize {
    s.split_whitespace().count()
}

/// The configured limit; `None` when unset, not a number or below [`MIN_WORDS`].
pub fn limit_words() -> Option<usize> {
    std::env::var(CONTEXT_FOLD_VAR)
        .ok()?
        .trim()
        .parse()
        .ok()
        .filter(|n| *n >= MIN_WORDS)
}

/// Splits long lines at spaces so that line ranges stay small.
fn wrap(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        let mut width = 0;
        for word in line.split(' ') {
            if width > 0 && width + word.len() > WRAP_CHARS {
                out.push('\n');
                width = 0;
            } else if width > 0 {
                out.push(' ');
                width += 1;
            }
            out.push_str(word);
            width += word.len();
        }
        out.push('\n');
    }
    out
}

/// CAP-437: keeps the lines of a long message that its closing question is about. `None` when the
/// message has no blank line before a question of at most 4096 bytes.
fn elastic(store: &NexusStore, text: &str, budget: usize) -> Result<Option<String>> {
    let Some((material, question)) = text.trim_end().rsplit_once("\n\n") else {
        return Ok(None);
    };
    if question.trim().is_empty() || question.len() > 4096 || material.trim().is_empty() {
        return Ok(None);
    }
    let mut ctx = ElasticContext::ingest(store, "chat", &wrap(material), 4, 0)?;
    ctx.budget_words = budget;
    let found = ctx.query(store, question, 0)?;
    Ok(Some(format!("{}\n\n{question}", found.prompt)))
}

/// Folds `messages` when the switch is on and they are longer than its limit.
///
/// # Errors
/// A conversation beyond `context_fold`'s bounds (4,096 turns, 256 KiB a turn) is refused.
pub fn apply(messages: &mut Vec<ChatMessageInput>) -> Result<()> {
    let Some(limit) = limit_words() else {
        return Ok(());
    };
    let total = |m: &[ChatMessageInput]| m.iter().map(|m| words(&m.content)).sum::<usize>();
    if total(messages) <= limit {
        return Ok(());
    }
    let store = NexusStore::open_in_memory()
        .map_err(|e| RuntimeError::InvalidInput(format!("context fold: store: {e}")))?;
    let budget = ACTIVE_WORDS.min(limit / 2);
    // CAP-437 first: a single huge message is the common case.
    if let Some(last) = messages.last_mut().filter(|m| m.role == "user") {
        if words(&last.content) > budget {
            if let Some(packed) = elastic(&store, &last.content, budget)? {
                last.content = packed;
            }
        }
    }
    if total(messages) <= limit {
        return Ok(());
    }
    // CAP-415: fold the older turns; the caller's system messages stay as they are.
    let (system, turns): (Vec<_>, Vec<_>) = std::mem::take(messages)
        .into_iter()
        .partition(|m| m.role == "system");
    *messages = system;
    if turns.len() <= EXACT_TURNS {
        messages.extend(turns);
        return Ok(());
    }
    let as_turns: Vec<Turn> = turns
        .iter()
        .map(|m| Turn {
            role: m.role.clone(),
            text: m.content.clone(),
        })
        .collect();
    let mut pyramid = fold(&store, "chat", &as_turns, 0)?;
    pyramid.exact.clear();
    let mut kept = pyramid.render(budget);
    let from = turns.len() - EXACT_TURNS;
    // Untagged facts would otherwise be lost: also keep the older lines the last message is about.
    let older: String = turns[..from].iter().map(|m| wrap(&m.content)).collect();
    let question = turns.last().map(|m| m.content.as_str()).unwrap_or("");
    if !older.trim().is_empty() && !question.trim().is_empty() && question.len() <= 4096 {
        let mut ctx = ElasticContext::ingest(&store, "history", &older, 4, 0)?;
        ctx.budget_words = budget;
        let found = ctx.query(&store, question, 0)?;
        kept = format!("{kept}\n{}", found.prompt).trim().to_string();
    }
    if !kept.is_empty() {
        messages.push(ChatMessageInput {
            role: "system".to_string(),
            content: format!("Earlier conversation, shortened:\n{kept}"),
        });
    }
    messages.extend(turns.into_iter().skip(from));
    Ok(())
}
