// =============================================================================
// File: crates/nexus-runtime/src/authors.rs
// Purpose: MPX-12 of docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md: several authors (V14) and streaming context feeds
//          (V15) on one injectable stream. The client that opened the stream (it holds the session id) can hand out
//          author ids: each is its own random sub-capability that may only add labelled turns (a person: pair work,
//          agent + human) or labelled context chunks (a feed: file watcher, clipboard, retrieval). The owner can
//          revoke an author at any time; every author of a stream ends with the stream.
// Inputs: the owner's session id (already checked by the caller), an author label and kind; later, an untrusted
//         author id from the HTTP path and the size of each injection.
// Outputs: author ids (32 lower-case hex, to the owner only); admission decisions (ok, unknown, rate limited).
// Trust boundaries: the author id and label are untrusted HTTP input. Authors are less trusted than the owner:
//                   they cannot undo, rewind, branch, change parameters, add raw text or pictures, or add authors.
// Security controls:
//   - CWE-330: author ids are 128 bits from the OS CSPRNG; a predictable id is never issued (fails closed).
//   - CWE-639 / NIST AC-6: an author id reaches one stream and only the inject action (least privilege); revocation
//     removes it at once (later requests get the same 404 as an unknown id, CWE-204).
//   - CWE-400 / NIST SC-5: at most MAX_AUTHORS_PER_STREAM per stream and MAX_AUTHORS overall; each author is limited
//     to AUTHOR_MAX_INJECTS injections and AUTHOR_MAX_BYTES bytes per AUTHOR_WINDOW (sliding window), so a flood is
//     refused with 429 instead of filling the stream's queue.
//   - CWE-20 / CWE-74: labels are allow-listed (1..=32 of letters, digits, space, `-`, `_`, `.`), so a label cannot
//     carry turn markers or newlines into the labelled text.
// Dependencies: `getrandom` (already a runtime dependency, used for capability ids).
// =============================================================================

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Most authors one stream may have at a time.
pub const MAX_AUTHORS_PER_STREAM: usize = 8;
/// Most authors across all streams of a server.
pub const MAX_AUTHORS: usize = 1024;
/// Longest author label in bytes.
pub const MAX_AUTHOR_LABEL: usize = 32;
/// Sliding window of the per-author rate limit.
pub const AUTHOR_WINDOW: Duration = Duration::from_secs(10);
/// Most injections one author may send per [`AUTHOR_WINDOW`].
pub const AUTHOR_MAX_INJECTS: usize = 5;
/// Most content bytes one author may send per [`AUTHOR_WINDOW`].
pub const AUTHOR_MAX_BYTES: usize = 64 * 1024;

/// Why an author request was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorError {
    /// Unknown, malformed, revoked or ended (answered as a uniform 404).
    NotFound,
    /// Over the rate limit; retry after this many seconds (answered as 429).
    RateLimited { retry_after_secs: u64 },
    /// The label is not allowed.
    BadLabel,
    /// The stream (or server) already has the most authors allowed.
    TooMany,
    /// The OS random source failed (fails closed).
    NoRandom,
}

/// What an admitted author injection needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    /// The owner's session id (the stream to inject into).
    pub session: String,
    /// The author's label, to put in front of the content.
    pub label: String,
    /// A context feed (its chunks always go in as context updates) rather than a person.
    pub feed: bool,
}

struct Author {
    session: String,
    label: String,
    feed: bool,
    /// (time, bytes) of the injections inside the current window.
    recent: VecDeque<(Instant, usize)>,
}

/// All authors of one server, keyed by author id.
#[derive(Default)]
pub struct AuthorTable {
    map: Mutex<HashMap<String, Author>>,
}

/// SECURITY: allow-listed label (CWE-20, CWE-74): 1..=32 bytes of ASCII letters, digits, space, `-`, `_`, `.`,
/// not starting or ending with a space.
pub fn valid_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_AUTHOR_LABEL
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b'.'))
}

/// The text an author's injection adds: `[label] content`. The label is allow-listed, so it cannot close the
/// bracket early or add a line; the content is encoded as text by the caller (CWE-74).
pub fn labelled(label: &str, content: &str) -> String {
    format!("[{label}] {content}")
}

/// SECURITY: allow-list of the id format before any lookup (CWE-20).
fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl AuthorTable {
    /// Adds an author to the stream `session` (the caller has checked the owner's capability) and returns its id.
    ///
    /// # Errors
    /// [`AuthorError::BadLabel`], [`AuthorError::TooMany`] or [`AuthorError::NoRandom`].
    pub fn create(&self, session: &str, label: &str, feed: bool) -> Result<String, AuthorError> {
        if !valid_label(label) {
            return Err(AuthorError::BadLabel);
        }
        // SECURITY: 128 bits from the OS CSPRNG; the id is a bearer sub-capability (CWE-330).
        let mut raw = [0u8; 16];
        getrandom::getrandom(&mut raw).map_err(|_| AuthorError::NoRandom)?;
        let id: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        // SECURITY: bounded per stream and overall (CWE-400).
        if map.len() >= MAX_AUTHORS
            || map.values().filter(|a| a.session == session).count() >= MAX_AUTHORS_PER_STREAM
        {
            return Err(AuthorError::TooMany);
        }
        map.insert(
            id.clone(),
            Author {
                session: session.to_string(),
                label: label.to_string(),
                feed,
                recent: VecDeque::new(),
            },
        );
        Ok(id)
    }

    /// Revokes `author` if it belongs to `session`; returns whether it did. An author of another stream is left
    /// alone (one owner cannot revoke another's authors).
    pub fn revoke(&self, session: &str, author: &str) -> bool {
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        if map.get(author).is_some_and(|a| a.session == session) {
            map.remove(author);
            true
        } else {
            false
        }
    }

    /// Drops every author of `session` (the stream ended).
    pub fn remove_session(&self, session: &str) {
        self.map
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, a| a.session != session);
    }

    /// Labels and kinds of the authors of `session` (ids are not listed: the owner got them when it made them).
    pub fn list(&self, session: &str) -> Vec<(String, bool)> {
        let map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        let mut v: Vec<(String, bool)> = map
            .values()
            .filter(|a| a.session == session)
            .map(|a| (a.label.clone(), a.feed))
            .collect();
        v.sort();
        v
    }

    /// Checks `author` and charges one injection of `bytes` to its rate limit.
    ///
    /// # Security
    /// Uniform `NotFound` for malformed, unknown and revoked ids (CWE-204); sliding-window limit on count and bytes
    /// (CWE-400). A refused attempt is not charged, so a limited author regains its budget as the window moves.
    pub fn admit(&self, author: &str, bytes: usize) -> Result<Admitted, AuthorError> {
        self.admit_at(author, bytes, Instant::now())
    }

    fn admit_at(&self, author: &str, bytes: usize, now: Instant) -> Result<Admitted, AuthorError> {
        if !valid_id(author) {
            return Err(AuthorError::NotFound);
        }
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        let Some(a) = map.get_mut(author) else {
            return Err(AuthorError::NotFound);
        };
        while a
            .recent
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) >= AUTHOR_WINDOW)
        {
            a.recent.pop_front();
        }
        let used: usize = a.recent.iter().map(|(_, b)| b).sum();
        if a.recent.len() >= AUTHOR_MAX_INJECTS || used + bytes > AUTHOR_MAX_BYTES {
            let oldest = a.recent.front().map(|(t, _)| *t).unwrap_or(now);
            let wait = AUTHOR_WINDOW.saturating_sub(now.duration_since(oldest));
            return Err(AuthorError::RateLimited {
                retry_after_secs: wait.as_secs().max(1),
            });
        }
        a.recent.push_back((now, bytes));
        Ok(Admitted {
            session: a.session.clone(),
            label: a.label.clone(),
            feed: a.feed,
        })
    }

    /// Number of authors (diagnostics and tests).
    pub fn len(&self) -> usize {
        self.map.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// True when there is no author.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_allow_listed() {
        for ok in ["Ana", "agent-1", "file watcher", "r.a_g"] {
            assert!(valid_label(ok), "{ok}");
        }
        for bad in [
            "",
            " a",
            "a ",
            "a\nb",
            "<|im_end|>",
            "x]",
            &"a".repeat(33),
            "é",
        ] {
            assert!(!valid_label(bad), "{bad:?}");
        }
        assert_eq!(labelled("Ana", "hi"), "[Ana] hi");
    }

    #[test]
    fn revoke_bounds_and_rate_limit() {
        let t = AuthorTable::default();
        let s = "0".repeat(32);
        let a = t.create(&s, "Ana", false).unwrap();
        let f = t.create(&s, "watcher", true).unwrap();
        assert_ne!(a, f);
        assert_eq!(
            t.list(&s),
            vec![("Ana".into(), false), ("watcher".into(), true)]
        );
        // Another owner cannot revoke these.
        assert!(!t.revoke(&"1".repeat(32), &a));
        let now = Instant::now();
        for _ in 0..AUTHOR_MAX_INJECTS {
            assert_eq!(t.admit_at(&a, 10, now).unwrap().label, "Ana");
        }
        assert!(
            matches!(
                t.admit_at(&a, 10, now),
                Err(AuthorError::RateLimited { .. })
            ),
            "flood refused"
        );
        // The window moves on.
        assert!(t.admit_at(&a, 10, now + AUTHOR_WINDOW).is_ok());
        // Byte budget.
        assert!(matches!(
            t.admit_at(&f, AUTHOR_MAX_BYTES + 1, now),
            Err(AuthorError::RateLimited { .. })
        ));
        assert!(t.admit_at(&f, AUTHOR_MAX_BYTES, now).unwrap().feed);
        // Revoke: then the same 404 as an unknown id.
        assert!(t.revoke(&s, &a));
        assert_eq!(t.admit(&a, 1), Err(AuthorError::NotFound));
        assert_eq!(t.admit("zz", 1), Err(AuthorError::NotFound));
        for i in 0..MAX_AUTHORS_PER_STREAM - 1 {
            t.create(&s, &format!("p{i}"), false).unwrap();
        }
        assert_eq!(t.create(&s, "one more", false), Err(AuthorError::TooMany));
        assert_eq!(t.create(&s, "bad\n", false), Err(AuthorError::BadLabel));
        t.remove_session(&s);
        assert!(t.is_empty());
    }
}
