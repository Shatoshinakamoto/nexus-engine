// =============================================================================
// File: crates/nexus-runtime/src/linger.rs
// Purpose: MPX-10 hot sessions ("linger", V11 of docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md). When a request asks
//          for it, the KV cache of a finished answer (prompt + answer) is kept for a short time under a random id.
//          The client's next request names that id (`nexus_resume`) and, when its prompt starts with the same
//          tokens, starts from that KV instead of prefilling the whole conversation again: a follow-up sent after
//          the stream ended still skips the re-prefill (MPX-1 needs the follow-up queued while the stream runs).
// Inputs: the finished session's token ids and KV caches (runtime-owned); a client-supplied resume id and prompt.
// Outputs: a 128-bit hex id (to the requesting client only) and, on resume, KV caches plus the reused length.
// Trust boundaries: the resume id is an untrusted string from HTTP; the KV never leaves the process.
// Security controls:
//   - CWE-330: ids are 128 bits from the OS CSPRNG (`getrandom`); a predictable id is never issued (fails closed).
//   - CWE-639 / CWE-200: an entry is reachable only by its id, so another client cannot reuse (or time) someone
//     else's conversation the way a shared prefix cache could be probed; one id resumes once (consumed).
//   - CWE-208: ids are compared in constant time.
//   - CWE-400 / NIST SC-5: bounded idle time (<= MAX_LINGER_SECS), entry count and total tokens; expired entries are
//     purged on every access, least recently created entries are evicted first.
//   - CWE-664: entries are dropped whenever the model's weights or gates change (KV would no longer match).
// Dependencies: `getrandom` (already a runtime dependency, used for capability ids).
// =============================================================================

use crate::engine::KvLayerCache;
use std::time::{Duration, Instant};

/// Longest a finished session may linger.
pub const MAX_LINGER_SECS: u64 = 600;
/// Most lingering sessions per model by default (`NEXUS_LINGER_SESSIONS`, at most [`MAX_LINGER_SESSIONS`]).
pub const DEFAULT_LINGER_SESSIONS: usize = 4;
/// Upper bound for `NEXUS_LINGER_SESSIONS`.
pub const MAX_LINGER_SESSIONS: usize = 16;
/// Most tokens held by all lingering sessions of a model by default (`NEXUS_LINGER_TOKENS`).
pub const DEFAULT_LINGER_TOKENS: usize = 65_536;

/// One lingering session.
struct LingerEntry {
    id: [u8; 16],
    tokens: Vec<u32>,
    kv: Vec<Option<KvLayerCache>>,
    expires: Instant,
    created: Instant,
}

/// Counters reported by [`crate::NexusEngine::linger_stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct LingerStats {
    /// Sessions waiting now.
    pub waiting: usize,
    /// Tokens held by the waiting sessions.
    pub held_tokens: usize,
    /// Sessions put to linger since start.
    pub lingered: u64,
    /// Resumes that found their session.
    pub resumed: u64,
    /// Tokens not prefilled thanks to resumes.
    pub reused_tokens: u64,
    /// Resume ids that matched nothing (unknown, expired, evicted or used).
    pub missed: u64,
}

/// Bounded store of lingering sessions for one model (lives next to the prefix cache, cleared with it).
pub(crate) struct LingerStore {
    entries: Vec<LingerEntry>,
    max_entries: usize,
    max_tokens: usize,
    stats: LingerStats,
}

impl Default for LingerStore {
    fn default() -> Self {
        Self::from_env()
    }
}

impl LingerStore {
    /// Limits from `NEXUS_LINGER_SESSIONS` (1..=16, default 4; 0 turns lingering off) and `NEXUS_LINGER_TOKENS`
    /// (default 65536, clamped to 16..=1048576). Invalid values keep the defaults (CWE-20).
    pub(crate) fn from_env() -> Self {
        let num = |k: &str| {
            std::env::var(k)
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
        };
        Self {
            entries: Vec::new(),
            max_entries: num("NEXUS_LINGER_SESSIONS")
                .unwrap_or(DEFAULT_LINGER_SESSIONS)
                .min(MAX_LINGER_SESSIONS),
            max_tokens: num("NEXUS_LINGER_TOKENS")
                .unwrap_or(DEFAULT_LINGER_TOKENS)
                .clamp(crate::engine::KV_PAGE_TOKENS, 1_048_576),
            stats: LingerStats::default(),
        }
    }

    /// Drops every entry (weights or gates changed; their KV no longer matches the model).
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    fn purge(&mut self, now: Instant) {
        self.entries.retain(|e| e.expires > now);
    }

    /// Keeps `tokens` with their KV for `ttl` and returns the new id (hex), or `None` when lingering is off, the
    /// session is larger than the whole budget, or the random source failed (fails closed). Ephemeral mode keeps
    /// nothing.
    ///
    /// # Security
    /// TTL bounded by [`MAX_LINGER_SECS`]; count and total tokens bounded with oldest-first eviction (CWE-400).
    pub(crate) fn put(
        &mut self,
        tokens: Vec<u32>,
        kv: Vec<Option<KvLayerCache>>,
        ttl: Duration,
    ) -> Option<String> {
        // SECURITY: every hot session goes through this store, so ephemeral mode keeps none (CWE-524, NIST SC-4). The
        // request still gets its answer; without an id in it the client knows that no session was kept.
        if crate::fourth_mode_assurance::ephemeral_mode_enabled()
            || self.max_entries == 0
            || tokens.is_empty()
            || tokens.len() > self.max_tokens
            || ttl.is_zero()
        {
            return None;
        }
        // AR-07: a cache with freed sliding-window pages cannot be cut back to a shared prefix later; not kept.
        if kv.iter().flatten().any(|c| c.reclaimed_tokens() > 0) {
            return None;
        }
        let ttl = ttl.min(Duration::from_secs(MAX_LINGER_SECS));
        // SECURITY: 128 bits from the OS CSPRNG; the id is a bearer capability for this KV (CWE-330).
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).ok()?;
        let now = Instant::now();
        self.purge(now);
        self.entries.push(LingerEntry {
            id,
            tokens,
            kv,
            expires: now + ttl,
            created: now,
        });
        // SECURITY: bounded by count and total tokens; the oldest entries go first (CWE-400).
        while self.entries.len() > self.max_entries
            || self.entries.iter().map(|e| e.tokens.len()).sum::<usize>() > self.max_tokens
        {
            let Some(old) = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.created)
                .map(|(i, _)| i)
            else {
                break;
            };
            self.entries.remove(old);
        }
        self.stats.lingered += 1;
        Some(hex(&id))
    }

    /// Takes the session `id` (it resumes once) and returns its KV cut to the tokens it shares with `prompt` (the
    /// last prompt token is always recomputed so the new session has logits), with that length. `None` when the id
    /// is malformed, unknown, expired, evicted or already used, or when nothing is shared.
    ///
    /// # Security
    /// The id is format-checked, then compared in constant time with every entry (CWE-20, CWE-208).
    pub(crate) fn take(
        &mut self,
        id: &str,
        prompt: &[u32],
    ) -> Option<(Vec<Option<KvLayerCache>>, usize)> {
        let Some(want) = parse_hex(id) else {
            self.stats.missed += 1;
            return None;
        };
        self.purge(Instant::now());
        let mut found = None;
        for (i, e) in self.entries.iter().enumerate() {
            // SECURITY: no early exit on the first differing byte (CWE-208).
            let diff =
                e.id.iter()
                    .zip(want.iter())
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b));
            if diff == 0 {
                found = Some(i);
            }
        }
        let Some(i) = found else {
            self.stats.missed += 1;
            return None;
        };
        let e = self.entries.remove(i);
        let usable = prompt.len().saturating_sub(1);
        let k = e
            .tokens
            .iter()
            .zip(prompt)
            .take(usable)
            .take_while(|(a, b)| a == b)
            .count();
        if k == 0 {
            self.stats.missed += 1;
            return None;
        }
        let mut kv = e.kv;
        for c in kv.iter_mut().flatten() {
            c.truncate(k);
        }
        self.stats.resumed += 1;
        self.stats.reused_tokens += k as u64;
        Some((kv, k))
    }

    pub(crate) fn stats(&mut self) -> LingerStats {
        self.purge(Instant::now());
        LingerStats {
            waiting: self.entries.len(),
            held_tokens: self.entries.iter().map(|e| e.tokens.len()).sum(),
            ..self.stats
        }
    }
}

fn hex(b: &[u8; 16]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// SECURITY: allow-listed format (32 lower-case hex digits) before any lookup (CWE-20).
fn parse_hex(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(n: usize, tokens: usize) -> LingerStore {
        LingerStore {
            entries: Vec::new(),
            max_entries: n,
            max_tokens: tokens,
            stats: LingerStats::default(),
        }
    }

    #[test]
    fn ids_are_random_hex_and_resume_once() {
        let mut s = store(4, 1000);
        let a = s
            .put(vec![1, 2, 3, 4], Vec::new(), Duration::from_secs(5))
            .unwrap();
        let b = s
            .put(vec![1, 2, 3, 4], Vec::new(), Duration::from_secs(5))
            .unwrap();
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
        assert!(parse_hex(&a).is_some());
        let (_, k) = s.take(&a, &[1, 2, 3, 4, 9]).unwrap();
        assert_eq!(k, 4);
        assert!(s.take(&a, &[1, 2, 3, 4, 9]).is_none(), "an id resumes once");
        // The last prompt token is always recomputed.
        assert_eq!(s.take(&b, &[1, 2, 3, 4]).unwrap().1, 3);
    }

    #[test]
    fn bounds_expiry_and_bad_ids() {
        let mut s = store(2, 10);
        let a = s
            .put(vec![1; 4], Vec::new(), Duration::from_secs(5))
            .unwrap();
        let _b = s
            .put(vec![2; 4], Vec::new(), Duration::from_secs(5))
            .unwrap();
        let _c = s
            .put(vec![3; 4], Vec::new(), Duration::from_secs(5))
            .unwrap();
        assert!(
            s.take(&a, &[1, 1, 1, 1, 1]).is_none(),
            "oldest evicted past the count cap"
        );
        assert!(
            s.put(vec![0; 11], Vec::new(), Duration::from_secs(5))
                .is_none(),
            "over the token budget"
        );
        let d = s
            .put(vec![4; 4], Vec::new(), Duration::from_millis(1))
            .unwrap();
        std::thread::sleep(Duration::from_millis(5));
        assert!(s.take(&d, &[4, 4, 4, 4, 4]).is_none(), "expired");
        for bad in ["", "zz", &"A".repeat(32), &"0".repeat(31), &"0".repeat(33)] {
            assert!(s.take(bad, &[1, 2]).is_none());
        }
        assert!(
            store(0, 10)
                .put(vec![1], Vec::new(), Duration::from_secs(1))
                .is_none(),
            "off"
        );
        let st = s.stats();
        assert!(st.missed >= 6);
    }
}
