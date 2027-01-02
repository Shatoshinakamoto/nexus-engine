//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
//!
//! RTM-17: Rewind-and-inject repair and best-of-N forks from one checkpoint.
//!
//! Checkpoints KV/prompt state before an edit, runs post-answer verification tests,
//! rolls back cleanly on failure while injecting the failure diagnostic, and spawns
//! up to N parallel candidate forks from the same checkpoint to pick the best passing edit.
//!
//! Security:
//! - CWE-400 (Resource Bounds): caps fork fan-out (`<= 16`) and rewind rounds (`<= 8`).

#[derive(Debug, Clone)]
pub struct StateCheckpoint {
    pub checkpoint_id: String,
    pub prompt_tokens: Vec<u32>,
    pub file_snapshot: String,
}

#[derive(Debug, Clone)]
pub struct ForkCandidate {
    pub fork_id: usize,
    pub patched_content: String,
    pub test_passed: bool,
    pub diagnostic: String,
    pub score: f32,
}

#[derive(Debug, Clone)]
pub struct RewindForkSession {
    pub base: StateCheckpoint,
    pub max_forks: usize,
    pub max_rewinds: usize,
    pub rewind_count: usize,
    pub injected_diagnostics: Vec<String>,
}

impl RewindForkSession {
    pub fn new(base: StateCheckpoint, max_forks: usize, max_rewinds: usize) -> Self {
        Self {
            base,
            max_forks: max_forks.clamp(1, 16),
            max_rewinds: max_rewinds.clamp(1, 8),
            rewind_count: 0,
            injected_diagnostics: Vec::new(),
        }
    }

    /// Roll back to `self.base` and inject the failing test diagnostic for the next fork wave.
    pub fn rewind_and_inject(
        &mut self,
        failure_diagnostic: impl Into<String>,
    ) -> Result<&StateCheckpoint, String> {
        if self.rewind_count >= self.max_rewinds {
            return Err("rewind budget exhausted".into());
        }
        self.rewind_count += 1;
        self.injected_diagnostics.push(failure_diagnostic.into());
        Ok(&self.base)
    }

    /// Evaluate a wave of N candidate forks spawned from `self.base` and select the best passing one.
    pub fn select_best_of_n(&self, candidates: &[ForkCandidate]) -> Option<ForkCandidate> {
        candidates
            .iter()
            .take(self.max_forks)
            .filter(|c| c.test_passed)
            .max_by(|a, b| a.score.total_cmp(&b.score))
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtm17_rewind_inject_and_best_of_n_selection() {
        let cp = StateCheckpoint {
            checkpoint_id: "cp-001".into(),
            prompt_tokens: vec![1, 42, 99],
            file_snapshot: "fn add(a: i32, b: i32) -> i32 { a - b }".into(),
        };
        let mut sess = RewindForkSession::new(cp, 4, 3);
        let restored = sess
            .rewind_and_inject("assertion failed: add(2, 3) == 5, got -1")
            .unwrap();
        assert_eq!(restored.checkpoint_id, "cp-001");
        assert_eq!(sess.rewind_count, 1);

        let forks = vec![
            ForkCandidate {
                fork_id: 0,
                patched_content: "fn add(a: i32, b: i32) -> i32 { a * b }".into(),
                test_passed: false,
                diagnostic: "got 6".into(),
                score: 0.99,
            },
            ForkCandidate {
                fork_id: 1,
                patched_content: "fn add(a: i32, b: i32) -> i32 { a + b }".into(),
                test_passed: true,
                diagnostic: "ok".into(),
                score: 0.92,
            },
            ForkCandidate {
                fork_id: 2,
                patched_content: "fn add(a: i32, b: i32) -> i32 { a.saturating_add(b) }".into(),
                test_passed: true,
                diagnostic: "ok".into(),
                score: 0.97,
            },
        ];
        let winner = sess.select_best_of_n(&forks).unwrap();
        assert_eq!(winner.fork_id, 2);
    }
}
