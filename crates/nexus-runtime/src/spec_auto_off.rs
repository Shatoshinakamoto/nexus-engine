//! AR-10: switch speculative drafting off for the rest of a session when its drafts keep failing.
//!
//! Purpose: speculation is opt-in (`NEXUS_SPECULATIVE=prompt-lookup|early-exit`). The AR-10 probe
//! (HistoryTest run 2026-12-06_110214Z_runtime-spec-probe_0eb4ba5) measured early-exit drafting at 0.21-0.51x of
//! the plain speed with only 2-9% of drafts accepted on four prompts and two real models; prompt lookup never cost
//! speed. Once a session has proposed [`MIN_PROPOSED`] draft tokens and fewer than [`MIN_ACCEPT_PCT`] percent were
//! accepted, the session stops drafting and runs plain decoding, which gives the same tokens (drafts are verified
//! greedily) without the wasted work.
//!
//! Setting: on whenever speculation is on; `NEXUS_SPEC_AUTO_OFF=0` keeps drafting regardless (for measurements).
//! Security: pure arithmetic on counters (saturating, CWE-190); reads one environment variable and ignores any
//! value other than `0`/`off`/`false` (CWE-20). Removable: delete this file, its `mod` line and the one call.

/// Draft tokens a session must have proposed before it can be judged.
pub const MIN_PROPOSED: u64 = 24;
/// Below this acceptance (percent) drafting stops.
pub const MIN_ACCEPT_PCT: u64 = 15;

/// Whether auto-off is enabled (default yes).
pub fn enabled() -> bool {
    !matches!(
        std::env::var("NEXUS_SPEC_AUTO_OFF")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "0" | "off" | "false"
    )
}

/// True when drafting should stop: enough drafts seen and too few accepted.
pub fn should_stop(proposed: u64, accepted: u64) -> bool {
    proposed >= MIN_PROPOSED
        && accepted.saturating_mul(100) < proposed.saturating_mul(MIN_ACCEPT_PCT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn judges_only_after_enough_drafts() {
        assert!(!should_stop(10, 0));
        assert!(should_stop(24, 0));
        assert!(should_stop(100, 14));
        assert!(!should_stop(100, 15));
        assert!(!should_stop(u64::MAX, u64::MAX));
    }
}
