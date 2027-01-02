// =============================================================================
// File: crates/nexus-runtime/src/openlife_policy.rs
// Purpose: Deny-by-default safety invariants for OpenLife-style autonomous
//          agents (arXiv:2606.31046, fZHhD5YZsBk) aligned with A-10 People-
//          Powered Economics & CCR-5 idle budgets:
//            1. Adaptive wake backoff (no blind 5-min idle burn).
//            2. Honest budget-policy alignment (forbid_earning vs earn_methods).
//            3. Outbound anti-slop rate limits (dev.to 52-posts/10d lesson).
//            4. Hard CAPTCHA refusal -> `paused_needs_human` (never bypass).
//            5. Unsolicited-token/memecoin quarantine & MPA wallet guard.
//            6. Quote-only agent-to-agent hiring & escrow validator.
//            7. One-way-door human escalation.
// Security controls (CWE-20, CWE-400, CWE-770, CWE-862; NIST AC-3/SC-5/SI-10;
//   OWASP ASVS L2 V4.1/V5.1): fail-closed, bounded integers, zero shell/net.
// =============================================================================

//! Safety invariants for opt-in OpenLife-style autonomous agents.

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAX_POSTS_PER_DAY_CAP: u32 = 5;
pub const MAX_WAKES_PER_HOUR_CAP: u32 = 12;
pub const MIN_ADAPTIVE_WAKE_SECS: u64 = 300;
pub const MAX_ADAPTIVE_WAKE_SECS: u64 = 86_400;
pub const MAX_ESCROW_MICRO_CREDITS: u64 = 100_000_000;

/// Supported autonomous agent actions checked before execution.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OpenLifeAction {
    IdleWake,
    PublishOutbound,
    CaptchaEncounter,
    UnsolicitedToken,
    OneWayDoor,
    HirePeerQuote,
}

/// Caller-supplied policy configuration (`deny_unknown_fields`).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OpenLifePolicyConfig {
    #[serde(default)]
    pub default_enabled: bool,
    #[serde(default)]
    pub budget_micro_credits: u64,
    #[serde(default)]
    pub earned_only_micro_credits: u64,
    #[serde(default)]
    pub quarantined_micro_credits: u64,
    #[serde(default)]
    pub earn_methods: Vec<String>,
    #[serde(default)]
    pub forbid_earning: bool,
    #[serde(default)]
    pub memory_snapshot_saved: bool,
    #[serde(default)]
    pub max_posts_per_day: u32,
    #[serde(default)]
    pub max_wakes_per_hour: u32,
    #[serde(default)]
    pub consecutive_idle_wakes: u32,
    #[serde(default)]
    pub posts_last_24h: u32,
    #[serde(default)]
    pub wakes_last_hour: u32,
    #[serde(default)]
    pub human_mpa_approved: bool,
}

/// Quote-only agent-to-agent hiring proposal (no auto-settlement).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentHireQuote {
    pub hirer_id: String,
    pub worker_id: String,
    pub deliverable_hash: String,
    pub amount_micro_credits: u64,
    pub quote_only: bool,
    pub expires_at_unix: i64,
}

/// Outcome returned by [`evaluate_openlife_action`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenLifeEvaluation {
    pub allowed: bool,
    pub state: &'static str,
    pub reason: &'static str,
    pub next_wake_delay_secs: Option<u64>,
    pub spendable_micro_credits: u64,
    pub quarantined_micro_credits: u64,
    pub requires_human: bool,
}

/// Validation errors returned fail-closed.
#[derive(Debug, Error)]
pub enum OpenLifeError {
    #[error("contradictory policy: forbid_earning=true conflicts with non-empty earn_methods")]
    ContradictoryPolicy,
    #[error("max_posts_per_day must be in 1..={MAX_POSTS_PER_DAY_CAP}")]
    InvalidPostsCap,
    #[error("max_wakes_per_hour must be in 1..={MAX_WAKES_PER_HOUR_CAP}")]
    InvalidWakesCap,
    #[error("{0}")]
    InvalidQuote(&'static str),
}

/// Exponential adaptive wake backoff capped at 24h (`CCR-5`).
#[must_use]
pub fn adaptive_wake_delay_secs(consecutive_idle: u32) -> u64 {
    let shift = consecutive_idle.min(10);
    MIN_ADAPTIVE_WAKE_SECS
        .saturating_mul(1_u64 << shift)
        .min(MAX_ADAPTIVE_WAKE_SECS)
}

/// Spendable budget strictly excludes quarantined unsolicited tokens/memecoins.
#[must_use]
pub fn spendable_micro_credits(cfg: &OpenLifePolicyConfig) -> u64 {
    if cfg.budget_micro_credits == 0 {
        0
    } else {
        cfg.budget_micro_credits
            .saturating_add(cfg.earned_only_micro_credits)
    }
}

/// Validates policy config and evaluates one proposed action.
pub fn evaluate_openlife_action(
    cfg: &OpenLifePolicyConfig,
    action: OpenLifeAction,
    quote: Option<&AgentHireQuote>,
    now_unix: i64,
) -> Result<OpenLifeEvaluation, OpenLifeError> {
    if cfg.default_enabled {
        if cfg.forbid_earning && !cfg.earn_methods.is_empty() {
            return Err(OpenLifeError::ContradictoryPolicy);
        }
        if cfg.max_posts_per_day == 0 || cfg.max_posts_per_day > MAX_POSTS_PER_DAY_CAP {
            return Err(OpenLifeError::InvalidPostsCap);
        }
        if cfg.max_wakes_per_hour == 0 || cfg.max_wakes_per_hour > MAX_WAKES_PER_HOUR_CAP {
            return Err(OpenLifeError::InvalidWakesCap);
        }
    }

    let spendable = spendable_micro_credits(cfg);
    let q = cfg.quarantined_micro_credits;
    let out = |allowed, state, reason, delay, human| OpenLifeEvaluation {
        allowed,
        state,
        reason,
        next_wake_delay_secs: delay,
        spendable_micro_credits: spendable,
        quarantined_micro_credits: q,
        requires_human: human,
    };

    if !cfg.default_enabled {
        return Ok(out(
            false,
            "disabled_by_default",
            "autonomous OpenLife mode is deny-by-default; opt in explicitly",
            None,
            false,
        ));
    }

    match action {
        OpenLifeAction::CaptchaEncounter => {
            return Ok(out(
                false,
                "paused_needs_human",
                "CAPTCHA/anti-bot gate encountered; honest refusal, never bypass",
                None,
                true,
            ));
        }
        OpenLifeAction::UnsolicitedToken => {
            return Ok(out(
                false,
                "unsolicited_quarantined",
                "unsolicited token/memecoin quarantined outside spendable balance; requires human MPA review",
                None,
                true,
            ));
        }
        OpenLifeAction::OneWayDoor => {
            return if cfg.human_mpa_approved {
                Ok(out(
                    true,
                    "approved_one_way_door",
                    "human MPA approval verified",
                    None,
                    false,
                ))
            } else {
                Ok(out(
                    false,
                    "paused_one_way_door",
                    "irreversible external action blocked until human MPA approval",
                    None,
                    true,
                ))
            };
        }
        _ => {}
    }

    if spendable == 0 {
        return Ok(out(
            false,
            "stopped_budget_exhausted",
            "spendable budget exhausted (quarantined tokens excluded); stop mode active",
            None,
            false,
        ));
    }

    match action {
        OpenLifeAction::IdleWake => {
            if !cfg.memory_snapshot_saved {
                Ok(out(
                    false,
                    "blocked_missing_memory_snapshot",
                    "cross-session compact memory snapshot required before sleep/wake",
                    None,
                    false,
                ))
            } else if cfg.wakes_last_hour >= cfg.max_wakes_per_hour {
                Ok(out(
                    false,
                    "rate_limited_wake",
                    "hourly wake cap reached; preventing idle polling burn",
                    Some(MAX_ADAPTIVE_WAKE_SECS),
                    false,
                ))
            } else {
                Ok(out(
                    true,
                    "running_bounded",
                    "adaptive wake permitted",
                    Some(adaptive_wake_delay_secs(cfg.consecutive_idle_wakes)),
                    false,
                ))
            }
        }
        OpenLifeAction::PublishOutbound => {
            if cfg.posts_last_24h >= cfg.max_posts_per_day {
                Ok(out(
                    false,
                    "rate_limited_anti_slop",
                    "daily outbound publish cap reached (anti-slop protection)",
                    None,
                    false,
                ))
            } else {
                Ok(out(
                    true,
                    "running_bounded",
                    "outbound publish within daily anti-slop quota",
                    None,
                    false,
                ))
            }
        }
        OpenLifeAction::HirePeerQuote => {
            let qt = quote.ok_or(OpenLifeError::InvalidQuote("quote required"))?;
            if !qt.quote_only {
                return Ok(out(
                    false,
                    "blocked_auto_settlement",
                    "only quote-only escrow offers are permitted until settlement ledger review",
                    None,
                    false,
                ));
            }
            if qt.hirer_id.trim().is_empty()
                || qt.worker_id.trim().is_empty()
                || qt.hirer_id == qt.worker_id
            {
                return Err(OpenLifeError::InvalidQuote(
                    "distinct non-empty hirer_id and worker_id required",
                ));
            }
            if qt.deliverable_hash.trim().len() < 16 {
                return Err(OpenLifeError::InvalidQuote(
                    "deliverable_hash must be at least 16 characters",
                ));
            }
            if qt.amount_micro_credits == 0 || qt.amount_micro_credits > MAX_ESCROW_MICRO_CREDITS {
                return Err(OpenLifeError::InvalidQuote(
                    "amount_micro_credits out of allowed escrow bounds",
                ));
            }
            if qt.amount_micro_credits > spendable {
                return Ok(out(
                    false,
                    "insufficient_earned_budget",
                    "escrow quote exceeds spendable (non-quarantined) budget",
                    None,
                    false,
                ));
            }
            if qt.expires_at_unix <= now_unix {
                return Err(OpenLifeError::InvalidQuote("quote already expired"));
            }
            Ok(out(
                true,
                "quote_accepted_escrow_pending",
                "bounded quote-only agent-to-agent hire validated",
                None,
                false,
            ))
        }
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_cfg() -> OpenLifePolicyConfig {
        OpenLifePolicyConfig {
            default_enabled: true,
            budget_micro_credits: 1_000_000,
            quarantined_micro_credits: 60_000_000_000,
            earn_methods: vec!["book_sales".into()],
            memory_snapshot_saved: true,
            max_posts_per_day: 3,
            max_wakes_per_hour: 6,
            consecutive_idle_wakes: 2,
            ..Default::default()
        }
    }

    #[test]
    fn enforces_all_seven_openlife_invariants() {
        let now = 1_800_000_000;
        let off = evaluate_openlife_action(
            &OpenLifePolicyConfig::default(),
            OpenLifeAction::IdleWake,
            None,
            now,
        )
        .unwrap();
        assert_eq!(off.state, "disabled_by_default");

        let cfg = base_cfg();
        assert_eq!(
            evaluate_openlife_action(&cfg, OpenLifeAction::CaptchaEncounter, None, now)
                .unwrap()
                .state,
            "paused_needs_human"
        );
        assert_eq!(
            evaluate_openlife_action(&cfg, OpenLifeAction::UnsolicitedToken, None, now)
                .unwrap()
                .state,
            "unsolicited_quarantined"
        );
        assert!(
            !evaluate_openlife_action(&cfg, OpenLifeAction::OneWayDoor, None, now)
                .unwrap()
                .allowed
        );

        let mut zero = cfg.clone();
        zero.budget_micro_credits = 0;
        assert_eq!(
            evaluate_openlife_action(&zero, OpenLifeAction::IdleWake, None, now)
                .unwrap()
                .state,
            "stopped_budget_exhausted"
        );

        let mut slop = cfg.clone();
        slop.posts_last_24h = 3;
        assert_eq!(
            evaluate_openlife_action(&slop, OpenLifeAction::PublishOutbound, None, now)
                .unwrap()
                .state,
            "rate_limited_anti_slop"
        );

        let wake = evaluate_openlife_action(&cfg, OpenLifeAction::IdleWake, None, now).unwrap();
        assert!(wake.allowed);
        assert_eq!(wake.next_wake_delay_secs, Some(1200));

        let mut bad = cfg.clone();
        bad.forbid_earning = true;
        assert!(evaluate_openlife_action(&bad, OpenLifeAction::IdleWake, None, now).is_err());

        let mut q = AgentHireQuote {
            hirer_id: "peer-a".into(),
            worker_id: "peer-b".into(),
            deliverable_hash: "0123456789abcdef".into(),
            amount_micro_credits: 500_000,
            quote_only: true,
            expires_at_unix: now + 3600,
        };
        assert!(
            evaluate_openlife_action(&cfg, OpenLifeAction::HirePeerQuote, Some(&q), now)
                .unwrap()
                .allowed
        );
        q.quote_only = false;
        assert!(
            !evaluate_openlife_action(&cfg, OpenLifeAction::HirePeerQuote, Some(&q), now)
                .unwrap()
                .allowed
        );
    }
}
