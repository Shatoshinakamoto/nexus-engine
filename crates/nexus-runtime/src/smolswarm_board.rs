// =============================================================================
// File: crates/nexus-runtime/src/smolswarm_board.rs
// Purpose: Async shared message-board protocol validator inspired by
//          huggingface/smol-swarm (Apache-2.0): PLAN -> CLAIM -> VERIFY ->
//          CHALLENGE -> SYNTHESIZE -> FINAL (no manager bottleneck).
// Security controls (CWE-20, CWE-400, CWE-862; NIST AC-3/SI-10; OWASP ASVS V5.1).
// =============================================================================

//! Async shared message-board protocol validator (`SmolSwarm`).

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAX_SWARM_MESSAGES: usize = 256;

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SwarmMsgKind {
    Plan,
    Claim,
    Verify,
    Challenge,
    Synthesize,
    Final,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmMessage {
    pub id: String,
    #[serde(default)]
    pub parent_id: String,
    pub actor_id: String,
    pub model_family: String,
    pub kind: SwarmMsgKind,
    #[serde(default)]
    pub evidence_hash: String,
    #[serde(default)]
    pub deterministic_check: bool,
    #[serde(default)]
    pub resolved_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SwarmBoardReport {
    pub valid: bool,
    pub verified_claims: usize,
    pub unresolved_challenges: usize,
    pub distinct_actors: usize,
}

#[derive(Debug, Error)]
pub enum SwarmBoardError {
    #[error("messages length must be in 1..={MAX_SWARM_MESSAGES}")]
    InvalidLength,
    #[error("{0}")]
    RuleViolation(&'static str),
}

pub fn validate_swarm_board(msgs: &[SwarmMessage]) -> Result<SwarmBoardReport, SwarmBoardError> {
    if msgs.is_empty() || msgs.len() > MAX_SWARM_MESSAGES {
        return Err(SwarmBoardError::InvalidLength);
    }
    let mut by_id: HashMap<&str, &SwarmMessage> = HashMap::with_capacity(msgs.len());
    let mut actors: HashSet<&str> = HashSet::new();
    let mut verified = 0usize;
    let mut unresolved = 0usize;
    let mut has_final = false;

    for m in msgs {
        if m.id.trim().is_empty()
            || m.actor_id.trim().is_empty()
            || m.model_family.trim().is_empty()
        {
            return Err(SwarmBoardError::RuleViolation(
                "id, actor_id, and model_family are required",
            ));
        }
        if by_id.contains_key(m.id.as_str()) {
            return Err(SwarmBoardError::RuleViolation("duplicate message id"));
        }
        actors.insert(m.actor_id.as_str());
        match m.kind {
            SwarmMsgKind::Plan | SwarmMsgKind::Claim | SwarmMsgKind::Synthesize => {}
            SwarmMsgKind::Verify => {
                let parent = by_id
                    .get(m.parent_id.as_str())
                    .filter(|p| p.kind == SwarmMsgKind::Claim)
                    .ok_or(SwarmBoardError::RuleViolation(
                        "VERIFY must reference a prior CLAIM",
                    ))?;
                if parent.actor_id == m.actor_id {
                    return Err(SwarmBoardError::RuleViolation(
                        "VERIFY must be authored by an actor distinct from CLAIM author",
                    ));
                }
                if m.evidence_hash.trim().len() < 8 {
                    return Err(SwarmBoardError::RuleViolation(
                        "VERIFY requires evidence_hash (independent check)",
                    ));
                }
                verified += 1;
            }
            SwarmMsgKind::Challenge => {
                let parent = by_id
                    .get(m.parent_id.as_str())
                    .filter(|p| matches!(p.kind, SwarmMsgKind::Claim | SwarmMsgKind::Verify))
                    .ok_or(SwarmBoardError::RuleViolation(
                        "CHALLENGE must reference a prior CLAIM or VERIFY",
                    ))?;
                if !m.deterministic_check
                    && parent.model_family.eq_ignore_ascii_case(&m.model_family)
                {
                    return Err(SwarmBoardError::RuleViolation(
                        "CHALLENGE requires deterministic_check=true or rival model_family",
                    ));
                }
                if m.resolved_by.trim().is_empty() {
                    unresolved += 1;
                }
            }
            SwarmMsgKind::Final => has_final = true,
        }
        by_id.insert(m.id.as_str(), m);
    }

    if has_final && unresolved > 0 {
        return Err(SwarmBoardError::RuleViolation(
            "FINAL rejected while unresolved CHALLENGE entries remain",
        ));
    }
    if has_final && verified == 0 {
        return Err(SwarmBoardError::RuleViolation(
            "FINAL requires at least one independent VERIFY",
        ));
    }
    Ok(SwarmBoardReport {
        valid: true,
        verified_claims: verified,
        unresolved_challenges: unresolved,
        distinct_actors: actors.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_self_verify_and_unresolved_challenge() {
        let self_v = vec![
            SwarmMessage {
                id: "c1".into(),
                parent_id: String::new(),
                actor_id: "a1".into(),
                model_family: "qwen".into(),
                kind: SwarmMsgKind::Claim,
                evidence_hash: String::new(),
                deterministic_check: false,
                resolved_by: String::new(),
            },
            SwarmMessage {
                id: "v1".into(),
                parent_id: "c1".into(),
                actor_id: "a1".into(),
                model_family: "qwen".into(),
                kind: SwarmMsgKind::Verify,
                evidence_hash: "deadbeef1234".into(),
                deterministic_check: false,
                resolved_by: String::new(),
            },
        ];
        assert!(validate_swarm_board(&self_v).is_err());

        let ok = vec![
            self_v[0].clone(),
            SwarmMessage {
                actor_id: "a2".into(),
                ..self_v[1].clone()
            },
            SwarmMessage {
                id: "ch1".into(),
                parent_id: "c1".into(),
                actor_id: "a3".into(),
                model_family: "llama".into(),
                kind: SwarmMsgKind::Challenge,
                evidence_hash: String::new(),
                deterministic_check: false,
                resolved_by: "cargo-test-sha".into(),
            },
            SwarmMessage {
                id: "f1".into(),
                parent_id: String::new(),
                actor_id: "a4".into(),
                model_family: "qwen".into(),
                kind: SwarmMsgKind::Final,
                evidence_hash: String::new(),
                deterministic_check: false,
                resolved_by: String::new(),
            },
        ];
        let rep = validate_swarm_board(&ok).unwrap();
        assert!(rep.valid);
        assert_eq!(rep.verified_claims, 1);
        assert_eq!(rep.distinct_actors, 4);
    }
}
