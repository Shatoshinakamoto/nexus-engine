//! Native Rust Synthesis of OpenBot (`openbot-hub/openbot` local multi-agent team)
//! and NuboBot (`siteglade.com/NuboBot` isolated per-bot virtual workstations with
//! Fast / Advanced / Expert tier routing and 24/7 sandboxed delegation).
//! Supports both `NativeRustStaff` and optional `ExternalOpenBotBinary` fallback.
//!
//! Security: pure data model with no file, network or process access; an external binary is only a named option here, not started (NIST SP 800-53 CM-7 least functionality).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StaffRuntimeBackend {
    NativeRustStaff,
    ExternalOpenBotBinary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BotModelTier {
    Fast,
    Advanced,
    Expert,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsolatedBotWorkstation {
    pub bot_id: String,
    pub role: String, // e.g. "coder", "researcher", "web-builder", "qa-auditor"
    pub provider_flavor: String, // "nexus-local" | "codex" | "claude-code" | "gemini" | "grok"
    pub tier: BotModelTier,
    pub sandbox_root: String,
    pub active_tasks: Vec<String>,
}

#[derive(Debug, Default)]
pub struct MultiBotStaffOrchestrator {
    pub bots: BTreeMap<String, IsolatedBotWorkstation>,
}

impl MultiBotStaffOrchestrator {
    pub fn spawn_bot(
        &mut self,
        bot_id: impl Into<String>,
        role: impl Into<String>,
        provider_flavor: impl Into<String>,
        tier: BotModelTier,
    ) -> Result<(), String> {
        let id = bot_id.into();
        if id.is_empty()
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("invalid bot_id (CWE-20)".into());
        }
        let sandbox_root = format!("sandboxes/bots/{id}");
        self.bots.insert(
            id.clone(),
            IsolatedBotWorkstation {
                bot_id: id,
                role: role.into(),
                provider_flavor: provider_flavor.into(),
                tier,
                sandbox_root,
                active_tasks: Vec::new(),
            },
        );
        Ok(())
    }

    pub fn delegate_task(
        &mut self,
        bot_id: &str,
        task: impl Into<String>,
    ) -> Result<String, String> {
        let b = self
            .bots
            .get_mut(bot_id)
            .ok_or_else(|| format!("unknown bot '{bot_id}'"))?;
        let t = task.into();
        b.active_tasks.push(t);
        Ok(b.sandbox_root.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openbot_nubobot_isolated_staff_spawns_and_delegates() {
        let mut orch = MultiBotStaffOrchestrator::default();
        orch.spawn_bot("bot-coder-1", "coder", "nexus-local", BotModelTier::Expert)
            .unwrap();
        orch.spawn_bot(
            "bot-web-1",
            "web-builder",
            "claude-code",
            BotModelTier::Fast,
        )
        .unwrap();
        assert!(orch
            .spawn_bot("../escape", "coder", "nexus-local", BotModelTier::Fast)
            .is_err());

        let root = orch
            .delegate_task("bot-coder-1", "implement colibri tiering")
            .unwrap();
        assert_eq!(root, "sandboxes/bots/bot-coder-1");
        assert_eq!(orch.bots["bot-coder-1"].active_tasks.len(), 1);
    }
}
