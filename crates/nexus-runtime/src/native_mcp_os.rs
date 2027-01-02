//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/native_mcp_os.rs
// Purpose: NMCP-05 (U37) — clean-room unified cross-OS accessibility-first
//          `OsControlBackend` trait and foreground-safe session gate (inspired
//          by Apache-2.0 `munim-computer-use`; zero proprietary reverse
//          engineering). Supports Windows UIA, Linux AT-SPI2/Wayland, and
//          macOS AX/TCC capability descriptors, explicit consent tokens,
//          visible active indicator, `AtomicBool` kill-switch, and `CCR-1`
//          foreground yield checks.
// Inputs/Outputs: Untrusted OS UI automation actions -> policy-checked action
//                 execution via injected backend or fail-closed refusal.
// Trust Boundaries: LLM-initiated desktop automation requests, password input
//                   fields, concurrent user input, and OS permission boundaries.
// Security Controls:
//   - CCR-1 (highest priority): yields whenever foreground user activity is
//     recent (`YieldedToForeground`) so background automation never hijacks UI.
//   - NIST SP 800-53 AC-3, CM-7 / OWASP LLM06: deny-by-default; requires
//     unexpired explicit consent token, active indicator flag, and kill-switch
//     not tripped; password fields never accept automated text entry.
//   - CWE-400: caps UI tree node count and typed text length.
// Dependencies: `serde`, `thiserror`, `std::sync::atomic` (zero new crates).
// =============================================================================

//! Unified cross-OS accessibility-first desktop control contract (`NMCP-05`, `U37`).

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use thiserror::Error;

/// Maximum UI accessibility nodes returned per tree inspection (`CWE-400`).
pub const MAX_UI_TREE_NODES: usize = 500;
/// Maximum characters allowed in one automated `TypeText` action (`CWE-400`).
pub const MAX_TYPE_TEXT_CHARS: usize = 1_000;

/// Supported native accessibility backend families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsAccessibilityKind {
    WindowsUia,
    LinuxAtSpi2,
    MacOsAxTcc,
    Mock,
}

/// Static capability descriptor reported by a platform adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsBackendCapabilities {
    pub kind: OsAccessibilityKind,
    pub accessibility_tree: bool,
    pub semantic_click: bool,
    pub keyboard_input: bool,
    pub kill_switch_supported: bool,
    pub requires_os_permission_prompt: bool,
}

/// Single semantic accessibility element (never relies solely on brittle pixel coords).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiElementNode {
    pub element_id: String,
    pub role: String,
    pub name: String,
    pub is_password: bool,
    pub enabled: bool,
}

/// Consented automation action routed through `OsControlBackend`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsAction {
    InspectTree,
    FocusElement { element_id: String },
    ClickElement { element_id: String },
    TypeText { element_id: String, text: String },
    PressKey { key_name: String },
}

/// Explicit, time-bounded user consent envelope (`CCR-2`, `OWASP LLM06`).
#[derive(Debug, Clone)]
pub struct OsConsentSession {
    pub consent_token: String,
    pub expires_at_epoch_s: u64,
    pub indicator_visible: bool,
    pub allow_keyboard: bool,
    pub kill_switch: Arc<AtomicBool>,
}

/// Result returned from a policy-checked OS action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsActionOutcome {
    pub backend: OsAccessibilityKind,
    pub elements: Vec<UiElementNode>,
    pub detail: String,
}

/// Fail-closed policy and foreground-yield errors (`NMCP-05`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OsControlError {
    #[error("explicit user consent token is required")]
    ConsentRequired,
    #[error("user consent session has expired")]
    ConsentExpired,
    #[error("visible active-control indicator must be enabled")]
    IndicatorRequired,
    #[error("kill-switch engaged; desktop automation halted immediately")]
    KillSwitchEngaged,
    #[error("yielding to active foreground user input (CCR-1)")]
    YieldedToForeground,
    #[error("keyboard input not permitted by current consent session")]
    KeyboardDenied,
    #[error("password field automation is blocked for safety")]
    PasswordFieldDenied,
    #[error("type text exceeds {MAX_TYPE_TEXT_CHARS} chars or contains control chars")]
    InvalidTextInput,
    #[error("element `{0}` not found in accessibility tree")]
    ElementNotFound(String),
    #[error("accessibility tree exceeded {MAX_UI_TREE_NODES} node cap")]
    TreeTooLarge,
}

/// Platform-neutral trait implemented by Windows UIA, Linux AT-SPI2, macOS AX, and test mocks.
pub trait OsControlBackend {
    fn capabilities(&self) -> OsBackendCapabilities;
    fn inspect_tree(&self) -> Result<Vec<UiElementNode>, OsControlError>;
    fn perform_action(&mut self, action: &OsAction) -> Result<OsActionOutcome, OsControlError>;
}

/// Executes `action` only after verifying kill-switch, consent TTL, indicator, `CCR-1` yield,
/// and password-field protections.
pub fn dispatch_consented_os_action<B: OsControlBackend>(
    backend: &mut B,
    session: &OsConsentSession,
    now_epoch_s: u64,
    foreground_user_active: bool,
    action: &OsAction,
) -> Result<OsActionOutcome, OsControlError> {
    if session.kill_switch.load(Ordering::SeqCst) {
        // SECURITY: global kill-switch aborts immediately before touching the backend.
        return Err(OsControlError::KillSwitchEngaged);
    }
    if session.consent_token.trim().is_empty() {
        return Err(OsControlError::ConsentRequired);
    }
    if now_epoch_s >= session.expires_at_epoch_s {
        return Err(OsControlError::ConsentExpired);
    }
    if !session.indicator_visible {
        return Err(OsControlError::IndicatorRequired);
    }
    if foreground_user_active {
        // SECURITY: CCR-1 absolute priority — never interrupt live foreground typing/pointer use.
        return Err(OsControlError::YieldedToForeground);
    }

    match action {
        OsAction::InspectTree => {
            let tree = backend.inspect_tree()?;
            if tree.len() > MAX_UI_TREE_NODES {
                return Err(OsControlError::TreeTooLarge);
            }
            Ok(OsActionOutcome {
                backend: backend.capabilities().kind,
                elements: tree,
                detail: "inspected".to_string(),
            })
        }
        OsAction::TypeText { element_id, text } => {
            if !session.allow_keyboard {
                return Err(OsControlError::KeyboardDenied);
            }
            if text.is_empty()
                || text.chars().count() > MAX_TYPE_TEXT_CHARS
                || text
                    .chars()
                    .any(|c| c.is_control() && c != '\n' && c != '\t')
            {
                return Err(OsControlError::InvalidTextInput);
            }
            let tree = backend.inspect_tree()?;
            let el = tree
                .iter()
                .find(|e| e.element_id == *element_id)
                .ok_or_else(|| OsControlError::ElementNotFound(element_id.clone()))?;
            if el.is_password {
                // SECURITY: never allow an agent to type into password fields via automation.
                return Err(OsControlError::PasswordFieldDenied);
            }
            backend.perform_action(action)
        }
        OsAction::PressKey { .. } => {
            if !session.allow_keyboard {
                return Err(OsControlError::KeyboardDenied);
            }
            backend.perform_action(action)
        }
        OsAction::FocusElement { .. } | OsAction::ClickElement { .. } => {
            backend.perform_action(action)
        }
    }
}

/// Returns static platform capabilities for each supported OS adapter family.
pub fn platform_capabilities(kind: OsAccessibilityKind) -> OsBackendCapabilities {
    match kind {
        OsAccessibilityKind::WindowsUia => OsBackendCapabilities {
            kind,
            accessibility_tree: true,
            semantic_click: true,
            keyboard_input: true,
            kill_switch_supported: true,
            requires_os_permission_prompt: false,
        },
        OsAccessibilityKind::LinuxAtSpi2 => OsBackendCapabilities {
            kind,
            accessibility_tree: true,
            semantic_click: true,
            keyboard_input: true,
            kill_switch_supported: true,
            requires_os_permission_prompt: true,
        },
        OsAccessibilityKind::MacOsAxTcc => OsBackendCapabilities {
            kind,
            accessibility_tree: true,
            semantic_click: true,
            keyboard_input: true,
            kill_switch_supported: true,
            requires_os_permission_prompt: true,
        },
        OsAccessibilityKind::Mock => OsBackendCapabilities {
            kind,
            accessibility_tree: true,
            semantic_click: true,
            keyboard_input: true,
            kill_switch_supported: true,
            requires_os_permission_prompt: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockBackend {
        nodes: Vec<UiElementNode>,
        actions: Vec<OsAction>,
    }

    impl OsControlBackend for MockBackend {
        fn capabilities(&self) -> OsBackendCapabilities {
            platform_capabilities(OsAccessibilityKind::Mock)
        }
        fn inspect_tree(&self) -> Result<Vec<UiElementNode>, OsControlError> {
            Ok(self.nodes.clone())
        }
        fn perform_action(&mut self, action: &OsAction) -> Result<OsActionOutcome, OsControlError> {
            self.actions.push(action.clone());
            Ok(OsActionOutcome {
                backend: OsAccessibilityKind::Mock,
                elements: Vec::new(),
                detail: "ok".to_string(),
            })
        }
    }

    fn mk_session() -> OsConsentSession {
        OsConsentSession {
            consent_token: "consent-ok".to_string(),
            expires_at_epoch_s: 200,
            indicator_visible: true,
            allow_keyboard: true,
            kill_switch: Arc::new(AtomicBool::new(false)),
        }
    }

    #[test]
    fn enforces_kill_switch_consent_ccr1_yield_and_password_block() {
        let mut backend = MockBackend {
            nodes: vec![
                UiElementNode {
                    element_id: "search".to_string(),
                    role: "textbox".to_string(),
                    name: "Search".to_string(),
                    is_password: false,
                    enabled: true,
                },
                UiElementNode {
                    element_id: "pw".to_string(),
                    role: "password".to_string(),
                    name: "Password".to_string(),
                    is_password: true,
                    enabled: true,
                },
            ],
            actions: Vec::new(),
        };
        let sess = mk_session();

        // CCR-1 foreground yield
        assert_eq!(
            dispatch_consented_os_action(&mut backend, &sess, 100, true, &OsAction::InspectTree),
            Err(OsControlError::YieldedToForeground)
        );
        // Password field blocked
        assert_eq!(
            dispatch_consented_os_action(
                &mut backend,
                &sess,
                100,
                false,
                &OsAction::TypeText {
                    element_id: "pw".to_string(),
                    text: "hunter2".to_string(),
                }
            ),
            Err(OsControlError::PasswordFieldDenied)
        );
        // Expired consent blocked
        assert_eq!(
            dispatch_consented_os_action(&mut backend, &sess, 250, false, &OsAction::InspectTree),
            Err(OsControlError::ConsentExpired)
        );
        // Valid consented typing succeeds
        assert!(dispatch_consented_os_action(
            &mut backend,
            &sess,
            100,
            false,
            &OsAction::TypeText {
                element_id: "search".to_string(),
                text: "hello".to_string(),
            }
        )
        .is_ok());
        assert_eq!(backend.actions.len(), 1);
        // Kill switch halts immediately
        sess.kill_switch.store(true, Ordering::SeqCst);
        assert_eq!(
            dispatch_consented_os_action(&mut backend, &sess, 100, false, &OsAction::InspectTree),
            Err(OsControlError::KillSwitchEngaged)
        );
        assert!(
            platform_capabilities(OsAccessibilityKind::MacOsAxTcc).requires_os_permission_prompt
        );
    }
}
