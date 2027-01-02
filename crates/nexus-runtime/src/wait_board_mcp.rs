// =============================================================================
// File: crates/nexus-runtime/src/wait_board_mcp.rs
// Purpose: Native MCP tool definitions and fail-closed session-isolated
//          dispatcher for `WaitBoard` (`U40`, `WAIT-01..05`), letting models
//          schedule non-interrupting parallel waits (`1..=900 s`), subscribe to
//          events, cancel timers, and query ready unblocked tasks while working
//          on independent branches.
// Inputs / trust boundaries: Tool names and JSON arguments come from LLM tool
//          calls (UNTRUSTED); `session_id` is supplied by the authenticated
//          caller / runtime host (never overridden from inside `arguments`).
// Security controls:
//   - CWE-639 / CWE-203: `session_id` is bound outside untrusted tool args so
//     an LLM cannot read or cancel another session's wait timers.
//   - CWE-20 / CWE-400: `deny_unknown_fields`, bounded durations (`1..=900 s`),
//     `MAX_ACTIVE_PER_SESSION = 16`, `MAX_READY_TASKS = 256`.
//   - CCR-1 / CCR-5: zero busy-wait polling; uses reactive `WaitBoard` state.
//   - NIST SP 800-53 AC-3 / SI-10; OWASP LLM06.
// Dependencies: `crate::wait_board`, `serde`, `serde_json`.
// =============================================================================

//! Native MCP tool schemas and dispatcher for non-interrupting parallel `WaitBoard` (`U40`).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::wait_board::{
    WaitBoard, WaitError, WaitGatedTask, WaitRequest, MAX_ACTIVE_PER_SESSION, MAX_EVENTS_PER_TIMER,
    MAX_WAIT_SECS, MIN_WAIT_SECS,
};

const MAX_READY_TASKS: usize = 256;

/// One MCP tool schema entry advertised for `WaitBoard`.
#[derive(Debug, Clone, Serialize)]
pub struct WaitMcpToolSchema {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
}

/// Returns the 5 native MCP tool schemas for `WaitBoard`.
#[must_use]
pub fn wait_board_mcp_tools() -> Vec<WaitMcpToolSchema> {
    vec![
        WaitMcpToolSchema {
            name: "nexus_wait_register",
            description: "Register a bounded non-interrupting parallel wait timer (1..=900 s, max 16 active per session) with optional wake_on event IDs so other ready work can continue in parallel.",
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["label", "duration_secs"],
                "properties": {
                    "label": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "duration_secs": { "type": "integer", "minimum": MIN_WAIT_SECS, "maximum": MAX_WAIT_SECS },
                    "wake_on": { "type": "array", "maxItems": MAX_EVENTS_PER_TIMER, "items": { "type": "string" } }
                }
            }),
        },
        WaitMcpToolSchema {
            name: "nexus_wait_list",
            description: "List active and resolved wait timers owned by the current session.",
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }),
        },
        WaitMcpToolSchema {
            name: "nexus_wait_cancel",
            description: "Cancel a wait timer owned by the current session and wake any waiters immediately.",
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["wait_id"],
                "properties": {
                    "wait_id": { "type": "string", "minLength": 1, "maxLength": 128 }
                }
            }),
        },
        WaitMcpToolSchema {
            name: "nexus_wait_event",
            description: "Signal an event ID to wake all session-owned wait timers subscribed to that event.",
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["event_id"],
                "properties": {
                    "event_id": { "type": "string", "minLength": 1, "maxLength": 128 }
                }
            }),
        },
        WaitMcpToolSchema {
            name: "nexus_wait_ready",
            description: "Return tasks whose blocked_by wait timer IDs have resolved so the model can proceed with unblocked work immediately.",
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["tasks"],
                "properties": {
                    "tasks": {
                        "type": "array",
                        "maxItems": MAX_READY_TASKS,
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["id"],
                            "properties": {
                                "id": { "type": "string" },
                                "blocked_by": { "type": "array", "items": { "type": "string" } }
                            }
                        }
                    }
                }
            }),
        },
    ]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterArgs {
    label: String,
    duration_secs: u64,
    #[serde(default)]
    wake_on: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelArgs {
    wait_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventArgs {
    event_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadyTaskArg {
    id: String,
    #[serde(default)]
    blocked_by: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadyArgs {
    tasks: Vec<ReadyTaskArg>,
}

/// Dispatches one `nexus_wait_*` MCP tool call against `board`, binding
/// `session_id` strictly from the trusted host parameter (`CWE-639`).
pub fn dispatch_wait_mcp_tool(
    board: &mut WaitBoard,
    session_id: &str,
    tool_name: &str,
    arguments: Value,
    now_ms: u64,
) -> Result<(Value, bool), WaitMcpDispatchError> {
    match tool_name {
        "nexus_wait_register" => {
            let args: RegisterArgs = serde_json::from_value(arguments)
                .map_err(|e| WaitMcpDispatchError::InvalidArgs(e.to_string()))?;
            let req = WaitRequest {
                label: args.label,
                duration_secs: args.duration_secs,
                wake_on: args.wake_on,
            };
            let (snap, _notify) = board.register(session_id, &req, now_ms)?;
            Ok((
                json!({ "ok": true, "wait": snap, "max_active": MAX_ACTIVE_PER_SESSION }),
                true,
            ))
        }
        "nexus_wait_list" => {
            let _empty: EmptyArgs = serde_json::from_value(arguments)
                .map_err(|e| WaitMcpDispatchError::InvalidArgs(e.to_string()))?;
            let waits = board.list(session_id, now_ms);
            Ok((
                json!({ "ok": true, "count": waits.len(), "waits": waits }),
                false,
            ))
        }
        "nexus_wait_cancel" => {
            let args: CancelArgs = serde_json::from_value(arguments)
                .map_err(|e| WaitMcpDispatchError::InvalidArgs(e.to_string()))?;
            let snap = board.cancel(session_id, &args.wait_id, now_ms)?;
            Ok((json!({ "ok": true, "wait": snap }), true))
        }
        "nexus_wait_event" => {
            let args: EventArgs = serde_json::from_value(arguments)
                .map_err(|e| WaitMcpDispatchError::InvalidArgs(e.to_string()))?;
            let woken = board.resolve_event(session_id, &args.event_id, now_ms)?;
            let dirty = !woken.is_empty();
            Ok((
                json!({ "ok": true, "woken_count": woken.len(), "woken": woken }),
                dirty,
            ))
        }
        "nexus_wait_ready" => {
            let args: ReadyArgs = serde_json::from_value(arguments)
                .map_err(|e| WaitMcpDispatchError::InvalidArgs(e.to_string()))?;
            if args.tasks.len() > MAX_READY_TASKS {
                return Err(WaitMcpDispatchError::InvalidArgs(
                    "too many tasks (max 256)".to_string(),
                ));
            }
            let tasks: Vec<WaitGatedTask> = args
                .tasks
                .into_iter()
                .map(|t| WaitGatedTask {
                    id: t.id,
                    blocked_by: t.blocked_by,
                })
                .collect();
            let ready: Vec<String> = board
                .ready_tasks(session_id, &tasks, now_ms)
                .into_iter()
                .map(|t| t.id)
                .collect();
            Ok((json!({ "ok": true, "ready_ids": ready }), false))
        }
        _ => Err(WaitMcpDispatchError::UnknownTool(tool_name.to_string())),
    }
}

/// Errors produced by `dispatch_wait_mcp_tool`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitMcpDispatchError {
    UnknownTool(String),
    InvalidArgs(String),
    Wait(WaitError),
}

impl From<WaitError> for WaitMcpDispatchError {
    fn from(value: WaitError) -> Self {
        Self::Wait(value)
    }
}

impl std::fmt::Display for WaitMcpDispatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownTool(name) => write!(f, "unknown wait MCP tool: {name}"),
            Self::InvalidArgs(msg) => write!(f, "invalid wait MCP tool arguments: {msg}"),
            Self::Wait(err) => write!(f, "{err}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertises_five_tools_and_isolates_sessions() {
        let tools = wait_board_mcp_tools();
        assert_eq!(tools.len(), 5);
        let mut board = WaitBoard::default();
        let (reg, dirty) = dispatch_wait_mcp_tool(
            &mut board,
            "sess-alpha",
            "nexus_wait_register",
            json!({ "label": "ci-build", "duration_secs": 120, "wake_on": ["ci_done"] }),
            1_000,
        )
        .expect("register ok");
        assert!(dirty);
        let id = reg["wait"]["id"].as_str().unwrap().to_string();

        // Cross-session cancel fails uniformly with NotFound (CWE-639).
        let err = dispatch_wait_mcp_tool(
            &mut board,
            "sess-beta",
            "nexus_wait_cancel",
            json!({ "wait_id": id }),
            2_000,
        );
        assert_eq!(err, Err(WaitMcpDispatchError::Wait(WaitError::NotFound)));

        // Reject injecting session_id inside untrusted tool args.
        let bad_arg = dispatch_wait_mcp_tool(
            &mut board,
            "sess-alpha",
            "nexus_wait_list",
            json!({ "session_id": "sess-beta" }),
            2_000,
        );
        assert!(matches!(bad_arg, Err(WaitMcpDispatchError::InvalidArgs(_))));

        // Parallel unblocked task stays ready while ci-build waits.
        let (ready, _) = dispatch_wait_mcp_tool(
            &mut board,
            "sess-alpha",
            "nexus_wait_ready",
            json!({
                "tasks": [
                    { "id": "deploy", "blocked_by": [id] },
                    { "id": "write-docs", "blocked_by": [] }
                ]
            }),
            2_000,
        )
        .expect("ready ok");
        assert_eq!(ready["ready_ids"], json!(["write-docs"]));

        // Event wakes the waiting task reactively.
        let (ev, ev_dirty) = dispatch_wait_mcp_tool(
            &mut board,
            "sess-alpha",
            "nexus_wait_event",
            json!({ "event_id": "ci_done" }),
            3_000,
        )
        .expect("event ok");
        assert!(ev_dirty);
        assert_eq!(ev["woken_count"], 1);
    }
}
