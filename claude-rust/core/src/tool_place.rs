//! File: claude-rust/core/src/tool_place.rs
//! Purpose: Where a connector's tool runs, and the limit a person set for one Develop chat (TRC-5, MCP-ROUTE-01/03).
//!   A connector is a program on this computer, with or without a sandbox around it, or a service elsewhere. The chat's
//!   limit travels with `mcp.tools` and `mcp.call` as `place`; the shell checks it before it starts a program, contacts
//!   a service or asks the person.
//! Inputs: the bridge parameters (`id`, `place`), and the isolation this computer offers (crate::mcp_stdio).
//! Outputs: `None` to go on, or the sentence that refuses the call; the words that the approval dialog shows.
//! Security:
//! - The place is worked out here from the connector's id and the isolation found, never taken from the page or from a
//!   model (CWE-807, NIST AC-3). An unknown limit refuses (CWE-636).
//! - "In a sandbox" is said only where the sandbox limits files and network (`Isolation::confines`): a Windows Job
//!   Object or a low-integrity start is not one (CWE-451, CWE-693).
//! - The limit narrows what the person allowed already. It never replaces the dialog before each call.
//! Dependencies: serde_json.

use serde_json::Value;

use crate::mcp_stdio::{Isolation, ID_PREFIX};

/// Where a connector's tools run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// On this computer, in a sandbox that limits files and network.
    Sandbox,
    /// On this computer, with the rights of any program the person starts.
    Computer,
    /// On a service that is not this app: it gets the arguments.
    Elsewhere,
}

impl Place {
    /// The place of the connector `id` with the isolation `iso` of this computer.
    pub fn of(id: &str, iso: &Isolation) -> Place {
        match (id.starts_with(ID_PREFIX), iso.confines()) {
            (false, _) => Place::Elsewhere,
            (true, true) => Place::Sandbox,
            (true, false) => Place::Computer,
        }
    }

    /// The line of the approval dialog.
    pub fn line(self) -> &'static str {
        match self {
            Place::Sandbox => "Runs: on this computer, in a sandbox.",
            Place::Computer => "Runs: on this computer, without a sandbox that limits files and network.",
            Place::Elsewhere => "Runs: on that service, not on this computer. The arguments are sent there.",
        }
    }
}

/// Checks the chat's limit. `place` is `any` (or left out), `computer`, `sandbox` or `elsewhere`.
/// Returns the sentence that refuses the request, or `None` when it may go on.
///
/// Security: called before anything starts, is contacted or is asked, for listing tools too, because listing starts a
/// local program or contacts a service.
pub fn refusal(p: &Value, iso: &Isolation) -> Option<&'static str> {
    let limit = match p.get("place") {
        None | Some(Value::Null) => return None,
        Some(v) => v.as_str().unwrap_or(""),
    };
    let place = Place::of(p.get("id").and_then(Value::as_str).unwrap_or(""), iso);
    match (limit, place) {
        ("any", _) | ("computer", Place::Sandbox | Place::Computer) | ("sandbox", Place::Sandbox) | ("elsewhere", Place::Elsewhere) => None,
        ("computer", _) => Some("This chat's tools may run on this computer only, and this connector runs elsewhere."),
        ("sandbox", Place::Computer) => Some("This chat's tools may run in a sandbox only, and this computer has no sandbox that limits files and network."),
        ("sandbox", _) => Some("This chat's tools may run in a sandbox on this computer only, and this connector runs elsewhere."),
        ("elsewhere", _) => Some("This chat's tools may not run on this computer, and this connector is a program on it."),
        // SECURITY: a limit this version does not know is never read as "no limit" (CWE-636).
        _ => Some("Unknown limit for where tools may run."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Every limit against every place; a wrong or unknown limit refuses everywhere.
    #[test]
    fn each_limit_lets_only_its_places_through() {
        let bwrap = Isolation::Bubblewrap("/usr/bin/bwrap".into());
        // (connector, isolation) -> the limits that let it through
        for (id, iso, ok) in [
            ("stdio-a", &bwrap, &["any", "computer", "sandbox"][..]),
            ("stdio-a", &Isolation::None, &["any", "computer"][..]),
            ("stdio-a", &Isolation::WindowsJob, &["any", "computer"][..]),
            ("stdio-a", &Isolation::WindowsLowIntegrity, &["any", "computer"][..]),
            ("lin", &bwrap, &["any", "elsewhere"][..]),
            ("lin", &Isolation::None, &["any", "elsewhere"][..]),
        ] {
            for limit in ["any", "computer", "sandbox", "elsewhere", "", "Any", "all"] {
                let r = refusal(&json!({ "id": id, "place": limit }), iso);
                assert_eq!(r.is_none(), ok.contains(&limit), "{id} {iso:?} {limit}: {r:?}");
            }
            assert_eq!(refusal(&json!({ "id": id }), iso), None);
            assert!(refusal(&json!({ "id": id, "place": ["any"] }), iso).is_some());
        }
    }

    /// The dialog never says "in a sandbox" for isolation that limits neither files nor the network.
    #[test]
    fn only_a_real_sandbox_is_called_one() {
        for iso in [Isolation::WindowsJob, Isolation::WindowsLowIntegrity, Isolation::None] {
            assert!(Place::of("stdio-a", &iso).line().contains("without a sandbox"), "{iso:?}");
        }
        assert!(Place::of("stdio-a", &Isolation::Seatbelt("/usr/bin/sandbox-exec".into())).line().contains("in a sandbox"));
        assert!(Place::of("lin", &Isolation::None).line().contains("not on this computer"));
    }
}
