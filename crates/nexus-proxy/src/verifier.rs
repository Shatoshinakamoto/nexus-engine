// =============================================================================
// File: crates/nexus-proxy/src/verifier.rs
// Purpose: Verifier for JSON Schema argument checking, side-effect safety,
//          and provenance enforcement (Track 1 - Feature F-14).
// Inputs/Outputs: Validates tool call arguments against MCP schema, enforces
//                 side-effect approval permissions, and validates provenance
//                 pointers for task graph facts.
// Security Controls:
//   - CWE-20 (Improper Input Validation): Validates all tool arguments against
//     MCP JSON Schema definitions.
//   - CWE-345 / NIST SP 800-53 AU-10: Enforces non-empty provenance_id linking
//     to verified artifacts or task nodes on all completed facts.
//   - OWASP ASVS L2 V5.1: Fail-closed verification preventing unapproved
//     destructive actions.
// =============================================================================

use nexus_store::NexusStore;
use serde_json::Value;

use crate::error::ProxyError;

/// Core Verifier engine for tool arguments, side effects, and provenance.
pub struct Verifier;

/// Determine a tool's risk from the server-owned registry, never from a request.
/// Unknown names are destructive by default; only explicitly-known local read-only
/// adapters receive a built-in classification in the absence of a registered card.
pub fn trusted_side_effect_level(tool_name: &str, store: &NexusStore) -> String {
    let virtual_name = tool_name
        .trim()
        .strip_prefix("virtual:")
        .unwrap_or(tool_name.trim());
    match virtual_name {
        "task.update" => return "write".to_string(),
        "capability.find" | "artifact.query" | "memory.recall" => return "readonly".to_string(),
        _ => {}
    }
    let registered_card = store.get_tool_card(tool_name).ok().flatten();
    if let Ok(policy_json) = std::env::var("NEXUS_MCP_TOOL_POLICIES") {
        if let Ok(policy) =
            serde_json::from_str::<std::collections::HashMap<String, String>>(&policy_json)
        {
            let trusted_level = policy.get(tool_name).or_else(|| {
                registered_card
                    .as_ref()
                    .and_then(|card| policy.get(&card.id))
            });
            return match trusted_level
                .map(|level| level.to_ascii_lowercase())
                .as_deref()
            {
                Some("readonly") => "readonly".to_string(),
                Some("write") => "write".to_string(),
                Some("destructive") => "destructive".to_string(),
                _ => "destructive".to_string(),
            };
        }
        // A malformed configured policy must not fall back to less-trusted data.
        return "destructive".to_string();
    }
    if let Some(card) = registered_card {
        return card.side_effect_level.to_lowercase();
    }
    let name = tool_name.to_ascii_lowercase();
    let normalized = name.strip_prefix("virtual:").unwrap_or(&name);
    if ["delete", "drop", "destroy", "remove", "truncate"]
        .iter()
        .any(|word| normalized.contains(word))
    {
        "destructive".to_string()
    } else if ["write", "mutation", "insert", "update", "create", "execute"]
        .iter()
        .any(|word| normalized.contains(word))
    {
        "write".to_string()
    } else if [
        "filesystem:read_file",
        "filesystem:read_env",
        "filesystem:list_dir",
        "math:calculate",
        "math:divide",
        "postgres:query",
        "storage:list_exports",
        "logs:fetch_json_report",
        "web:search",
        "capability.find",
        "artifact.query",
        "memory.recall",
    ]
    .contains(&normalized)
    {
        "readonly".to_string()
    } else {
        "destructive".to_string()
    }
}

/// Server-operator grants are configured outside request data. Exact tool-name
/// matching avoids wildcard expansion and caller-controlled authorization.
pub fn trusted_tool_grant(tool_name: &str, level: &str) -> bool {
    if tool_name
        .trim()
        .strip_prefix("virtual:")
        .unwrap_or(tool_name.trim())
        == "task.update"
        && level.eq_ignore_ascii_case("write")
    {
        return true;
    }
    let variable = match level.to_ascii_lowercase().as_str() {
        "write" => "NEXUS_ALLOW_WRITE_TOOLS",
        "destructive" => "NEXUS_ALLOW_DESTRUCTIVE_TOOLS",
        "readonly" => return true,
        _ => return false,
    };
    std::env::var(variable)
        .map(|list| {
            list.split(',')
                .map(str::trim)
                .any(|allowed| !allowed.is_empty() && allowed == tool_name)
        })
        .unwrap_or(false)
}

impl Verifier {
    /// Creates a new [`Verifier`].
    pub fn new() -> Self {
        Self
    }

    /// Validates a tool call's arguments, side-effect safety, and provenance.
    // Preserve the public verifier interface and its separate permission flags.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_tool_call(
        &self,
        tool_name: &str,
        args: &Value,
        side_effect_level: &str,
        approved: Option<bool>,
        allow_write: Option<bool>,
        allow_destructive: Option<bool>,
        store: &NexusStore,
    ) -> Result<(), ProxyError> {
        // 1. Verify side-effect permission
        self.verify_side_effect_permissions(
            tool_name,
            side_effect_level,
            approved,
            allow_write,
            allow_destructive,
        )?;

        // 2. Built-in virtual tool specific verification. Normalize the legacy
        // `virtual:` prefix before applying security checks (not just dispatch).
        let normalized_tool = tool_name
            .trim()
            .strip_prefix("virtual:")
            .unwrap_or(tool_name.trim());
        if normalized_tool == "task.update" {
            self.verify_task_update(args, store)?;
            return Ok(());
        } else if normalized_tool == "artifact.query" {
            self.verify_artifact_query(args)?;
            return Ok(());
        } else if normalized_tool == "capability.find" {
            self.verify_capability_find(args)?;
            return Ok(());
        } else if normalized_tool == "memory.recall" {
            self.verify_memory_recall(args)?;
            return Ok(());
        }

        // 3. Schema validation against tool_cards in SQLite
        if let Ok(Some(card)) = store.get_tool_card(tool_name) {
            self.validate_args_against_schema(args, &card.full_schema_json)?;
        }

        Ok(())
    }

    /// Enforces side-effect safety constraints.
    pub fn verify_side_effect_permissions(
        &self,
        tool_name: &str,
        side_effect_level: &str,
        approved: Option<bool>,
        allow_write: Option<bool>,
        allow_destructive: Option<bool>,
    ) -> Result<(), ProxyError> {
        let is_destructive = side_effect_level.eq_ignore_ascii_case("destructive");
        let is_write = side_effect_level.eq_ignore_ascii_case("write");

        if is_destructive {
            let is_approved = approved.unwrap_or(false) || allow_destructive.unwrap_or(false);
            if !is_approved {
                return Err(ProxyError::PermissionDenied(format!(
                    "Destructive tool execution for '{tool_name}' requires explicit approval (side_effect_level='destructive')"
                )));
            }
        } else if is_write {
            if let Some(false) = approved {
                return Err(ProxyError::PermissionDenied(format!(
                    "Write tool execution for '{tool_name}' explicitly unapproved"
                )));
            }
            if let Some(false) = allow_write {
                return Err(ProxyError::PermissionDenied(format!(
                    "Write tool execution for '{tool_name}' blocked by allow_write=false"
                )));
            }
        }

        Ok(())
    }

    /// Validates arguments against an MCP tool's JSON Schema string.
    pub fn validate_args_against_schema(
        &self,
        args: &Value,
        schema_json: &str,
    ) -> Result<(), ProxyError> {
        let schema: Value = serde_json::from_str(schema_json)
            .map_err(|e| ProxyError::Validation(format!("Invalid tool card JSON Schema: {e}")))?;

        // Extract inputSchema or root schema object
        let root = if let Some(input_schema) = schema.get("inputSchema") {
            input_schema
        } else {
            &schema
        };

        // 1. Check required parameters
        if let Some(required) = root.get("required").and_then(Value::as_array) {
            let args_obj = args.as_object().ok_or_else(|| {
                ProxyError::Validation("Tool arguments must be a JSON object".to_string())
            })?;

            for req in required {
                if let Some(req_field) = req.as_str() {
                    if !args_obj.contains_key(req_field) || args_obj[req_field].is_null() {
                        return Err(ProxyError::Validation(format!(
                            "Missing required argument: '{req_field}'"
                        )));
                    }
                }
            }
        }

        // 2. Check property types if properties object is declared
        if let (Some(props), Some(args_obj)) = (
            root.get("properties").and_then(Value::as_object),
            args.as_object(),
        ) {
            for (prop_name, prop_val) in args_obj {
                if let Some(expected_spec) = props.get(prop_name).and_then(Value::as_object) {
                    if let Some(expected_type) = expected_spec.get("type").and_then(Value::as_str) {
                        let matches = match expected_type {
                            "string" => prop_val.is_string(),
                            "number" => prop_val.is_number(),
                            "integer" => prop_val.is_i64() || prop_val.is_u64(),
                            "boolean" => prop_val.is_boolean(),
                            "array" => prop_val.is_array(),
                            "object" => prop_val.is_object(),
                            _ => true,
                        };
                        if !matches {
                            return Err(ProxyError::Validation(format!(
                                "Argument '{prop_name}' type mismatch: expected '{expected_type}', got {}",
                                json_type_name(prop_val)
                            )));
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// Validates `task.update` arguments and provenance existence in SQLite.
    fn verify_task_update(&self, args: &Value, store: &NexusStore) -> Result<(), ProxyError> {
        let obj = args.as_object().ok_or_else(|| {
            ProxyError::Validation("Arguments for task.update must be an object".to_string())
        })?;

        let subgoal_id = obj
            .get("subgoal_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ProxyError::Validation("Missing 'subgoal_id' in task.update".to_string())
            })?;

        if subgoal_id.is_empty() {
            return Err(ProxyError::Validation(
                "Empty 'subgoal_id' in task.update".to_string(),
            ));
        }

        let status = obj
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| ProxyError::Validation("Missing 'status' in task.update".to_string()))?;

        if !["active", "completed", "pruned", "failed"].contains(&status) {
            return Err(ProxyError::Validation(format!(
                "Invalid status '{status}': must be active, completed, pruned, or failed"
            )));
        }

        // If status is "completed", enforce strict provenance check (EC-05 / F-14)
        if status == "completed" {
            let prov_id = obj
                .get("provenance_id")
                .and_then(Value::as_str)
                .unwrap_or("");

            if prov_id.trim().is_empty() {
                return Err(ProxyError::Validation(
                    "Missing or empty 'provenance_id' for completed subgoal (EC-05)".to_string(),
                ));
            }

            // Check that provenance_id refers to an existing artifact or task node
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);

            let artifact_exists = store
                .get_artifact(prov_id, now_ms)
                .map(|a| a.is_some())
                .unwrap_or(false);
            let node_exists = store
                .get_task_node(prov_id)
                .map(|n| n.is_some())
                .unwrap_or(false);

            if !artifact_exists && !node_exists {
                return Err(ProxyError::Validation(format!(
                    "Invalid provenance_id '{prov_id}': record not found in artifacts or task_nodes"
                )));
            }
        }

        Ok(())
    }

    /// Validates `artifact.query` arguments.
    fn verify_artifact_query(&self, args: &Value) -> Result<(), ProxyError> {
        let obj = args.as_object().ok_or_else(|| {
            ProxyError::Validation("Arguments for artifact.query must be an object".to_string())
        })?;

        if obj
            .get("artifact_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty()
        {
            return Err(ProxyError::Validation("Missing 'artifact_id'".to_string()));
        }
        if obj
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty()
        {
            return Err(ProxyError::Validation("Missing 'query'".to_string()));
        }

        Ok(())
    }

    /// Validates `capability.find` arguments.
    fn verify_capability_find(&self, args: &Value) -> Result<(), ProxyError> {
        let obj = args.as_object().ok_or_else(|| {
            ProxyError::Validation("Arguments for capability.find must be an object".to_string())
        })?;

        let has_desc = obj.get("description").and_then(Value::as_str).is_some();
        let has_query = obj.get("query").and_then(Value::as_str).is_some();

        if !has_desc && !has_query {
            return Err(ProxyError::Validation(
                "Missing 'description' or 'query' for capability.find".to_string(),
            ));
        }

        Ok(())
    }

    /// Validates `memory.recall` arguments.
    fn verify_memory_recall(&self, args: &Value) -> Result<(), ProxyError> {
        let obj = args.as_object().ok_or_else(|| {
            ProxyError::Validation("Arguments for memory.recall must be an object".to_string())
        })?;

        if obj
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty()
        {
            return Err(ProxyError::Validation(
                "Missing 'query' for memory.recall".to_string(),
            ));
        }

        Ok(())
    }
}

impl Default for Verifier {
    fn default() -> Self {
        Self::new()
    }
}

fn json_type_name(val: &Value) -> &'static str {
    match val {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}
