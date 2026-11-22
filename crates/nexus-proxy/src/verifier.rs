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
        self.verify_tool_call_for_session(
            None,
            tool_name,
            args,
            side_effect_level,
            approved,
            allow_write,
            allow_destructive,
            store,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_tool_call_for_session(
        &self,
        session_id: Option<&str>,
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
            self.verify_task_update_for_session(session_id, args, store)?;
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

    /// Validates arguments against an MCP tool's JSON Schema string (`D2`, `CWE-20`, `CWE-400`).
    ///
    /// Supports recursive object/array validation, `required`, `type` (including type arrays),
    /// `additionalProperties`, `enum`, `const`, numeric bounds (`minimum`, `maximum`,
    /// `exclusiveMinimum`, `exclusiveMaximum`), string length bounds (`minLength`, `maxLength`),
    /// and array bounds (`items`, `minItems`, `maxItems`) up to [`MAX_SCHEMA_VALIDATION_DEPTH`].
    pub fn validate_args_against_schema(
        &self,
        args: &Value,
        schema_json: &str,
    ) -> Result<(), ProxyError> {
        const MAX_SCHEMA_VALIDATION_DEPTH: usize = 16;

        let schema: Value = serde_json::from_str(schema_json)
            .map_err(|e| ProxyError::Validation(format!("Invalid tool card JSON Schema: {e}")))?;

        // Extract inputSchema or root schema object
        let root = if let Some(input_schema) = schema.get("inputSchema") {
            input_schema
        } else {
            &schema
        };

        // Tool invocation arguments at root must always be a JSON object when properties/required
        // are defined or when root type is not explicitly declared otherwise.
        if !args.is_object()
            && (root.get("type").and_then(Value::as_str) == Some("object")
                || root.get("properties").is_some()
                || root.get("required").is_some())
        {
            return Err(ProxyError::Validation(
                "Tool arguments must be a JSON object".to_string(),
            ));
        }

        fn value_matches_type(val: &Value, expected_type: &str) -> Result<bool, ProxyError> {
            match expected_type {
                "string" => Ok(val.is_string()),
                "number" => Ok(val.is_number()),
                "integer" => Ok(val.is_i64() || val.is_u64()),
                "boolean" => Ok(val.is_boolean()),
                "array" => Ok(val.is_array()),
                "object" => Ok(val.is_object()),
                "null" => Ok(val.is_null()),
                other => Err(ProxyError::Validation(format!(
                    "Unsupported JSON Schema type '{other}'"
                ))),
            }
        }

        fn validate_node(
            val: &Value,
            spec: &Value,
            root: &Value,
            path: &str,
            depth: usize,
        ) -> Result<(), ProxyError> {
            if depth > MAX_SCHEMA_VALIDATION_DEPTH {
                return Err(ProxyError::Validation(format!(
                    "JSON Schema validation recursion limit ({MAX_SCHEMA_VALIDATION_DEPTH}) exceeded at '{path}'"
                )));
            }
            if let Some(b) = spec.as_bool() {
                return if b {
                    Ok(())
                } else {
                    Err(ProxyError::Validation(format!(
                        "Argument '{path}' rejected by boolean schema false"
                    )))
                };
            }
            let Some(spec_obj) = spec.as_object() else {
                return Ok(());
            };

            // Resolve strictly local `#/...` JSON Pointers safely while rejecting external/remote $ref (CWE-918 / D2),
            // and continue enforcing sibling keywords per Draft 2019-09 / 2020-12.
            if let Some(ref_val) = spec_obj.get("$ref") {
                if let Some(ptr) = ref_val.as_str().and_then(|s| s.strip_prefix('#')) {
                    let target = if ptr.is_empty() {
                        Some(root)
                    } else if ptr.starts_with('/') {
                        root.pointer(ptr)
                    } else {
                        None
                    };
                    if let Some(resolved) = target {
                        validate_node(val, resolved, root, path, depth + 1)?;
                    } else {
                        return Err(ProxyError::Validation(format!(
                            "Unresolved local JSON Schema $ref ({ref_val}) at '{path}'"
                        )));
                    }
                } else {
                    return Err(ProxyError::Validation(format!(
                        "Unsupported JSON Schema $ref ({ref_val}) at '{path}'"
                    )));
                }
            }

            // Combinators: `allOf`, `anyOf`, `oneOf`, `not`
            if let Some(all_arr) = spec_obj.get("allOf").and_then(Value::as_array) {
                for sub in all_arr {
                    validate_node(val, sub, root, path, depth + 1)?;
                }
            }
            if let Some(any_arr) = spec_obj.get("anyOf").and_then(Value::as_array) {
                let matched = any_arr
                    .iter()
                    .any(|sub| validate_node(val, sub, root, path, depth + 1).is_ok());
                if !matched {
                    return Err(ProxyError::Validation(format!(
                        "Argument '{path}' failed to match any schema in anyOf"
                    )));
                }
            }
            if let Some(one_arr) = spec_obj.get("oneOf").and_then(Value::as_array) {
                let mut matches = 0usize;
                for sub in one_arr {
                    if validate_node(val, sub, root, path, depth + 1).is_ok() {
                        matches += 1;
                    }
                }
                if matches != 1 {
                    return Err(ProxyError::Validation(format!(
                        "Argument '{path}' matched {matches} schemas in oneOf (expected exactly 1)"
                    )));
                }
            }
            if let Some(not_spec) = spec_obj.get("not") {
                if validate_node(val, not_spec, root, path, depth + 1).is_ok() {
                    return Err(ProxyError::Validation(format!(
                        "Argument '{path}' matched forbidden 'not' subschema"
                    )));
                }
            }

            // 1. Check `type` (single string or union array of strings)
            if let Some(type_val) = spec_obj.get("type") {
                if let Some(expected_type) = type_val.as_str() {
                    if !value_matches_type(val, expected_type)? {
                        return Err(ProxyError::Validation(format!(
                            "Argument '{path}' type mismatch: expected '{expected_type}', got {}",
                            json_type_name(val)
                        )));
                    }
                } else if let Some(type_arr) = type_val.as_array() {
                    let mut any_match = false;
                    for t in type_arr {
                        let Some(ts) = t.as_str() else {
                            return Err(ProxyError::Validation(format!(
                                "Invalid type union entry at '{path}'"
                            )));
                        };
                        if value_matches_type(val, ts)? {
                            any_match = true;
                            break;
                        }
                    }
                    if !any_match {
                        return Err(ProxyError::Validation(format!(
                            "Argument '{path}' type mismatch: got {}",
                            json_type_name(val)
                        )));
                    }
                }
            }

            // 2. Check `const` and `enum`
            if let Some(const_val) = spec_obj.get("const") {
                if val != const_val {
                    return Err(ProxyError::Validation(format!(
                        "Argument '{path}' must equal const {const_val}"
                    )));
                }
            }
            if let Some(enum_arr) = spec_obj.get("enum").and_then(Value::as_array) {
                if !enum_arr.contains(val) {
                    return Err(ProxyError::Validation(format!(
                        "Argument '{path}' value is not in allowed enum list"
                    )));
                }
            }

            // 3. String constraints (`minLength`, `maxLength`, `pattern`)
            if let Some(s) = val.as_str() {
                let char_len = s.chars().count();
                if let Some(min_len) = spec_obj.get("minLength").and_then(Value::as_u64) {
                    if (char_len as u64) < min_len {
                        return Err(ProxyError::Validation(format!(
                            "Argument '{path}' length {char_len} is less than minLength {min_len}"
                        )));
                    }
                }
                if let Some(max_len) = spec_obj.get("maxLength").and_then(Value::as_u64) {
                    if (char_len as u64) > max_len {
                        return Err(ProxyError::Validation(format!(
                            "Argument '{path}' length {char_len} exceeds maxLength {max_len}"
                        )));
                    }
                }
                if let Some(pattern) = spec_obj.get("pattern").and_then(Value::as_str) {
                    if pattern.len() > 256 {
                        return Err(ProxyError::Validation(format!(
                            "Schema regex pattern at '{path}' exceeds 256-byte safety cap"
                        )));
                    }
                    let re = regex::RegexBuilder::new(pattern)
                        .size_limit(64 * 1024)
                        .dfa_size_limit(64 * 1024)
                        .build()
                        .map_err(|e| {
                            ProxyError::Validation(format!(
                                "Invalid JSON Schema pattern at '{path}': {e}"
                            ))
                        })?;
                    if !re.is_match(s) {
                        return Err(ProxyError::Validation(format!(
                            "Argument '{path}' failed pattern '{pattern}'"
                        )));
                    }
                }
            }

            // 4. Numeric constraints (`minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `multipleOf`)
            if let Some(num) = val.as_f64() {
                if let Some(min_v) = spec_obj.get("minimum").and_then(Value::as_f64) {
                    if num < min_v {
                        return Err(ProxyError::Validation(format!(
                            "Argument '{path}' value {num} is less than minimum {min_v}"
                        )));
                    }
                }
                if let Some(max_v) = spec_obj.get("maximum").and_then(Value::as_f64) {
                    if num > max_v {
                        return Err(ProxyError::Validation(format!(
                            "Argument '{path}' value {num} exceeds maximum {max_v}"
                        )));
                    }
                }
                if let Some(ex_min) = spec_obj.get("exclusiveMinimum").and_then(Value::as_f64) {
                    if num <= ex_min {
                        return Err(ProxyError::Validation(format!(
                            "Argument '{path}' value {num} must be > exclusiveMinimum {ex_min}"
                        )));
                    }
                }
                if let Some(ex_max) = spec_obj.get("exclusiveMaximum").and_then(Value::as_f64) {
                    if num >= ex_max {
                        return Err(ProxyError::Validation(format!(
                            "Argument '{path}' value {num} must be < exclusiveMaximum {ex_max}"
                        )));
                    }
                }
                if let Some(div) = spec_obj
                    .get("multipleOf")
                    .and_then(Value::as_f64)
                    .filter(|d| *d > 0.0 && d.is_finite())
                {
                    let ratio = num / div;
                    let residual = (ratio - ratio.round()).abs();
                    if residual > 1e-9 * ratio.abs().max(1.0) {
                        return Err(ProxyError::Validation(format!(
                            "Argument '{path}' value {num} is not a multipleOf {div}"
                        )));
                    }
                }
            }

            // 5. Array constraints (`minItems`, `maxItems`, `uniqueItems`, `items`)
            if let Some(arr) = val.as_array() {
                if let Some(min_items) = spec_obj.get("minItems").and_then(Value::as_u64) {
                    if (arr.len() as u64) < min_items {
                        return Err(ProxyError::Validation(format!(
                            "Argument '{path}' has {} items, minimum is {min_items}",
                            arr.len()
                        )));
                    }
                }
                if let Some(max_items) = spec_obj.get("maxItems").and_then(Value::as_u64) {
                    if (arr.len() as u64) > max_items {
                        return Err(ProxyError::Validation(format!(
                            "Argument '{path}' has {} items, maximum is {max_items}",
                            arr.len()
                        )));
                    }
                }
                if spec_obj.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
                    for i in 0..arr.len() {
                        for j in (i + 1)..arr.len() {
                            if arr[i] == arr[j] {
                                return Err(ProxyError::Validation(format!(
                                    "Argument '{path}' violates uniqueItems constraint at index {j}"
                                )));
                            }
                        }
                    }
                }
                if let Some(items_spec) = spec_obj.get("items") {
                    for (idx, item) in arr.iter().enumerate() {
                        let item_path = format!("{path}[{idx}]");
                        validate_node(item, items_spec, root, &item_path, depth + 1)?;
                    }
                }
            }

            // 6. Object constraints (`required`, `minProperties`, `maxProperties`, `properties`, `patternProperties`, `additionalProperties`)
            if let Some(obj) = val.as_object() {
                if let Some(min_props) = spec_obj.get("minProperties").and_then(Value::as_u64) {
                    if (obj.len() as u64) < min_props {
                        return Err(ProxyError::Validation(format!(
                            "Argument '{path}' has {} properties, minimum is {min_props}",
                            obj.len()
                        )));
                    }
                }
                if let Some(max_props) = spec_obj.get("maxProperties").and_then(Value::as_u64) {
                    if (obj.len() as u64) > max_props {
                        return Err(ProxyError::Validation(format!(
                            "Argument '{path}' has {} properties, maximum is {max_props}",
                            obj.len()
                        )));
                    }
                }
                if let Some(required) = spec_obj.get("required").and_then(Value::as_array) {
                    for req in required {
                        if let Some(req_field) = req.as_str() {
                            if !obj.contains_key(req_field) || obj[req_field].is_null() {
                                return Err(ProxyError::Validation(format!(
                                    "Missing required argument: '{req_field}'"
                                )));
                            }
                        }
                    }
                }

                let props = spec_obj.get("properties").and_then(Value::as_object);
                let pattern_props = spec_obj.get("patternProperties").and_then(Value::as_object);
                let additional_spec = spec_obj.get("additionalProperties");

                for (prop_name, prop_val) in obj {
                    let child_path = if path == "$" {
                        prop_name.clone()
                    } else {
                        format!("{path}.{prop_name}")
                    };
                    let mut matched_known = false;
                    if let Some(expected_spec) = props.and_then(|p| p.get(prop_name)) {
                        matched_known = true;
                        validate_node(prop_val, expected_spec, root, &child_path, depth + 1)?;
                    }
                    if let Some(pat_map) = pattern_props {
                        for (pat_str, pat_spec) in pat_map {
                            if pat_str.len() <= 256 {
                                if let Ok(re) = regex::RegexBuilder::new(pat_str)
                                    .size_limit(32 * 1024)
                                    .build()
                                {
                                    if re.is_match(prop_name) {
                                        matched_known = true;
                                        validate_node(
                                            prop_val,
                                            pat_spec,
                                            root,
                                            &child_path,
                                            depth + 1,
                                        )?;
                                    }
                                }
                            }
                        }
                    }
                    if !matched_known {
                        if let Some(add_spec) = additional_spec {
                            validate_node(prop_val, add_spec, root, &child_path, depth + 1)?;
                        }
                    }
                }
            }

            Ok(())
        }

        validate_node(args, root, root, "$", 0)
    }

    /// Validates `task.update` arguments and provenance existence in SQLite.
    pub fn verify_task_update_for_session(
        &self,
        caller_session_id: Option<&str>,
        args: &Value,
        store: &NexusStore,
    ) -> Result<(), ProxyError> {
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

        let effective_session = caller_session_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                obj.get("session_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });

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

            // Check that provenance_id refers to an existing artifact, session-owned task node, or session-scoped memory
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);

            let artifact_exists = store.artifact_exists(prov_id, now_ms).unwrap_or(false);
            let node_valid = match store.get_task_node(prov_id).unwrap_or(None) {
                Some(node) => match effective_session {
                    Some(sid) => node.session_id == sid,
                    None => true,
                },
                None => false,
            };
            let mem_valid = store
                .get_memory(prov_id, effective_session)
                .map(|m| m.is_some())
                .unwrap_or(false);

            if !artifact_exists && !node_valid && !mem_valid {
                return Err(ProxyError::Validation(format!(
                    "Invalid provenance_id '{prov_id}': record not found in active artifacts or session scope"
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

#[cfg(test)]
mod schema_upgrade_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn enforces_pattern_boolean_schema_combinators_and_collection_bounds() {
        let verifier = Verifier::new();
        let schema = json!({
            "$defs": {
                "tag": { "type": "string", "minLength": 2 }
            },
            "type": "object",
            "required": ["code", "step", "tags", "choice"],
            "minProperties": 4,
            "maxProperties": 5,
            "additionalProperties": false,
            "properties": {
                "code": {
                    "$ref": "#/$defs/tag",
                    "pattern": "^[A-Z]{2}-[0-9]{2}$"
                },
                "step": {
                    "type": "integer",
                    "multipleOf": 5
                },
                "tags": {
                    "type": "array",
                    "uniqueItems": true,
                    "items": { "type": "string", "not": { "const": "banned" } }
                },
                "choice": {
                    "oneOf": [
                        { "type": "string", "minLength": 3 },
                        { "type": "integer", "minimum": 10 }
                    ]
                },
                "mode": {
                    "anyOf": [
                        { "const": "fast" },
                        { "const": "safe" }
                    ]
                }
            }
        })
        .to_string();

        assert!(verifier
            .validate_args_against_schema(
                &json!({
                    "code": "NX-42",
                    "step": 15,
                    "tags": ["a", "b"],
                    "choice": "ok!",
                    "mode": "safe"
                }),
                &schema
            )
            .is_ok());

        // Pattern sibling next to $ref fails
        assert!(verifier
            .validate_args_against_schema(
                &json!({ "code": "bad", "step": 15, "tags": ["a"], "choice": 12 }),
                &schema
            )
            .is_err());

        // Non-multipleOf fails
        assert!(verifier
            .validate_args_against_schema(
                &json!({ "code": "NX-42", "step": 14, "tags": ["a"], "choice": 12 }),
                &schema
            )
            .is_err());

        // Duplicate array element fails uniqueItems
        assert!(verifier
            .validate_args_against_schema(
                &json!({ "code": "NX-42", "step": 10, "tags": ["x", "x"], "choice": 12 }),
                &schema
            )
            .is_err());

        // `not` schema rejects "banned"
        assert!(verifier
            .validate_args_against_schema(
                &json!({ "code": "NX-42", "step": 10, "tags": ["banned"], "choice": 12 }),
                &schema
            )
            .is_err());

        // `additionalProperties: false` fails closed via boolean schema false
        assert!(verifier
            .validate_args_against_schema(
                &json!({
                    "code": "NX-42",
                    "step": 10,
                    "tags": ["a"],
                    "choice": 12,
                    "mode": "fast",
                    "extra": 1
                }),
                &schema
            )
            .is_err());
    }
}

#[cfg(test)]
mod provenance_tests {
    use super::*;
    use nexus_store::{EpisodicMemory, NexusStore, TaskNode};
    use serde_json::json;

    #[test]
    fn test_verify_task_update_enforces_session_provenance_and_allows_memory() {
        let store = NexusStore::open_in_memory().expect("in-memory store");
        store
            .upsert_task_node(&TaskNode {
                id: "node-other".to_string(),
                session_id: "sess-other".to_string(),
                node_type: "Observation".to_string(),
                status: "active".to_string(),
                summary: "Other session observation".to_string(),
                provenance_id: None,
            })
            .expect("insert task node");
        store
            .insert_memory(&EpisodicMemory {
                id: "mem-own".to_string(),
                session_id: "sess-own".to_string(),
                entry_type: "observation".to_string(),
                content: "Owned verified observation".to_string(),
                source_artifact_id: None,
                confidence: 0.95,
                embedding: None,
                created_at: 1_700_000_000_000,
            })
            .expect("insert episodic memory");

        let verifier = Verifier::new();
        // Cross-session task node provenance must be rejected
        assert!(verifier
            .verify_task_update_for_session(
                Some("sess-own"),
                &json!({
                    "subgoal_id": "sg-1",
                    "status": "completed",
                    "provenance_id": "node-other"
                }),
                &store
            )
            .is_err());

        // Same-session episodic memory provenance must succeed
        assert!(verifier
            .verify_task_update_for_session(
                Some("sess-own"),
                &json!({
                    "subgoal_id": "sg-1",
                    "status": "completed",
                    "provenance_id": "mem-own"
                }),
                &store
            )
            .is_ok());
    }
}
