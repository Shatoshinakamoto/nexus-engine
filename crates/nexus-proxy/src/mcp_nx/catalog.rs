// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/catalog.rs
// Purpose: The MCP-NX tool catalog:
//          - `ToolSpec` adapters normalise MCP `tools/list` entries, OpenAI function
//            tools, Ollama tools and native Rust virtual tools into one shape and one
//            nexus-store `ToolCard` (CAP-316).
//          - `ToolRegistry` namespaces every tool as `server:tool`, refuses duplicate
//            ids, and refuses an ambiguous bare name instead of guessing (CAP-303).
//          - Two-phase lazy schema expansion: phase 1 shows ~15-token cards, phase 2
//            expands the full JSON Schema only for a tool the model picked; the
//            `LazyExpansion` record lets the pre-execution gate refuse calls to tools
//            whose schema was never expanded (CAP-283).
//          - `AllowPolicy`: fail-closed server and `server:tool` allow-lists (CAP-286).
//          - `DiscoveryBuffer`: paginated `tools/list` discovery bounded by MAX_PAGES
//            and MAX_TOOLS, committed to the store in one transaction or not at all
//            (CAP-312).
// Inputs:  tool listings from MCP servers and API clients (untrusted).
// Outputs: normalised specs, ToolCards, compact prompt text.
// Security controls:
//   - CWE-20: identifiers checked with `valid_ident`; schemas must be JSON objects
//     under 256 KiB; side-effect levels come from an allow-list.
//   - NIST AC-3 / AC-6: allow-lists deny by default (empty list = nothing allowed).
//   - CWE-400 / CWE-835: page/tool caps and cursor-loop detection in discovery.
//   - Atomicity: nexus-store `upsert_tool_cards` runs one SQLite transaction (cards and
//     FTS rows), so a failed discovery never leaves a partial router index.
// Dependencies: serde_json, nexus-store.
// =============================================================================

use super::{estimate_tokens, valid_ident, McpNxError, Result};
use nexus_store::{NexusStore, ToolCard};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Largest accepted input schema (serialized bytes).
pub const MAX_SCHEMA_BYTES: usize = 256 * 1024;
/// Most discovery pages per server (CWE-400).
pub const MAX_PAGES: usize = 64;
/// Most tools per server.
pub const MAX_TOOLS: usize = 2_048;
/// Most tools in one registry.
pub const MAX_REGISTRY_TOOLS: usize = 8_192;

/// True for a namespaced id `server:tool` whose parts are both valid identifiers.
pub fn valid_tool_id(id: &str) -> bool {
    matches!(id.split_once(':'), Some((s, t)) if valid_ident(s) && valid_ident(t))
}

/// Where a tool definition came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolSource {
    /// MCP `tools/list` entry.
    Mcp,
    /// OpenAI `tools: [{type: "function", function: {...}}]`.
    OpenAi,
    /// Ollama `/api/chat` `tools` entry.
    Ollama,
    /// Built-in Rust virtual tool.
    Native,
}

/// One normalised tool.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolSpec {
    /// Server id (namespace).
    pub server: String,
    /// Tool name inside the server.
    pub name: String,
    /// Description as published (used for pinning).
    pub description: String,
    /// JSON Schema of the input (an object).
    pub input_schema: Value,
    /// `readonly` | `write` | `destructive`.
    pub side_effect: String,
    /// Origin ecosystem.
    pub source: ToolSource,
}

impl ToolSpec {
    /// `server:tool`.
    pub fn id(&self) -> String {
        format!("{}:{}", self.server, self.name)
    }

    pub(crate) fn checked(self) -> Result<Self> {
        if !valid_ident(&self.server) || !valid_ident(&self.name) {
            return Err(McpNxError::Invalid(
                "tool or server name outside [A-Za-z0-9_.-]{1,64}".into(),
            ));
        }
        if !self.input_schema.is_object() {
            return Err(McpNxError::Invalid(
                "input schema must be a JSON object".into(),
            ));
        }
        if self.input_schema.to_string().len() > MAX_SCHEMA_BYTES {
            return Err(McpNxError::Limit("input schema over 256 KiB".into()));
        }
        if self.description.len() > 16 * 1024 {
            return Err(McpNxError::Limit("description over 16 KiB".into()));
        }
        if !["readonly", "write", "destructive"].contains(&self.side_effect.as_str()) {
            return Err(McpNxError::Invalid(
                "side_effect must be readonly|write|destructive".into(),
            ));
        }
        Ok(self)
    }

    /// From an MCP `tools/list` entry `{name, description, inputSchema, annotations}`.
    ///
    /// Side effect comes from MCP annotations: `readOnlyHint: true` -> readonly,
    /// `destructiveHint: true` -> destructive, otherwise write (the MCP default is
    /// "may change state", so the safe reading is write).
    pub fn from_mcp(server: &str, tool: &Value) -> Result<Self> {
        let ann = tool.get("annotations");
        let ro = ann
            .and_then(|a| a.get("readOnlyHint"))
            .and_then(Value::as_bool)
            == Some(true);
        let de = ann
            .and_then(|a| a.get("destructiveHint"))
            .and_then(Value::as_bool)
            == Some(true);
        Self {
            server: server.into(),
            name: str_field(tool, "name")?,
            description: tool
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .into(),
            input_schema: tool
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(|| json!({"type": "object"})),
            // SECURITY: destructive wins over read-only if a server sets both (fail safe).
            side_effect: if de {
                "destructive"
            } else if ro {
                "readonly"
            } else {
                "write"
            }
            .into(),
            source: ToolSource::Mcp,
        }
        .checked()
    }

    /// From an OpenAI function tool `{type: "function", function: {name, description, parameters}}`.
    /// OpenAI tools carry no side-effect hint, so they are `write` unless the caller says otherwise.
    pub fn from_openai(server: &str, tool: &Value, side_effect: &str) -> Result<Self> {
        Self::from_function_shape(server, tool, side_effect, ToolSource::OpenAi)
    }

    /// From an Ollama `tools` entry (same function shape as OpenAI).
    pub fn from_ollama(server: &str, tool: &Value, side_effect: &str) -> Result<Self> {
        Self::from_function_shape(server, tool, side_effect, ToolSource::Ollama)
    }

    fn from_function_shape(
        server: &str,
        tool: &Value,
        side_effect: &str,
        source: ToolSource,
    ) -> Result<Self> {
        if tool.get("type").and_then(Value::as_str) != Some("function") {
            return Err(McpNxError::Invalid("expected type: function".into()));
        }
        let f = tool
            .get("function")
            .ok_or_else(|| McpNxError::Invalid("missing function".into()))?;
        Self {
            server: server.into(),
            name: str_field(f, "name")?,
            description: f
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .into(),
            input_schema: f
                .get("parameters")
                .cloned()
                .unwrap_or_else(|| json!({"type": "object"})),
            side_effect: side_effect.into(),
            source,
        }
        .checked()
    }

    /// A built-in Rust virtual tool (server id `virtual`).
    pub fn native(
        name: &str,
        description: &str,
        input_schema: Value,
        side_effect: &str,
    ) -> Result<Self> {
        Self {
            server: "virtual".into(),
            name: name.into(),
            description: description.into(),
            input_schema,
            side_effect: side_effect.into(),
            source: ToolSource::Native,
        }
        .checked()
    }

    /// Compact signature such as `read_file(path: string, limit?: integer)`.
    pub fn compact_signature(&self) -> String {
        let req: BTreeSet<&str> = self
            .input_schema
            .get("required")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let mut parts = Vec::new();
        if let Some(props) = self
            .input_schema
            .get("properties")
            .and_then(Value::as_object)
        {
            for (k, v) in props {
                let ty = v.get("type").and_then(Value::as_str).unwrap_or("any");
                let opt = if req.contains(k.as_str()) { "" } else { "?" };
                parts.push(format!("{k}{opt}: {ty}"));
            }
        }
        format!("{}({})", self.name, parts.join(", "))
    }

    /// At most 15 words of the description's first sentence.
    pub fn one_line_purpose(&self) -> String {
        let first = self
            .description
            .split(['.', '\n'])
            .next()
            .unwrap_or("")
            .trim();
        first
            .split_whitespace()
            .take(15)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The nexus-store ToolCard for this spec (for routing and storage).
    pub fn to_card(&self) -> ToolCard {
        ToolCard {
            id: self.id(),
            server_name: self.server.clone(),
            tool_name: self.name.clone(),
            capability_tags: format!("{},{}", self.server, self.side_effect),
            one_line_purpose: self.one_line_purpose(),
            compact_signature: self.compact_signature(),
            full_schema_json: json!({"name": self.name, "description": self.description, "inputSchema": self.input_schema})
                .to_string(),
            side_effect_level: self.side_effect.clone(),
            embedding: None,
        }
    }

    /// The phase-1 card line shown to the model.
    pub fn card_line(&self) -> String {
        format!(
            "{} [{}] {} - {}",
            self.id(),
            self.side_effect,
            self.compact_signature(),
            self.one_line_purpose()
        )
    }
}

fn str_field(v: &Value, k: &str) -> Result<String> {
    v.get(k)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| McpNxError::Invalid(format!("missing string field {k}")))
}

/// Namespaced tool registry.
#[derive(Debug, Default, Clone)]
pub struct ToolRegistry {
    tools: BTreeMap<String, ToolSpec>,
    aliases: BTreeMap<String, String>,
}

impl ToolRegistry {
    /// Empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a tool; a second tool with the same `server:tool` id is refused (no silent
    /// overwrite). Returns the id.
    pub fn register(&mut self, spec: ToolSpec) -> Result<String> {
        let id = spec.id();
        if self.tools.contains_key(&id) {
            return Err(McpNxError::Refused(format!(
                "tool id {id} is already registered"
            )));
        }
        if self.tools.len() >= MAX_REGISTRY_TOOLS {
            return Err(McpNxError::Limit("registry size".into()));
        }
        self.tools.insert(id.clone(), spec);
        Ok(id)
    }

    /// Removes every tool of one server (used before a re-discovery).
    pub fn remove_server(&mut self, server: &str) -> usize {
        let before = self.tools.len();
        self.tools.retain(|_, s| s.server != server);
        self.aliases
            .retain(|_, id| id.split(':').next() != Some(server));
        before - self.tools.len()
    }

    /// Maps a bare alias (e.g. `search`) to one namespaced id chosen by the operator.
    pub fn set_alias(&mut self, alias: &str, id: &str) -> Result<()> {
        if !valid_ident(alias) || !self.tools.contains_key(id) {
            return Err(McpNxError::Invalid("alias or target id".into()));
        }
        self.aliases.insert(alias.into(), id.into());
        Ok(())
    }

    /// Resolves `server:tool`, an alias, or a bare name that exactly one server defines.
    ///
    /// # Errors
    /// `Refused` when a bare name is defined by several servers and no alias picks one;
    /// the message lists the candidate ids so the caller can choose.
    pub fn resolve(&self, name: &str) -> Result<&ToolSpec> {
        if name.contains(':') {
            return self
                .tools
                .get(name)
                .ok_or_else(|| McpNxError::NotFound("tool".into()));
        }
        if let Some(id) = self.aliases.get(name) {
            return self
                .tools
                .get(id)
                .ok_or_else(|| McpNxError::NotFound("tool".into()));
        }
        let hits: Vec<&ToolSpec> = self.tools.values().filter(|s| s.name == name).collect();
        match hits.len() {
            0 => Err(McpNxError::NotFound("tool".into())),
            1 => Ok(hits[0]),
            _ => Err(McpNxError::Refused(format!(
                "ambiguous tool name; use one of: {}",
                hits.iter().map(|s| s.id()).collect::<Vec<_>>().join(", ")
            ))),
        }
    }

    /// Tool by exact id.
    pub fn get(&self, id: &str) -> Option<&ToolSpec> {
        self.tools.get(id)
    }

    /// All specs in id order.
    pub fn all(&self) -> impl Iterator<Item = &ToolSpec> {
        self.tools.values()
    }

    /// Number of tools.
    pub fn len(&self) -> usize {
        self.tools.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// Phase 1 of lazy expansion: one compact card line per id (unknown ids skipped).
    pub fn phase1_cards(&self, ids: &[String]) -> String {
        ids.iter()
            .filter_map(|i| self.tools.get(i))
            .map(ToolSpec::card_line)
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// What injecting every full schema would cost (the baseline lazy expansion avoids).
    pub fn all_full_schemas(&self) -> String {
        self.tools
            .values()
            .map(|s| s.to_card().full_schema_json)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Records which full schemas were expanded in the current turn (phase 2).
#[derive(Debug, Default, Clone)]
pub struct LazyExpansion {
    expanded: BTreeSet<String>,
    /// Estimated tokens spent on phase-1 cards plus expanded schemas this turn.
    pub tokens_spent: usize,
}

impl LazyExpansion {
    /// New turn, nothing expanded.
    pub fn new() -> Self {
        Self::default()
    }

    /// Phase 1: returns the compact cards and charges their tokens.
    pub fn show_cards(&mut self, reg: &ToolRegistry, ids: &[String]) -> String {
        let t = reg.phase1_cards(ids);
        self.tokens_spent += estimate_tokens(&t);
        // CAP-1364: router telemetry (cards shown this turn).
        super::telemetry::emit(
            "mcp_nx.router",
            "cards",
            super::telemetry::MetricKind::Progress,
            ids.len() as f64,
            Some(reg.len() as f64),
            false,
        );
        t
    }

    /// Phase 2: returns the full schema JSON of one tool the model selected.
    pub fn expand(&mut self, reg: &ToolRegistry, id: &str) -> Result<String> {
        let spec = reg
            .get(id)
            .ok_or_else(|| McpNxError::NotFound("tool".into()))?;
        let s = spec.to_card().full_schema_json;
        self.tokens_spent += estimate_tokens(&s);
        self.expanded.insert(id.to_string());
        // CAP-1364: lazy-expansion telemetry (schemas expanded this turn).
        super::telemetry::emit(
            "mcp_nx.router",
            "expanded",
            super::telemetry::MetricKind::Coverage,
            self.expanded.len() as f64,
            Some(reg.len() as f64),
            false,
        );
        Ok(s)
    }

    /// True when `id` was expanded this turn.
    pub fn is_expanded(&self, id: &str) -> bool {
        self.expanded.contains(id)
    }
}

/// Fail-closed allow-list (CAP-286).
#[derive(Debug, Default, Clone)]
pub struct AllowPolicy {
    /// Allowed server ids.
    pub servers: BTreeSet<String>,
    /// Allowed `server:tool` ids.
    pub tools: BTreeSet<String>,
}

impl AllowPolicy {
    /// Builds a policy; invalid entries are refused.
    pub fn new(servers: &[&str], tools: &[&str]) -> Result<Self> {
        for s in servers {
            if !valid_ident(s) {
                return Err(McpNxError::Invalid("server id".into()));
            }
        }
        for t in tools {
            if !valid_tool_id(t) {
                return Err(McpNxError::Invalid("tool id must be server:tool".into()));
            }
        }
        Ok(Self {
            servers: servers.iter().map(|s| s.to_string()).collect(),
            tools: tools.iter().map(|s| s.to_string()).collect(),
        })
    }

    /// Allows only when both the server and the exact `server:tool` id are listed.
    ///
    /// # Security
    /// Empty lists allow nothing (deny by default, NIST AC-3); there are no wildcards.
    pub fn check(&self, id: &str) -> Result<()> {
        let (server, _) = id
            .split_once(':')
            .ok_or_else(|| McpNxError::Invalid("tool id".into()))?;
        if !self.servers.contains(server) {
            return Err(McpNxError::Refused(format!(
                "server {server} is not on the allow-list"
            )));
        }
        if !self.tools.contains(id) {
            return Err(McpNxError::Refused(format!(
                "tool {id} is not on the allow-list"
            )));
        }
        Ok(())
    }
}

/// Paginated discovery buffer for one server (CAP-312).
#[derive(Debug)]
pub struct DiscoveryBuffer {
    server: String,
    specs: Vec<ToolSpec>,
    names: BTreeSet<String>,
    cursors: BTreeSet<String>,
    pages: usize,
    done: bool,
    poisoned: Option<String>,
}

impl DiscoveryBuffer {
    /// Starts discovery for `server`.
    pub fn new(server: &str) -> Result<Self> {
        if !valid_ident(server) {
            return Err(McpNxError::Invalid("server id".into()));
        }
        Ok(Self {
            server: server.into(),
            specs: Vec::new(),
            names: BTreeSet::new(),
            cursors: BTreeSet::new(),
            pages: 0,
            done: false,
            poisoned: None,
        })
    }

    /// Adds one `tools/list` result page `{tools: [...], nextCursor?: "..."}`.
    /// Returns the next cursor to request, or `None` when discovery is complete.
    ///
    /// Any error poisons the buffer: [`commit`](Self::commit) will then refuse.
    pub fn add_page(&mut self, page: &Value) -> Result<Option<String>> {
        let r = self.add_page_inner(page);
        if let Err(e) = &r {
            self.poisoned = Some(e.to_string());
        }
        r
    }

    fn add_page_inner(&mut self, page: &Value) -> Result<Option<String>> {
        if self.poisoned.is_some() || self.done {
            return Err(McpNxError::Refused(
                "discovery already finished or failed".into(),
            ));
        }
        self.pages += 1;
        if self.pages > MAX_PAGES {
            return Err(McpNxError::Limit("too many discovery pages".into()));
        }
        let tools = page
            .get("tools")
            .and_then(Value::as_array)
            .ok_or_else(|| McpNxError::Invalid("page without tools".into()))?;
        for t in tools {
            let spec = ToolSpec::from_mcp(&self.server, t)?;
            if !self.names.insert(spec.name.clone()) {
                return Err(McpNxError::Invalid(
                    "duplicate tool name across pages".into(),
                ));
            }
            if self.specs.len() >= MAX_TOOLS {
                return Err(McpNxError::Limit("too many tools".into()));
            }
            self.specs.push(spec);
        }
        match page.get("nextCursor") {
            None | Some(Value::Null) => {
                self.done = true;
                Ok(None)
            }
            Some(Value::String(c)) if !c.is_empty() && c.len() <= 1024 => {
                // SECURITY: a cursor seen before means a loop (CWE-835).
                if !self.cursors.insert(c.clone()) {
                    return Err(McpNxError::Invalid("discovery cursor repeated".into()));
                }
                Ok(Some(c.clone()))
            }
            _ => Err(McpNxError::Invalid("bad nextCursor".into())),
        }
    }

    /// Commits every buffered tool in one store transaction; nothing is written unless
    /// all pages arrived and validated.
    pub fn commit(self, store: &NexusStore) -> Result<Vec<ToolSpec>> {
        if let Some(p) = self.poisoned {
            return Err(McpNxError::Refused(format!(
                "discovery failed earlier: {p}"
            )));
        }
        if !self.done {
            return Err(McpNxError::Refused("discovery has more pages".into()));
        }
        let cards: Vec<ToolCard> = self.specs.iter().map(ToolSpec::to_card).collect();
        store
            .upsert_tool_cards(&cards)
            .map_err(|_| McpNxError::Io("tool card commit failed; nothing was written".into()))?;
        Ok(self.specs)
    }
}
