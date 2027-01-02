// =============================================================================
// File: crates/nexus-runtime/src/native_mcp_schema_loader.rs
// Purpose: NMCP-02 (U37) — token-budgeted deferred `mcp.search_tools` schema
//          loader that keeps turn-0 prompt overhead under `TURN0_TOKEN_BUDGET`
//          (500 tokens vs. 15K-50K eager schema injection) and only surfaces
//          user-enabled tools (`CCR-2`).
// Inputs/Outputs: Registered tool entries + untrusted search query -> compact
//                 turn-0 index summary or bounded Vec of up to 5 matching tool
//                 schemas with exact estimated `tokens_saved`.
// Trust Boundaries: Untrusted model search queries and potentially huge schema
//                   payloads from 54+ MCP reference packs.
// Security Controls:
//   - CCR-2 / OWASP LLM06: disabled tools are never returned by search or index.
//   - CWE-400: query capped at `MAX_SEARCH_QUERY_CHARS` (200), result count
//     capped at `MAX_SEARCH_RESULTS` (5), turn-0 index strictly capped under
//     `TURN0_TOKEN_BUDGET` (500 estimated tokens).
//   - NIST SP 800-53 CM-7, SI-10: deterministic tie-breaking by tool_id.
// Dependencies: `serde`, `thiserror`, `crate::native_mcp_registry` constants
//               (zero new crates).
// =============================================================================

//! Deferred anti-token-bloat schema loader (`NMCP-02`, `U37`).

use crate::native_mcp_registry::{MAX_SEARCH_QUERY_CHARS, MAX_SEARCH_RESULTS, TURN0_TOKEN_BUDGET};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// One MCP tool descriptor stored inside the deferred loader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredToolEntry {
    pub tool_id: String,
    pub category: String,
    pub summary: String,
    pub full_schema_json: String,
    pub enabled: bool,
}

/// Compact turn-0 index guaranteed to stay under `TURN0_TOKEN_BUDGET`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Turn0Index {
    pub text: String,
    pub estimated_tokens: usize,
    pub eager_tokens_avoided: usize,
    pub enabled_tool_count: usize,
    pub truncated: bool,
}

/// Result returned from `DeferredSchemaLoader::search_tools`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredSearchResult {
    pub tools: Vec<DeferredToolEntry>,
    pub loaded_tokens: usize,
    pub eager_tokens: usize,
    pub tokens_saved: usize,
}

/// Errors returned fail-closed by `DeferredSchemaLoader`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SchemaLoaderError {
    #[error("query exceeds {MAX_SEARCH_QUERY_CHARS} chars (CWE-400)")]
    QueryTooLong,
    #[error("requested max_results must be in 1..={MAX_SEARCH_RESULTS}")]
    InvalidLimit,
}

/// Conservative UTF-8 byte-based token estimate (`ceil(bytes / 4)`).
pub fn estimate_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}

/// In-memory deferred MCP tool index enforcing `CCR-2` and `TURN0_TOKEN_BUDGET`.
#[derive(Debug, Default, Clone)]
pub struct DeferredSchemaLoader {
    entries: Vec<DeferredToolEntry>,
}

impl DeferredSchemaLoader {
    pub fn new(entries: Vec<DeferredToolEntry>) -> Self {
        Self { entries }
    }

    /// Total estimated tokens if every enabled tool's full schema were loaded eagerly.
    pub fn eager_enabled_tokens(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.enabled)
            .map(|e| estimate_tokens(&e.full_schema_json))
            .sum()
    }

    /// Builds a compact turn-0 index of enabled categories/counts strictly under
    /// `TURN0_TOKEN_BUDGET` (500 tokens). Falls back to top categories if needed.
    pub fn build_turn0_index(&self) -> Turn0Index {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut enabled_tool_count = 0usize;
        for e in &self.entries {
            if e.enabled {
                *counts.entry(e.category.as_str()).or_insert(0) += 1;
                enabled_tool_count += 1;
            }
        }
        let header = "MCP tools (call mcp.search_tools to load schemas): ";
        let max_bytes = TURN0_TOKEN_BUDGET * 4;
        let mut text = String::from(header);
        let mut truncated = false;
        for (i, (cat, n)) in counts.iter().enumerate() {
            let piece = if i == 0 {
                format!("{cat}:{n}")
            } else {
                format!(", {cat}:{n}")
            };
            if text.len() + piece.len() + 12 > max_bytes {
                text.push_str(", ...");
                truncated = true;
                break;
            }
            text.push_str(&piece);
        }
        let estimated_tokens = estimate_tokens(&text);
        let eager_tokens_avoided = self.eager_enabled_tokens().saturating_sub(estimated_tokens);
        Turn0Index {
            text,
            estimated_tokens,
            eager_tokens_avoided,
            enabled_tool_count,
            truncated,
        }
    }

    /// Searches enabled tools deterministically and returns at most `max_results`
    /// (`1..=MAX_SEARCH_RESULTS`) full schemas.
    pub fn search_tools(
        &self,
        query: &str,
        max_results: usize,
    ) -> Result<DeferredSearchResult, SchemaLoaderError> {
        if query.chars().count() > MAX_SEARCH_QUERY_CHARS {
            return Err(SchemaLoaderError::QueryTooLong);
        }
        if max_results == 0 || max_results > MAX_SEARCH_RESULTS {
            return Err(SchemaLoaderError::InvalidLimit);
        }
        let terms: Vec<String> = query
            .to_ascii_lowercase()
            .split_whitespace()
            .map(str::to_string)
            .collect();

        // SECURITY: filter strictly to enabled tools before scoring (CCR-2, OWASP LLM06).
        let mut scored: Vec<(usize, &DeferredToolEntry)> = self
            .entries
            .iter()
            .filter(|e| e.enabled)
            .filter_map(|e| {
                let hay_id = e.tool_id.to_ascii_lowercase();
                let hay_cat = e.category.to_ascii_lowercase();
                let hay_sum = e.summary.to_ascii_lowercase();
                let score = if terms.is_empty() {
                    1
                } else {
                    terms
                        .iter()
                        .map(|t| {
                            let mut s = 0usize;
                            if hay_id.contains(t) {
                                s += 4;
                            }
                            if hay_cat.contains(t) {
                                s += 2;
                            }
                            if hay_sum.contains(t) {
                                s += 1;
                            }
                            s
                        })
                        .sum()
                };
                (score > 0).then_some((score, e))
            })
            .collect();

        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.tool_id.cmp(&b.1.tool_id)));
        let tools: Vec<DeferredToolEntry> = scored
            .into_iter()
            .take(max_results)
            .map(|(_, e)| e.clone())
            .collect();
        let loaded_tokens: usize = tools
            .iter()
            .map(|t| estimate_tokens(&t.full_schema_json))
            .sum();
        let eager_tokens = self.eager_enabled_tokens();
        let tokens_saved = eager_tokens.saturating_sub(loaded_tokens);
        Ok(DeferredSearchResult {
            tools,
            loaded_tokens,
            eager_tokens,
            tokens_saved,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_loader() -> DeferredSchemaLoader {
        let big_schema =
            "{\"type\":\"object\",\"properties\":{\"x\":{\"type\":\"string\",\"description\":\""
                .to_string()
                + &"detail ".repeat(180)
                + "\"}}}";
        let mut entries = Vec::new();
        for i in 0..60 {
            entries.push(DeferredToolEntry {
                tool_id: format!("tool_{i:02}"),
                category: format!("cat_{}", i % 10),
                summary: if i == 7 {
                    "blender headless glb export".into()
                } else {
                    "generic utility tool".into()
                },
                full_schema_json: big_schema.clone(),
                enabled: i != 0,
            });
        }
        DeferredSchemaLoader::new(entries)
    }

    #[test]
    fn turn0_index_stays_under_budget_and_skips_disabled() {
        let loader = sample_loader();
        let idx = loader.build_turn0_index();
        assert_eq!(idx.enabled_tool_count, 59);
        assert!(idx.estimated_tokens <= TURN0_TOKEN_BUDGET);
        assert!(idx.eager_tokens_avoided > 15_000);
        let res = loader.search_tools("tool_00", 5).expect("search ok");
        assert!(res.tools.is_empty(), "disabled tool must never be returned");
    }

    #[test]
    fn search_ranks_deterministically_and_enforces_caps() {
        let loader = sample_loader();
        let res = loader.search_tools("blender export", 3).expect("search ok");
        assert_eq!(res.tools.len(), 1);
        assert_eq!(res.tools[0].tool_id, "tool_07");
        assert!(res.tokens_saved > res.loaded_tokens);

        let too_long = "a".repeat(MAX_SEARCH_QUERY_CHARS + 1);
        assert_eq!(
            loader.search_tools(&too_long, 1),
            Err(SchemaLoaderError::QueryTooLong)
        );
        assert_eq!(
            loader.search_tools("cat", MAX_SEARCH_RESULTS + 1),
            Err(SchemaLoaderError::InvalidLimit)
        );
        assert_eq!(
            loader.search_tools("cat", 0),
            Err(SchemaLoaderError::InvalidLimit)
        );
    }
}
