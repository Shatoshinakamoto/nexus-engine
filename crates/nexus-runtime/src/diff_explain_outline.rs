// =============================================================================
// File: crates/nexus-runtime/src/diff_explain_outline.rs
// Purpose: `NTI-53` / `NTI-108` dependency-ordered `checked / reached /
//          assumed / unexplained` symbol outline.
// Security: CWE-20 (Cycle Detection), CWE-400 (Bounded Graph).
// =============================================================================

//! `NTI-53` / `NTI-108` dependency-ordered diff-explain symbol outline.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

/// Maximum symbols in one outline request.
pub const MAX_OUTLINE_SYMBOLS: usize = 512;

/// Verification bucket for a symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolStatus {
    Checked,
    Reached,
    Assumed,
    Unexplained,
}

/// Input symbol node with dependencies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolNode {
    pub symbol: String,
    pub status: SymbolStatus,
    pub depends_on: Vec<String>,
}

/// Ordered outline response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffExplainOutline {
    pub ordered_symbols: Vec<SymbolNode>,
    pub checked_count: usize,
    pub reached_count: usize,
    pub assumed_count: usize,
    pub unexplained_count: usize,
}

/// Builds a deterministic dependency-ordered outline, failing closed on cycles.
pub fn build_diff_explain_outline(symbols: &[SymbolNode]) -> Result<DiffExplainOutline, String> {
    if symbols.len() > MAX_OUTLINE_SYMBOLS {
        return Err(format!("symbol count exceeds {} cap", MAX_OUTLINE_SYMBOLS));
    }

    let mut by_name: BTreeMap<String, &SymbolNode> = BTreeMap::new();
    for s in symbols {
        if s.symbol.is_empty() {
            return Err("symbol name must not be empty".to_string());
        }
        if by_name.insert(s.symbol.clone(), s).is_some() {
            return Err(format!("duplicate symbol: {}", s.symbol));
        }
    }

    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for name in by_name.keys() {
        in_degree.insert(name.clone(), 0);
        dependents.insert(name.clone(), Vec::new());
    }

    for (name, node) in &by_name {
        for dep in &node.depends_on {
            if !by_name.contains_key(dep) {
                return Err(format!("unknown dependency '{dep}' for symbol '{name}'"));
            }
            *in_degree.get_mut(name).expect("key exists") += 1;
            dependents
                .get_mut(dep)
                .expect("key exists")
                .push(name.clone());
        }
    }

    let mut queue: VecDeque<String> = in_degree
        .iter()
        .filter_map(|(k, &deg)| if deg == 0 { Some(k.clone()) } else { None })
        .collect();

    let mut ordered_symbols = Vec::with_capacity(symbols.len());
    let mut checked_count = 0usize;
    let mut reached_count = 0usize;
    let mut assumed_count = 0usize;
    let mut unexplained_count = 0usize;

    while let Some(curr) = queue.pop_front() {
        let node = *by_name.get(&curr).expect("key exists");
        match node.status {
            SymbolStatus::Checked => checked_count += 1,
            SymbolStatus::Reached => reached_count += 1,
            SymbolStatus::Assumed => assumed_count += 1,
            SymbolStatus::Unexplained => unexplained_count += 1,
        }
        ordered_symbols.push(node.clone());

        if let Some(deps) = dependents.get(&curr) {
            for next in deps {
                let deg = in_degree.get_mut(next).expect("key exists");
                *deg -= 1;
                if *deg == 0 {
                    queue.push_back(next.clone());
                }
            }
        }
    }

    if ordered_symbols.len() != symbols.len() {
        return Err("dependency cycle detected in symbol graph".to_string());
    }

    Ok(DiffExplainOutline {
        ordered_symbols,
        checked_count,
        reached_count,
        assumed_count,
        unexplained_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orders_dependencies_and_counts_buckets() {
        let nodes = vec![
            SymbolNode {
                symbol: "b_caller".to_string(),
                status: SymbolStatus::Reached,
                depends_on: vec!["a_leaf".to_string()],
            },
            SymbolNode {
                symbol: "a_leaf".to_string(),
                status: SymbolStatus::Checked,
                depends_on: vec![],
            },
            SymbolNode {
                symbol: "c_extra".to_string(),
                status: SymbolStatus::Unexplained,
                depends_on: vec!["b_caller".to_string()],
            },
        ];
        let out = build_diff_explain_outline(&nodes).expect("valid DAG");
        let names: Vec<&str> = out
            .ordered_symbols
            .iter()
            .map(|s| s.symbol.as_str())
            .collect();
        assert_eq!(names, vec!["a_leaf", "b_caller", "c_extra"]);
        assert_eq!(out.checked_count, 1);
        assert_eq!(out.reached_count, 1);
        assert_eq!(out.unexplained_count, 1);
        assert_eq!(out.assumed_count, 0);
    }

    #[test]
    fn cycle_is_rejected() {
        let nodes = vec![
            SymbolNode {
                symbol: "x".to_string(),
                status: SymbolStatus::Assumed,
                depends_on: vec!["y".to_string()],
            },
            SymbolNode {
                symbol: "y".to_string(),
                status: SymbolStatus::Assumed,
                depends_on: vec!["x".to_string()],
            },
        ];
        assert!(build_diff_explain_outline(&nodes).is_err());
    }
}
