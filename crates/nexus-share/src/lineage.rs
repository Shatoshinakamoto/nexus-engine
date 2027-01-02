// =============================================================================
// File: crates/nexus-share/src/lineage.rs
// Purpose: the model family and lineage graph (plan row CSH-6): family -> base model -> variants (fine-tunes,
//          merges) -> artefacts (other formats, quants), each node a SHA-256 digest, each edge saying who asserted
//          it. The fit grades (CSH-7) use it to tell "same weights in another quant" apart from "a different
//          fine-tune with the same shapes", and search uses it for "other quants of this model".
// Inputs / trust boundaries: edges from NEXUS's own conversions (trusted, made on this machine), GGUF / HF model
//          card metadata and other publishers (UNTRUSTED claims). Outputs: queries over the graph; JSON save/load.
// Security controls:
//   - Honest provenance (OWASP LLM09): every edge carries `source`; callers can require trusted sources, and the
//     fit grade never relies on an edge alone (shapes must also match).
//   - CWE-400 / CWE-674: at most 100,000 nodes and 400,000 edges; traversals are iterative with a visited set, so
//     cycles in hostile data cannot loop or overflow the stack.
//   - CWE-20: digests must be 64 lowercase hex; names and families are bounded plain text.
// Dependencies: serde/serde_json.
// =============================================================================

//! Model lineage graph: digests, relations, family lookups.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

/// Most nodes kept.
pub const MAX_NODES: usize = 100_000;
/// Most edges kept.
pub const MAX_EDGES: usize = 400_000;

/// How a child model relates to its parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Relation {
    /// Same weights, quantised (e.g. Q4_K_M GGUF of the base).
    QuantizedFrom,
    /// Same weights, other container (safetensors -> GGUF F16, -> .nxm).
    ConvertedFrom,
    /// Trained further from the parent (fine-tune, instruct tune).
    FinetunedFrom,
    /// Weights mixed from several parents.
    MergedFrom,
}

impl Relation {
    /// True when the two ends hold the same weights (up to quantisation).
    pub fn same_weights(self) -> bool {
        matches!(self, Relation::QuantizedFrom | Relation::ConvertedFrom)
    }
}

/// Who said an edge is true.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case", tag = "type", content = "id")]
pub enum Source {
    /// This NEXUS made the child from the parent itself (strongest).
    NexusConversion,
    /// Read from GGUF `general.base_model.*` keys.
    GgufMetadata,
    /// Read from a Hugging Face model card (`base_model`, `base_model_relation`).
    ModelCard,
    /// Claimed by a publisher (Ed25519 key hex).
    Publisher(String),
}

/// A model in the graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Node {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
}

/// `child --relation--> parent`, asserted by `source`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    pub child: String,
    pub parent: String,
    pub relation: Relation,
    pub source: Source,
}

/// The lineage graph.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lineage {
    pub nodes: BTreeMap<String, Node>,
    pub edges: BTreeSet<Edge>,
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn small_text(s: &Option<String>, max: usize) -> bool {
    s.as_deref()
        .is_none_or(|t| !t.is_empty() && t.len() <= max && !t.chars().any(|c| c.is_control()))
}

impl Lineage {
    /// Adds or updates a node.
    ///
    /// # Errors
    /// `bad_digest`, `bad_node`, `graph_full`.
    pub fn add_node(&mut self, sha256: &str, node: Node) -> Result<(), String> {
        if !hex64(sha256) {
            return Err("bad_digest".into());
        }
        if !small_text(&node.name, 200)
            || !small_text(&node.family, 64)
            || !small_text(&node.architecture, 64)
        {
            return Err("bad_node".into());
        }
        if !self.nodes.contains_key(sha256) && self.nodes.len() >= MAX_NODES {
            return Err("graph_full".into());
        }
        let e = self.nodes.entry(sha256.to_string()).or_default();
        // Fill gaps only; a later claim never overwrites an earlier value.
        if e.name.is_none() {
            e.name = node.name;
        }
        if e.family.is_none() {
            e.family = node.family;
        }
        if e.architecture.is_none() {
            e.architecture = node.architecture;
        }
        Ok(())
    }

    /// Adds an edge (both ends become nodes if needed).
    ///
    /// # Errors
    /// `bad_digest`, `self_edge`, `graph_full`, `bad_source`.
    pub fn add_edge(&mut self, edge: Edge) -> Result<(), String> {
        if !hex64(&edge.child) || !hex64(&edge.parent) {
            return Err("bad_digest".into());
        }
        if edge.child == edge.parent {
            return Err("self_edge".into());
        }
        if let Source::Publisher(k) = &edge.source {
            if !hex64(k) {
                return Err("bad_source".into());
            }
        }
        if self.edges.len() >= MAX_EDGES {
            return Err("graph_full".into());
        }
        self.add_node(&edge.child.clone(), Node::default())?;
        self.add_node(&edge.parent.clone(), Node::default())?;
        self.edges.insert(edge);
        Ok(())
    }

    /// Every digest reachable from `start` through edges that pass `keep`, in either direction.
    fn component(&self, start: &str, keep: impl Fn(&Edge) -> bool) -> BTreeSet<String> {
        let mut seen = BTreeSet::new();
        let mut q = VecDeque::from([start.to_string()]);
        while let Some(n) = q.pop_front() {
            if !seen.insert(n.clone()) || seen.len() > MAX_NODES {
                continue;
            }
            for e in self.edges.iter().filter(|e| keep(e)) {
                if e.child == n && !seen.contains(&e.parent) {
                    q.push_back(e.parent.clone());
                } else if e.parent == n && !seen.contains(&e.child) {
                    q.push_back(e.child.clone());
                }
            }
        }
        seen
    }

    /// True when `a` and `b` hold the same weights (linked only by quantised/converted edges whose source passes
    /// `trusted`).
    pub fn same_weights(&self, a: &str, b: &str, trusted: impl Fn(&Source) -> bool) -> bool {
        a == b
            || self
                .component(a, |e| e.relation.same_weights() && trusted(&e.source))
                .contains(b)
    }

    /// Every digest with the same weights as `a`, by edges whose source passes `trusted`; at most `max`, without `a`.
    pub fn same_weight_digests(
        &self,
        a: &str,
        trusted: impl Fn(&Source) -> bool,
        max: usize,
    ) -> Vec<String> {
        self.component(a, |e| e.relation.same_weights() && trusted(&e.source))
            .into_iter()
            .filter(|x| x != a)
            .take(max)
            .collect()
    }

    /// Other artefacts (formats, quants) of the same weights as `a`.
    pub fn other_artefacts(&self, a: &str) -> Vec<String> {
        self.component(a, |e| e.relation.same_weights())
            .into_iter()
            .filter(|x| x != a)
            .collect()
    }

    /// The family of `a`: its own, else the first family found along any edge.
    pub fn family(&self, a: &str) -> Option<String> {
        if let Some(f) = self.nodes.get(a).and_then(|n| n.family.clone()) {
            return Some(f);
        }
        self.component(a, |_| true)
            .iter()
            .find_map(|x| self.nodes.get(x).and_then(|n| n.family.clone()))
    }

    /// Loads a graph from JSON text (caps applied by re-adding every item).
    ///
    /// # Errors
    /// `bad_json`, and add errors.
    pub fn from_json(text: &str) -> Result<Lineage, String> {
        if text.len() > 256 << 20 {
            return Err("too_big".into());
        }
        let raw: Lineage = serde_json::from_str(text).map_err(|_| "bad_json")?;
        let mut g = Lineage::default();
        for (k, n) in raw.nodes {
            g.add_node(&k, n)?;
        }
        for e in raw.edges {
            g.add_edge(e)?;
        }
        Ok(g)
    }
}

/// Lineage claims found in a GGUF header: `(parent name or repo, relation)` from `general.base_model.N.*`.
///
/// GGUF names parents by name/repo, not by digest; the caller resolves names to digests it knows (Discover
/// metadata, its own model shelf) before adding edges.
pub fn gguf_parents(h: &crate::tensors::Header) -> Vec<String> {
    let n: usize = h
        .meta
        .get("general.base_model.count")
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
        .min(16);
    (0..n)
        .filter_map(|i| {
            h.meta
                .get(&format!("general.base_model.{i}.repo_url"))
                .or_else(|| h.meta.get(&format!("general.base_model.{i}.name")))
                .cloned()
        })
        .collect()
}

/// Lineage claims in a Hugging Face model card's YAML front matter: `base_model` (one or a list) and
/// `base_model_relation` (`quantized`, `finetune`, `merge`, `adapter`). A small line reader, no YAML engine.
///
/// A card with Windows line endings (CRLF) or a UTF-8 byte order mark is read the same way: a model repository
/// cloned with git on Windows has both forms (see [`crate::kinds::front_matter`]).
pub fn card_parents(readme: &str) -> (Vec<String>, Option<Relation>) {
    let Some(front) = crate::kinds::front_matter(readme) else {
        return (vec![], None);
    };
    let mut parents = Vec::new();
    let mut rel = None;
    let mut in_list = false;
    for line in front.lines().take(2000) {
        let t = line.trim_end();
        if let Some(v) = t.strip_prefix("base_model:") {
            let v = v.trim();
            in_list = v.is_empty();
            if !v.is_empty() {
                parents.push(v.trim_matches(['"', '\'']).to_string());
            }
        } else if let Some(v) = t.strip_prefix("base_model_relation:") {
            in_list = false;
            rel = match v.trim() {
                "quantized" => Some(Relation::QuantizedFrom),
                "finetune" => Some(Relation::FinetunedFrom),
                "merge" => Some(Relation::MergedFrom),
                _ => None,
            };
        } else if in_list {
            if let Some(v) = t.trim_start().strip_prefix("- ") {
                parents.push(v.trim().trim_matches(['"', '\'']).to_string());
            } else {
                in_list = false;
            }
        }
    }
    parents.retain(|p| !p.is_empty() && p.len() <= 200);
    parents.truncate(16);
    (parents, rel)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(c: char) -> String {
        c.to_string().repeat(64)
    }

    #[test]
    fn same_weights_follows_only_weight_edges() {
        let mut g = Lineage::default();
        let (base, q4, ft, ftq) = (d('a'), d('b'), d('c'), d('d'));
        g.add_node(
            &base,
            Node {
                family: Some("qwen2".into()),
                ..Default::default()
            },
        )
        .unwrap();
        g.add_edge(Edge {
            child: q4.clone(),
            parent: base.clone(),
            relation: Relation::QuantizedFrom,
            source: Source::NexusConversion,
        })
        .unwrap();
        g.add_edge(Edge {
            child: ft.clone(),
            parent: base.clone(),
            relation: Relation::FinetunedFrom,
            source: Source::ModelCard,
        })
        .unwrap();
        g.add_edge(Edge {
            child: ftq.clone(),
            parent: ft.clone(),
            relation: Relation::QuantizedFrom,
            source: Source::Publisher(d('e')),
        })
        .unwrap();
        assert!(g.same_weights(&q4, &base, |_| true));
        assert!(!g.same_weights(&ft, &base, |_| true));
        assert!(g.same_weights(&ftq, &ft, |_| true));
        // Untrusted publisher edges can be excluded.
        assert!(!g.same_weights(&ftq, &ft, |s| matches!(s, Source::NexusConversion)));
        assert_eq!(g.family(&ftq).as_deref(), Some("qwen2"));
        assert_eq!(g.other_artefacts(&base), vec![q4]);
        // Round trip, and hostile input refused.
        let g2 = Lineage::from_json(&serde_json::to_string(&g).unwrap()).unwrap();
        assert_eq!(g2.edges.len(), 3);
        assert!(g
            .add_edge(Edge {
                child: base.clone(),
                parent: base,
                relation: Relation::MergedFrom,
                source: Source::ModelCard
            })
            .is_err());
        assert!(g.add_node("XYZ", Node::default()).is_err());
    }

    #[test]
    fn cycles_terminate() {
        let mut g = Lineage::default();
        let (a, b) = (d('a'), d('b'));
        g.add_edge(Edge {
            child: a.clone(),
            parent: b.clone(),
            relation: Relation::ConvertedFrom,
            source: Source::ModelCard,
        })
        .unwrap();
        g.add_edge(Edge {
            child: b.clone(),
            parent: a.clone(),
            relation: Relation::ConvertedFrom,
            source: Source::ModelCard,
        })
        .unwrap();
        assert!(g.same_weights(&a, &b, |_| true));
        assert_eq!(g.family(&a), None);
    }

    #[test]
    fn reads_model_card() {
        let card = "---\nlicense: apache-2.0\nbase_model:\n- Qwen/Qwen2.5-7B\nbase_model_relation: quantized\n---\n# x";
        let (p, r) = card_parents(card);
        assert_eq!(p, vec!["Qwen/Qwen2.5-7B".to_string()]);
        assert_eq!(r, Some(Relation::QuantizedFrom));
        let (p, _) = card_parents("---\nbase_model: meta-llama/Llama-3.1-8B\n---\n");
        assert_eq!(p, vec!["meta-llama/Llama-3.1-8B".to_string()]);
        assert_eq!(card_parents("no front matter").0.len(), 0);
    }

    /// A model repository cloned with git on Windows has CRLF cards; some editors add a byte order mark.
    #[test]
    fn reads_model_card_with_windows_line_endings() {
        let lf = "---\nlicense: apache-2.0\nbase_model:\n- Qwen/Qwen2.5-7B\n- \"Qwen/Qwen2.5-7B-Instruct\"\nbase_model_relation: finetune\n---\n# x\n";
        let want = card_parents(lf);
        assert_eq!(want.0.len(), 2);
        assert_eq!(want.1, Some(Relation::FinetunedFrom));
        let crlf = lf.replace('\n', "\r\n");
        assert_eq!(card_parents(&crlf), want);
        assert_eq!(card_parents(&format!("\u{feff}{crlf}")), want);
        assert_eq!(card_parents(&format!("\u{feff}{lf}")), want);
        // A one-line value keeps no carriage return.
        let (p, _) = card_parents("---\r\nbase_model: meta-llama/Llama-3.1-8B\r\n---\r\n");
        assert_eq!(p, vec!["meta-llama/Llama-3.1-8B".to_string()]);
    }
}
