// =============================================================================
// File: crates/nexus-share/src/related.rs
// Purpose: "works with", both ways (community sharing hub plan row CSH-49): for a listed adapter the listed models it
//          was made for, for a listed model the listed adapters for it and its other listed files (quants, formats,
//          fine-tunes of the same size). Everything comes from the signed facts in the local index.
// Inputs / trust boundaries: one verified manifest; the local index (verified manifests of strangers, so what they state
//          is a signed CLAIM); the local lineage graph. Outputs: listings with how they relate, best relation first.
// Security controls:
//   - Honest relations (CWE-345, OWASP LLM09): an adapter's base is what its publisher signed, so a relation is a hint
//     for choosing. Before an adapter is used it is graded against the real model file (`crate::fit`). Lineage claims of
//     publishers never count.
//   - CWE-400: at most 200 candidates per query, `MAX_RELATED` results, bounded lists in every query.
//   - CWE-89: all values are bound parameters (`crate::index`). The mature switch is the caller's.
// Dependencies: crate::index, crate::lineage, crate::lora; serde. No new package.
// =============================================================================

//! Listed models for an adapter, listed adapters and other files for a model.

use serde::Serialize;

use crate::index::{model_facts, Index, Listing, Query, MAX_LIMIT};
use crate::kinds::Kind;
use crate::lineage::{Lineage, Source};
use crate::lora::LoraCompat;
use crate::manifest::Verified;

/// Most related listings in one answer.
pub const MAX_RELATED: usize = 50;
/// Most listings that share only the family.
const MAX_FAMILY: usize = 10;
/// Most digests with the same weights taken from the lineage graph.
const MAX_SAME: usize = 64;

/// How a listing relates to the item that was asked about, best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Relation {
    /// The very file: the adapter names this file as its base, or both listings hold the same weights file.
    ExactFile,
    /// Same weights in another format or quant, by a source this computer trusts.
    SameWeights,
    /// Every layer has the same size: another quant, or another fine-tune of the same base.
    SameLayers,
    /// Only the family is the same; the size of the model is not known to match.
    SameFamily,
}

/// A related listing.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Related {
    pub relation: Relation,
    #[serde(flatten)]
    pub listing: Listing,
}

/// The listings that relate to `v`: models for a `lora`, adapters and other models for a `model`, nothing for another
/// kind. Best relation first, then newest.
///
/// # Errors
/// `index_error`.
pub fn related(
    ix: &Index,
    v: &Verified,
    graph: &Lineage,
    include_mature: bool,
) -> Result<Vec<Related>, String> {
    let m = &v.manifest;
    let (sha, layers, family) = match m.kind {
        Kind::Lora => {
            // The block passed its checks when the manifest was verified.
            let c: LoraCompat = serde_json::from_value(m.compat.clone().unwrap_or_default())
                .map_err(|_| "bad_compat")?;
            // What the base looks like is known only when the base itself is listed.
            let base = match &c.base.sha256 {
                Some(s) => ix.models_like(Some(s), None)?,
                None => Vec::new(),
            };
            (
                c.base.sha256,
                base.into_iter().find_map(|b| b.1),
                c.base.family,
            )
        }
        Kind::Model => {
            let (sha, layers) = model_facts(m).unwrap_or_default();
            let family = m.compat.as_ref().and_then(|c| c["family"].as_str());
            (sha, layers, family.map(String::from))
        }
        _ => return Ok(Vec::new()),
    };
    // SECURITY: an edge that a publisher claimed proves nothing (CWE-345), as in the fit grades.
    let same: Vec<String> = sha.as_deref().map_or_else(Vec::new, |s| {
        graph.same_weight_digests(s, |src| !matches!(src, Source::Publisher(_)), MAX_SAME)
    });
    // Weights files whose layers have the same sizes: an adapter for one of them fits the other by size.
    let alike: Vec<String> = match &layers {
        Some(l) => ix
            .models_like(None, Some(l))?
            .into_iter()
            .filter_map(|x| x.0)
            .collect(),
        None => Vec::new(),
    };
    let own: Vec<String> = sha.iter().cloned().collect();
    let models = |sha: &[String], layers: &[String]| Query {
        kind: Some(Kind::Model),
        model_sha256: sha.to_vec(),
        model_layers: layers.to_vec(),
        ..Default::default()
    };
    let adapters = |sha: &[String]| Query {
        kind: Some(Kind::Lora),
        base_sha256: sha.to_vec(),
        ..Default::default()
    };
    let layer_list: Vec<String> = layers.iter().cloned().collect();
    let mut asks = Vec::new();
    if m.kind == Kind::Model {
        asks.push((Relation::ExactFile, adapters(&own)));
        asks.push((Relation::SameWeights, adapters(&same)));
        asks.push((Relation::SameLayers, adapters(&alike)));
    }
    asks.push((Relation::ExactFile, models(&own, &[])));
    asks.push((Relation::SameWeights, models(&same, &[])));
    asks.push((Relation::SameLayers, models(&[], &layer_list)));
    if let Some(f) = family {
        // Other models of a family are mostly of another size, so for a model only its adapters are looked up here.
        let kind = if m.kind == Kind::Lora {
            Kind::Model
        } else {
            Kind::Lora
        };
        let q = Query {
            kind: Some(kind),
            families: vec![f],
            ..Default::default()
        };
        asks.push((Relation::SameFamily, q));
    }
    let me = v.manifest_cid.to_string();
    let mut out: Vec<Related> = Vec::new();
    for (relation, mut q) in asks {
        // SECURITY: a query without a value would match every listing, so it is not asked (fail closed, CWE-636).
        if q.families.is_empty()
            && q.base_sha256.is_empty()
            && q.model_sha256.is_empty()
            && q.model_layers.is_empty()
        {
            continue;
        }
        q.include_mature = include_mature;
        q.latest_only = true;
        q.limit = MAX_LIMIT;
        let most = if relation == Relation::SameFamily {
            MAX_FAMILY
        } else {
            MAX_RELATED
        };
        let mut n = 0;
        for listing in ix.search(&q)? {
            if n < most && listing.cid != me && !out.iter().any(|r| r.listing.cid == listing.cid) {
                out.push(Related { relation, listing });
                n += 1;
            }
        }
    }
    // Stable, so adapters stay before other files of the model and newest stay first.
    out.sort_by_key(|r| r.relation);
    out.truncate(MAX_RELATED);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fit::ModelCompat;
    use crate::lineage::{Edge, Relation as Link};
    use crate::lora::{shape_fingerprint, BaseRef, Target};
    use crate::manifest::tests::{key, sample};
    use crate::manifest::{verify_bytes, FileEntry};
    use nexus_pq_sign::hybrid::Policy;

    const BASE: &str = "11";
    const QUANT: &str = "22";
    const TUNE: &str = "33";

    /// A signed model listing with one weights file of the hash `sha` and layer sizes named by `layers`.
    fn model(name: &str, sha: &str, layers: &str, count: u64) -> Vec<u8> {
        let mut m = sample();
        m.kind = Kind::Model;
        m.name = name.into();
        m.files = vec![FileEntry {
            path: "model.gguf".into(),
            sha256: sha.repeat(32),
            ..m.files[0].clone()
        }];
        m.readme = None;
        m.compat = serde_json::to_value(ModelCompat {
            format: "gguf".into(),
            architecture: Some("qwen2".into()),
            family: Some("qwen2".into()),
            layer_fingerprint: format!("sha256:{}", layers.repeat(32)),
            layer_count: count,
        })
        .ok();
        m.sign(&key(), None).unwrap()
    }

    fn lora(name: &str, base: Option<&str>) -> Vec<u8> {
        let mut m = sample();
        m.kind = Kind::Lora;
        m.name = name.into();
        let targets = vec![Target {
            name: "blk.0.attn_q".into(),
            input: 64,
            output: 64,
        }];
        m.compat = serde_json::to_value(LoraCompat {
            format: "gguf-lora".into(),
            base: BaseRef {
                sha256: base.map(|b| b.repeat(32)),
                family: Some("qwen2".into()),
                ..Default::default()
            },
            rank: 8,
            alpha_milli: 8000,
            shape_fingerprint: shape_fingerprint(&targets),
            targets,
            tested_on: vec![],
        })
        .ok();
        m.sign(&key(), None).unwrap()
    }

    fn names(r: &[Related]) -> Vec<(Relation, &str)> {
        r.iter()
            .map(|x| (x.relation, x.listing.name.as_str()))
            .collect()
    }

    #[test]
    fn models_and_adapters_find_each_other() {
        let mut ix = Index::in_memory().unwrap();
        let all = [
            model("base", BASE, "aa", 9),
            model("base-q4", QUANT, "aa", 9),
            model("tune", TUNE, "aa", 9),
            // Same family, other size; and two models whose layers nobody could read.
            model("big", "44", "bb", 9),
            model("sealed", "55", "cc", 0),
            model("sealed-two", "66", "cc", 0),
            lora("for-base", Some(BASE)),
            lora("for-tune", Some(TUNE)),
            lora("says-nothing", None),
        ];
        let mut items = Vec::new();
        for b in &all {
            items.push(verify_bytes(b, Policy::from_env()).unwrap());
            ix.add(b, Policy::from_env(), "2026-12-26T00:00:00Z")
                .unwrap();
        }
        let mut graph = Lineage::default();
        let mut link = |child: &str, source| {
            graph
                .add_edge(Edge {
                    child: child.repeat(32),
                    parent: BASE.repeat(32),
                    relation: Link::QuantizedFrom,
                    source,
                })
                .unwrap();
        };
        link(QUANT, Source::NexusConversion);
        // SECURITY: a publisher's own claim does not make two models the same.
        link("44", Source::Publisher("ee".repeat(32)));
        let ask = |i: usize| related(&ix, &items[i], &graph, false).unwrap();

        // An adapter: its base, the quant of it, another fine-tune of the same size, then the rest of the family.
        let r = ask(6);
        assert_eq!(
            names(&r)[..3],
            [
                (Relation::ExactFile, "base"),
                (Relation::SameWeights, "base-q4"),
                (Relation::SameLayers, "tune"),
            ]
        );
        assert!(r[3..].iter().all(|x| x.relation == Relation::SameFamily));
        assert_eq!(r.len(), 6);
        // An adapter that names no base knows only the family.
        assert!(ask(8).iter().all(|x| x.relation == Relation::SameFamily));

        // A model: its adapters, and its other files. Itself is not in the list.
        assert_eq!(
            names(&ask(1)),
            [
                (Relation::SameWeights, "for-base"),
                (Relation::SameWeights, "base"),
                (Relation::SameLayers, "for-tune"),
                (Relation::SameLayers, "tune"),
                (Relation::SameFamily, "says-nothing"),
            ]
        );
        // Two models without readable layers are not alike because of it.
        assert!(!names(&ask(4)).iter().any(|x| x.1 == "sealed-two"));
        // Another kind has no such relations.
        let other = sample().sign(&key(), None).unwrap();
        let v = verify_bytes(&other, Policy::from_env()).unwrap();
        assert!(related(&ix, &v, &graph, false).unwrap().is_empty());
    }
}
