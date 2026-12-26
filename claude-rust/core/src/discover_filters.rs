//! File: claude-rust/core/src/discover_filters.rs
//! Purpose: Discover filters that go beyond what a source's own search can do (plan NTI-127): accepted licences,
//!          commercial use, parameter range and "fits this PC". The source search narrows what it can (format,
//!          task, one licence, no gated repositories); this module then drops rows the person's filters exclude and
//!          adds a size estimate and a fit verdict to each row, so every filter narrows real results.
//! Inputs: the `hub.search` request fields (untrusted, from the window) and normalised search rows from
//!         crate::hub / crate::source_modelscope; available memory from the shell.
//! Outputs: the kept rows (with `estQ4Bytes` and `fit` added) and how many were hidden.
//! Security: every request field is checked against an allow-list or a numeric range before use (CWE-20); licence
//!           ids must exist in the NEXUS licence registry (registry/unx-license-flags.json, compiled in, so no
//!           file is read at run time); unknown licences, sizes or fits FAIL CLOSED when a filter needs them (the
//!           LIC plan rule "unknown = fail closed"); size math is saturating u128 (CWE-190). Nothing here makes a
//!           network request.
//! Dependencies: serde_json (already used), crate::hub::fit_verdict (the same formula as nexus-runtime).

use serde_json::{json, Value};
use std::sync::OnceLock;

/// The NEXUS licence registry (LIC plan), shared with the runtime, gateway and CLI.
const LICENCE_REGISTRY: &str = include_str!("../../../registry/unx-license-flags.json");

/// Most licence ids a request may tick (the registry has 28).
pub const MAX_LICENCES: usize = 64;

/// Bytes per parameter of a Q4_K_M GGUF (about 4.85 bits per weight), used for the "fits this PC" estimate when
/// only the parameter count is known. The variant list still checks the real file sizes.
const Q4_BYTES_PER_PARAM_MILLI: u128 = 606;

/// One licence from the registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Licence {
    pub id: String,
    pub spdx: String,
    pub flags: Vec<String>,
    /// Other names of the same licence, as model cards write them (`license_name:`).
    pub aliases: Vec<String>,
    /// One sentence a person must see before accepting it (revenue or user limits); empty when there is none.
    pub notice: String,
}

/// The registry's licences, parsed once. An unreadable registry yields an empty list, so every licence filter
/// fails closed (no rows pass) rather than open.
pub fn licences() -> &'static [Licence] {
    static CELL: OnceLock<Vec<Licence>> = OnceLock::new();
    CELL.get_or_init(|| {
        let v: Value = serde_json::from_str(LICENCE_REGISTRY).unwrap_or(Value::Null);
        v.get("licenses")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|l| {
                        let id = l.get("id")?.as_str()?.to_string();
                        let spdx = l.get("spdx").and_then(Value::as_str).unwrap_or("").to_string();
                        let list = |key: &str| -> Vec<String> {
                            l.get(key)
                                .and_then(Value::as_array)
                                .map(|f| f.iter().filter_map(Value::as_str).map(String::from).collect())
                                .unwrap_or_default()
                        };
                        let notice = l.get("notice").and_then(Value::as_str).unwrap_or("").to_string();
                        Some(Licence { id, spdx, flags: list("flags"), aliases: list("aliases"), notice })
                    })
                    .filter(|l| l.id != "unknown")
                    .collect()
            })
            .unwrap_or_default()
    })
}

/// The registry entry for a licence id as a source reports it (case-insensitive; SPDX spellings and the registry's
/// aliases accepted too).
pub fn licence(id: &str) -> Option<&'static Licence> {
    let id = id.trim();
    licences().iter().find(|l| {
        l.id.eq_ignore_ascii_case(id)
            || (!l.spdx.is_empty() && l.spdx.eq_ignore_ascii_case(id))
            || l.aliases.iter().any(|a| a.eq_ignore_ascii_case(id))
    })
}

/// The `hub.licences` answer: every registry licence with its flags, for the Discover licence picker.
pub fn licences_value() -> Value {
    let rows: Vec<Value> = licences()
        .iter()
        .map(|l| {
            json!({
                "id": l.id,
                "spdx": l.spdx,
                "flags": l.flags,
                "commercial": l.flags.iter().any(|f| f == "commercial-allowed"),
                // LTX-E26: shown where the person ticks the licence, before they accept it.
                "notice": l.notice,
            })
        })
        .collect();
    json!({ "ok": true, "licences": rows })
}

/// The person's extra filters, checked.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PostFilter {
    /// Accepted licence ids (registry ids). Empty = any licence.
    pub licences: Vec<String>,
    /// Only licences flagged `commercial-allowed`.
    pub commercial: bool,
    /// Parameter range in parameters (not billions).
    pub params_min: Option<u64>,
    pub params_max: Option<u64>,
    /// `Some("fits")` keeps rows that fit; `Some("tight")` also keeps tight fits.
    pub fits: Option<&'static str>,
}

impl PostFilter {
    /// True when no filter is set (rows are only annotated).
    pub fn is_empty(&self) -> bool {
        self.licences.is_empty()
            && !self.commercial
            && self.params_min.is_none()
            && self.params_max.is_none()
            && self.fits.is_none()
    }

    /// The single licence a source can filter on itself (exactly one accepted licence).
    pub fn source_licence(&self) -> Option<String> {
        (self.licences.len() == 1).then(|| self.licences[0].clone())
    }
}

/// Reads a parameter bound given in billions (0 to 10,000; fractions allowed, e.g. 0.5).
fn billions(p: &Value, key: &str) -> Result<Option<u64>, String> {
    match p.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let b = v
                .as_f64()
                .ok_or_else(|| format!("{key} must be a number of billions."))?;
            // SECURITY: range check before converting (CWE-20, CWE-190).
            if !(0.0..=10_000.0).contains(&b) || !b.is_finite() {
                return Err(format!("{key} must be between 0 and 10,000 billion."));
            }
            Ok(Some((b * 1e9).round() as u64))
        }
    }
}

/// Checks the filter fields of a `hub.search` request.
///
/// Fields: `licences` (array of registry ids, at most [`MAX_LICENCES`]), `commercial` (bool), `paramsMin` /
/// `paramsMax` (billions), `fits` (`""`, `"fits"`, `"tight"`). Missing fields mean "no filter".
/// @returns the checked filter, or a message for the person.
///
/// Security: allow-list for licence ids (must be in the registry) and for `fits`; numeric ranges (CWE-20).
pub fn parse(p: &Value) -> Result<PostFilter, String> {
    let mut f = PostFilter::default();
    if let Some(v) = p.get("licences").filter(|v| !v.is_null()) {
        let arr = v.as_array().ok_or("licences must be a list.")?;
        if arr.len() > MAX_LICENCES {
            return Err("Too many licences ticked.".into());
        }
        for l in arr {
            let id = l.as_str().ok_or("licences must be a list of licence ids.")?;
            let known = licence(id).ok_or_else(|| "Unknown licence id.".to_string())?;
            if !f.licences.contains(&known.id) {
                f.licences.push(known.id.clone());
            }
        }
    }
    f.commercial = p.get("commercial").and_then(Value::as_bool).unwrap_or(false);
    f.params_min = billions(p, "paramsMin")?;
    f.params_max = billions(p, "paramsMax")?;
    if let (Some(a), Some(b)) = (f.params_min, f.params_max) {
        if a > b {
            return Err("The smallest size is above the largest.".into());
        }
    }
    f.fits = match p.get("fits").and_then(Value::as_str).unwrap_or("") {
        "" | "any" => None,
        "fits" => Some("fits"),
        "tight" => Some("tight"),
        _ => return Err("Unknown fit filter.".into()),
    };
    Ok(f)
}

/// Estimated Q4_K_M file size for a parameter count (saturating).
pub fn est_q4_bytes(params: u64) -> u64 {
    let b = params as u128 * Q4_BYTES_PER_PARAM_MILLI / 1000;
    b.min(u64::MAX as u128) as u64
}

/// Annotates each row with `estQ4Bytes` and `fit` (when the parameter count and available memory are known) and
/// keeps only rows every set filter accepts. Unknown values fail closed for the filter that needs them.
/// @param available available memory in bytes, if the shell could read it.
/// @returns (kept rows, number hidden).
pub fn apply(rows: Vec<Value>, f: &PostFilter, available: Option<u64>) -> (Vec<Value>, usize) {
    let total = rows.len();
    let kept: Vec<Value> = rows
        .into_iter()
        .filter_map(|mut r| {
            let params = r.get("params").and_then(Value::as_u64);
            // NTI-124: a row that knows its real download size (curated collections) uses it instead.
            let est = params.map(est_q4_bytes).or_else(|| r.get("sizeBytes").and_then(Value::as_u64));
            let fit = match (est, available) {
                (Some(e), Some(a)) => Some(crate::hub::fit_verdict(e, 0, 0, a)),
                _ => None,
            };
            if let Some(o) = r.as_object_mut() {
                o.insert("estQ4Bytes".into(), json!(est));
                o.insert("fit".into(), json!(fit));
            }
            let lic = licence(r.get("license").and_then(Value::as_str).unwrap_or(""));
            if !f.licences.is_empty() && !lic.is_some_and(|l| f.licences.contains(&l.id)) {
                return None;
            }
            if f.commercial && !lic.is_some_and(|l| l.flags.iter().any(|x| x == "commercial-allowed")) {
                return None;
            }
            if let Some(min) = f.params_min {
                if !params.is_some_and(|p| p >= min) {
                    return None;
                }
            }
            if let Some(max) = f.params_max {
                if !params.is_some_and(|p| p <= max) {
                    return None;
                }
            }
            match (f.fits, fit) {
                (None, _) => {}
                (Some("fits"), Some("fits")) => {}
                (Some("tight"), Some("fits" | "tight")) => {}
                _ => return None,
            }
            Some(r)
        })
        .collect();
    let hidden = total - kept.len();
    (kept, hidden)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, license: &str, params: Option<u64>) -> Value {
        json!({ "id": id, "license": license, "params": params })
    }

    #[test]
    fn nti127_registry_loads_and_ids_match() {
        assert!(licences().len() >= 25, "registry parsed");
        assert_eq!(licence("Apache-2.0").unwrap().id, "apache-2.0");
        assert_eq!(licence("MIT").unwrap().id, "mit");
        assert!(licence("unknown").is_none(), "unknown is never an accepted licence");
        assert!(licence("evil").is_none());
        let v = licences_value();
        assert!(v["licences"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["id"] == "apache-2.0" && l["commercial"] == true));
        assert!(v["licences"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["id"] == "cc-by-nc-4.0" && l["commercial"] == false));
    }

    /// LTX-E26: the names on model cards resolve, and a licence with a revenue limit says so when it is offered.
    #[test]
    fn ltx_e26_aliases_and_notices() {
        assert_eq!(licence("LTX-2-community-license-agreement").unwrap().id, "ltx-2-community");
        assert_eq!(licence("stabilityai-community").unwrap().id, "stabilityai-ai-community");
        let v = licences_value();
        let row = |id: &str| v["licences"].as_array().unwrap().iter().find(|l| l["id"] == id).unwrap().clone();
        for id in ["ltx-2-community", "ltx-2x-community", "stabilityai-ai-community"] {
            let r = row(id);
            assert_eq!(r["commercial"], false, "{id}");
            assert!(r["notice"].as_str().unwrap().contains("annual revenue"), "{id}");
        }
        assert_eq!(row("mit")["notice"], "");
    }

    #[test]
    fn nti127_parse_checks_every_field() {
        assert!(parse(&json!({})).unwrap().is_empty());
        let f = parse(
            &json!({"licences": ["MIT", "mit", "apache-2.0"], "commercial": true, "paramsMin": 0.5,
            "paramsMax": 8, "fits": "tight"}),
        )
        .unwrap();
        assert_eq!(f.licences, ["mit", "apache-2.0"]);
        assert_eq!(f.params_min, Some(500_000_000));
        assert_eq!(f.params_max, Some(8_000_000_000));
        assert_eq!(f.fits, Some("tight"));
        assert_eq!(f.source_licence(), None);
        assert_eq!(
            parse(&json!({"licences": ["gemma"]}))
                .unwrap()
                .source_licence()
                .as_deref(),
            Some("gemma")
        );
        for bad in [
            json!({"licences": "mit"}),
            json!({"licences": ["no-such-licence"]}),
            json!({"licences": [1]}),
            json!({"paramsMin": -1}),
            json!({"paramsMax": 1e9}),
            json!({"paramsMin": "7"}),
            json!({"paramsMin": 9, "paramsMax": 3}),
            json!({"fits": "maybe"}),
            json!({"licences": vec!["mit"; MAX_LICENCES + 1]}),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn nti127_apply_narrows_and_fails_closed() {
        let gib = 1u64 << 30;
        let rows = vec![
            row("a/small-mit", "mit", Some(1_000_000_000)),
            row("a/big-apache", "apache-2.0", Some(70_000_000_000)),
            row("a/nc", "cc-by-nc-4.0", Some(1_000_000_000)),
            row("a/unknown-licence", "", Some(1_000_000_000)),
            row("a/no-size", "mit", None),
        ];
        // No filter: everything kept, rows annotated.
        let (all, hidden) = apply(rows.clone(), &PostFilter::default(), Some(16 * gib));
        assert_eq!((all.len(), hidden), (5, 0));
        assert_eq!(all[0]["fit"], "fits");
        assert_eq!(all[1]["fit"], "wont-fit");
        assert_eq!(all[4]["fit"], Value::Null);
        assert_eq!(all[0]["estQ4Bytes"], 606_000_000u64);
        // Commercial use: the NC and unknown licences are dropped (fail closed).
        let f = PostFilter {
            commercial: true,
            ..Default::default()
        };
        let ids: Vec<_> = apply(rows.clone(), &f, None)
            .0
            .iter()
            .map(|r| r["id"].clone())
            .collect();
        assert_eq!(ids, ["a/small-mit", "a/big-apache", "a/no-size"]);
        // Accepted licences.
        let f = PostFilter {
            licences: vec!["apache-2.0".into()],
            ..Default::default()
        };
        assert_eq!(apply(rows.clone(), &f, None).0.len(), 1);
        // Size range: unknown size fails closed.
        let f = PostFilter {
            params_max: Some(8_000_000_000),
            ..Default::default()
        };
        assert_eq!(apply(rows.clone(), &f, None).0.len(), 3);
        // Fits: needs both size and memory; without memory nothing passes.
        let f = PostFilter {
            fits: Some("fits"),
            ..Default::default()
        };
        assert_eq!(apply(rows.clone(), &f, Some(16 * gib)).0.len(), 3);
        assert_eq!(apply(rows.clone(), &f, None).0.len(), 0);
        // Huge counts do not overflow.
        assert_eq!(est_q4_bytes(u64::MAX), (u64::MAX as u128 * 606 / 1000) as u64);
    }
}
