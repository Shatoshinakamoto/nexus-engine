//! File: claude-rust/core/src/usage.rs
//!
//! Purpose: NTI-20 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md section 5.14, the ccusage idea): a token and cost
//! ledger view built ONLY from telemetry NEXUS already records. The plan's first step was "check what is recorded":
//! the proxy ledger (`GET /nexus/metrics/tokens`, crates/nexus-proxy/src/ledger.rs) keeps estimated prompt tokens
//! before/after packing per model and session, but no answer tokens; the `nexus` CLI keeps, per saved session, the
//! endpoint-reported prompt and completion tokens, model calls and seconds (agent_cli::AgentReport receipts, also for
//! scheduled runs). So the missing piece was the view, not the collection: `nexus usage` sums the saved sessions per
//! model and per day, and adds a cost only when the person gives prices (local models cost nothing by default).
//!
//! Inputs and trust boundaries: the person's own session files (owner-only folder) and an optional prices file
//! written by the person. Output: one JSON document (numbers, model names, dates); no task text or file content.
//!
//! Security controls: CWE-200 (no prompts or tasks in the output, only counts), CWE-400 (session files are read by
//! SessionStore with its size cap; the prices file is capped at 64 KiB and 256 models), CWE-190 (saturating sums).
//!
//! Dependencies: serde_json; crate::agent_cli (SessionStore, AgentReport).

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::agent_cli::{AgentReport, SessionMeta};

/// Price of one model in a currency unit per million tokens.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Price {
    pub input_per_mtok: f64,
    pub output_per_mtok: f64,
}

/// Parses a prices file: `{"currency": "USD", "models": {"name": {"input_per_mtok": 3.0, "output_per_mtok": 15.0}}}`.
/// Negative, non-finite or absurd (> 1,000,000) prices are refused.
pub fn parse_prices(text: &str) -> Result<(String, BTreeMap<String, Price>), String> {
    let v: Value = serde_json::from_str(text).map_err(|_| "the prices file is not valid JSON".to_string())?;
    let currency: String = v
        .get("currency")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    let models = v
        .get("models")
        .and_then(Value::as_object)
        .ok_or("the prices file needs a \"models\" object")?;
    if models.len() > 256 {
        return Err("at most 256 models in the prices file".into());
    }
    let mut out = BTreeMap::new();
    for (name, p) in models {
        let f = |k: &str| p.get(k).and_then(Value::as_f64).unwrap_or(0.0);
        let (i, o) = (f("input_per_mtok"), f("output_per_mtok"));
        if !(i.is_finite() && o.is_finite() && (0.0..=1_000_000.0).contains(&i) && (0.0..=1_000_000.0).contains(&o)) {
            return Err(format!("bad price for {}", name.chars().take(64).collect::<String>()));
        }
        out.insert(
            name.chars().take(200).collect(),
            Price {
                input_per_mtok: i,
                output_per_mtok: o,
            },
        );
    }
    Ok((if currency.is_empty() { "units".into() } else { currency }, out))
}

#[derive(Default, Clone, Copy)]
struct Sum {
    sessions: u64,
    calls: u64,
    prompt: u64,
    completion: u64,
    seconds: f64,
}

impl Sum {
    fn add(&mut self, r: &AgentReport) {
        self.sessions = self.sessions.saturating_add(1);
        self.calls = self.calls.saturating_add(r.model_calls as u64);
        self.prompt = self.prompt.saturating_add(r.prompt_tokens);
        self.completion = self.completion.saturating_add(r.completion_tokens);
        self.seconds += r.seconds.max(0.0);
    }
    fn json(&self, price: Option<Price>) -> Value {
        let mut v = json!({"sessions": self.sessions, "modelCalls": self.calls, "promptTokens": self.prompt,
                           "completionTokens": self.completion, "seconds": (self.seconds * 10.0).round() / 10.0});
        if let Some(p) = price {
            let cost = self.prompt as f64 / 1e6 * p.input_per_mtok + self.completion as f64 / 1e6 * p.output_per_mtok;
            v["cost"] = json!((cost * 10_000.0).round() / 10_000.0);
        }
        v
    }
}

/// UTC date (YYYY-MM-DD) of a Unix time (civil-from-days, Howard Hinnant's algorithm).
pub fn utc_date(secs: u64) -> String {
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// The ledger view: totals, per model and per day (by the session's last update), sessions since `since` only.
/// A model without a price gets no `cost` (unknown is not zero) unless `local_free` is set.
pub fn summarize(
    runs: &[(SessionMeta, AgentReport)],
    since: u64,
    prices: Option<&(String, BTreeMap<String, Price>)>,
    local_free: bool,
) -> Value {
    let (mut total, mut by_model, mut by_day) = (
        Sum::default(),
        BTreeMap::<String, Sum>::new(),
        BTreeMap::<String, Sum>::new(),
    );
    for (m, r) in runs.iter().filter(|(m, _)| m.updated >= since) {
        total.add(r);
        by_model.entry(m.model.chars().take(200).collect()).or_default().add(r);
        by_day.entry(utc_date(m.updated)).or_default().add(r);
    }
    let price_of = |model: &str| -> Option<Price> {
        match prices {
            Some((_, map)) => map
                .get(model)
                .copied()
                .or(if local_free { Some(Price::default()) } else { None }),
            None if local_free => Some(Price::default()),
            None => None,
        }
    };
    let models: Vec<Value> = by_model
        .iter()
        .map(|(name, s)| {
            let mut v = s.json(price_of(name));
            v["model"] = json!(name);
            v
        })
        .collect();
    let total_cost: Option<f64> = if models.iter().all(|m| m.get("cost").is_some()) {
        Some(models.iter().filter_map(|m| m["cost"].as_f64()).sum())
    } else {
        None
    };
    let mut t = total.json(None);
    if let Some(c) = total_cost {
        t["cost"] = json!((c * 10_000.0).round() / 10_000.0);
    }
    json!({
        "source": "nexus CLI saved sessions (endpoint-reported tokens)",
        "currency": prices.map(|p| p.0.clone()),
        "since": since,
        "total": t,
        "byModel": models,
        "byDay": by_day.iter().map(|(d, s)| { let mut v = s.json(None); v["day"] = json!(d); v }).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(model: &str, updated: u64, p: u64, c: u64) -> (SessionMeta, AgentReport) {
        let m = SessionMeta {
            budget: String::new(),
            id: "0".repeat(16),
            task: "secret task text".into(),
            root: "/x".into(),
            mode: "ask".into(),
            endpoint: "http://127.0.0.1:1".into(),
            model: model.into(),
            check: vec![],
            created: updated,
            updated,
        };
        let r = AgentReport {
            model_calls: 2,
            prompt_tokens: p,
            completion_tokens: c,
            seconds: 1.5,
            ..Default::default()
        };
        (m, r)
    }

    #[test]
    fn dates_are_utc_calendar_days() {
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(951_782_400), "2000-02-29");
        assert_eq!(utc_date(1_797_112_297), "2026-12-12");
    }

    #[test]
    fn sums_per_model_and_day_with_costs_only_when_priced() {
        let runs = vec![
            run("a", 86_400, 1_000_000, 500_000),
            run("a", 86_400 * 2, 1_000_000, 0),
            run("b", 86_400 * 2, 10, 10),
            run("old", 10, 5, 5),
        ];
        let prices =
            parse_prices(r#"{"currency":"USD","models":{"a":{"input_per_mtok":3,"output_per_mtok":15}}}"#).unwrap();
        let v = summarize(&runs, 86_400, Some(&prices), false);
        assert_eq!(
            v["total"]["sessions"],
            json!(3),
            "the session before `since` is left out"
        );
        assert_eq!(v["byModel"][0]["model"], json!("a"));
        assert_eq!(v["byModel"][0]["cost"], json!(3.0 + 3.0 + 7.5));
        assert!(v["byModel"][1].get("cost").is_none(), "an unpriced model has no cost");
        assert!(
            v["total"].get("cost").is_none(),
            "a total with an unknown part has no cost"
        );
        assert_eq!(v["byDay"].as_array().unwrap().len(), 2);
        let free = summarize(&runs, 86_400, Some(&prices), true);
        assert_eq!(free["total"]["cost"], json!(13.5));
        // No task text, roots or endpoints in the view (CWE-200).
        let s = v.to_string();
        assert!(!s.contains("secret task") && !s.contains("127.0.0.1") && !s.contains("\"/x\""));
    }

    #[test]
    fn bad_price_files_are_refused() {
        assert!(parse_prices("{").is_err());
        assert!(parse_prices(r#"{"models":{"a":{"input_per_mtok":-1}}}"#).is_err());
        assert!(parse_prices(r#"{"nomodels":{}}"#).is_err());
        assert_eq!(
            parse_prices(r#"{"currency":"E U R<script>","models":{}}"#).unwrap().0,
            "EURscrip"
        );
    }
}
