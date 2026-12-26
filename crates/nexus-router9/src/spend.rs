//! File: crates/nexus-router9/src/spend.rs
//!
//! Purpose: what each model call costs, and the limits on it (ECO-REF-06..08; ideas from LiteLLM's MIT-licensed proxy,
//! own code): a price per model, spending limits per day or month, one key per app with its own models and speed, and a
//! record of tokens and money per day, app and model.
//! Inputs: the person's configuration, an optional LiteLLM price file on disk, token counts of finished calls.
//! Outputs: allow or refuse before a call; `router9-spend.json` beside the configuration; `GET /api/spend`.
//! Security:
//!  - App keys are random (256 bits); only their SHA-256 is stored and it is compared in constant time (CWE-256, CWE-208).
//!  - Limits fail closed: with a limit in force, a paid model without a known price is refused, and so is every paid
//!    model while the spending record cannot be read (CWE-636, CWE-770). Free models on this computer keep working.
//!  - A limit stops new calls. Calls that already run finish, so the total can pass the limit by what they cost.
//!  - The record holds model names, app names, counts and money; never prompts, answers or keys (CWE-532).
//! Dependencies: serde, sha2 (workspace pins).

use crate::config::{Config, Provider};
use crate::litellm_catalog::{
    parse_litellm_catalog_json, LitellmModelSpec, MAX_LITELLM_CATALOG_BYTES,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Price of a model, US dollars per million tokens (the unit providers print on their price pages).
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Price {
    #[serde(rename = "in")]
    pub input: f64,
    #[serde(rename = "out")]
    pub output: f64,
}

impl Price {
    /// Cost of a call in US dollars.
    pub fn cost(&self, tokens_in: u64, tokens_out: u64) -> f64 {
        (self.input * tokens_in as f64 + self.output * tokens_out as f64) / 1e6
    }
    pub fn is_free(&self) -> bool {
        self.input == 0.0 && self.output == 0.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Period {
    Day,
    Month,
}

/// A spending limit.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Budget {
    /// `all`, `provider:<id>` or `client:<name>`.
    pub scope: String,
    pub usd: f64,
    /// Calendar day or month, in UTC.
    pub period: Period,
}

/// An app that may use the router with a key of its own.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Client {
    pub name: String,
    /// SHA-256 of the key, 64 hex digits. The key itself is shown once, when it is made, and never stored.
    pub key_sha256: String,
    /// Model names the app may ask for (`*` at the end matches the rest). Empty: every model.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<String>,
    /// Requests per minute. 0: no limit.
    #[serde(default)]
    pub per_minute: u32,
}

impl Client {
    pub fn may_use(&self, model: &str) -> bool {
        self.models.is_empty() || self.models.iter().any(|p| matches(p, model))
    }
}

/// `*` at the end of a pattern matches the rest.
pub(crate) fn matches(pattern: &str, name: &str) -> bool {
    pattern
        .strip_suffix('*')
        .map_or(pattern == name, |p| name.starts_with(p))
}

pub fn key_hash(key: &str) -> String {
    Sha256::digest(key.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Makes a new app key. SECURITY: 256 bits from the operating system; an error is returned, never a weaker key (CWE-338).
pub fn new_key() -> Result<String, String> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|_| "the operating system gave no random numbers")?;
    Ok(format!(
        "r9-{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    ))
}

/// Finds the app a key belongs to. Every entry is compared, in constant time.
pub fn client_for<'a>(clients: &'a [Client], key: &str) -> Option<&'a Client> {
    let h = key_hash(key);
    clients.iter().fold(None, |found, c| {
        if crate::server::ct_eq(h.as_bytes(), c.key_sha256.as_bytes()) {
            Some(c)
        } else {
            found
        }
    })
}

/// Whether a provider runs on this computer, so its models cost nothing. A network gateway passes prompts on, so its
/// price is not known.
pub(crate) fn runs_here(p: &Provider) -> bool {
    let host = p
        .base_url
        .split("://")
        .nth(1)
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("");
    let host = if host.starts_with('[') {
        host.split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    };
    !p.network && matches!(host, "localhost" | "127.0.0.1" | "[::1")
}

/// Tokens and money of one app and model on one day.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Row {
    pub calls: u64,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub usd: f64,
    /// Calls to a model without a known price; their cost is not in `usd`.
    #[serde(default)]
    pub unpriced: u64,
}

/// day (`2026-12-26`) -> client (empty: no app key) -> `provider/model` -> row.
type Days = BTreeMap<String, BTreeMap<String, BTreeMap<String, Row>>>;

const KEEP_DAYS: usize = 62;
const MAX_ROWS_PER_DAY: usize = 5000;
const MAX_FILE: u64 = 64 * 1024 * 1024;

/// Prices, the spending record and the live numbers that routing uses.
#[derive(Default)]
pub struct Ledger {
    path: Option<PathBuf>,
    days: Days,
    /// Why the record cannot be used. Paid models with a limit are refused while this is set.
    broken: Option<String>,
    catalog: BTreeMap<String, LitellmModelSpec>,
    catalog_note: String,
    minute: HashMap<String, VecDeque<Instant>>,
    active: HashMap<String, u32>,
    first_ms: HashMap<String, f64>,
    failures: HashMap<String, u32>,
}

/// UTC date of a Unix time, `YYYY-MM-DD` (days-to-civil algorithm by Howard Hinnant, public domain).
pub(crate) fn date(unix: u64) -> String {
    let z = (unix / 86_400) as i64 + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (
        doy - (153 * mp + 2) / 5 + 1,
        if mp < 10 { mp + 3 } else { mp - 9 },
    );
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn today() -> String {
    date(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    )
}

/// Reads a file, or `None` when it does not exist.
fn read_capped(path: &Path, cap: u64) -> Result<Option<String>, String> {
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot be read: {}", e.kind())),
        Ok(m) if !m.is_file() || m.len() > cap => Err("is not a file, or is too large".into()),
        Ok(_) => std::fs::read_to_string(path)
            .map(Some)
            .map_err(|e| format!("cannot be read: {}", e.kind())),
    }
}

impl Ledger {
    /// Opens the record beside the configuration file and reads the price file.
    pub fn open(cfg: &Config, cfg_path: Option<&Path>) -> Ledger {
        let mut l = Ledger {
            path: cfg_path.map(|p| p.with_file_name("router9-spend.json")),
            ..Default::default()
        };
        if let Some(p) = &l.path {
            let read = read_capped(p, MAX_FILE).and_then(|t| match t {
                None => Ok(Days::new()),
                Some(t) => serde_json::from_str(&t).map_err(|_| "is damaged".to_string()),
            });
            match read {
                Ok(d) => l.days = d,
                Err(e) => {
                    l.broken = Some(format!(
                        "the spending record {e}; repair or move router9-spend.json"
                    ))
                }
            }
        }
        l.load_catalog(cfg);
        l
    }

    /// Reads the price file named in the configuration again.
    pub fn load_catalog(&mut self, cfg: &Config) {
        self.catalog.clear();
        self.catalog_note.clear();
        let Some(f) = &cfg.price_file else { return };
        match read_capped(Path::new(f), MAX_LITELLM_CATALOG_BYTES as u64)
            .and_then(|t| t.ok_or_else(|| "does not exist".to_string()))
            .and_then(|t| {
                parse_litellm_catalog_json(&t)
                    .map_err(|e| format!("is not a LiteLLM price file ({e})"))
            }) {
            Ok(c) => {
                self.catalog_note = format!("{} models", c.len());
                self.catalog = c;
            }
            Err(e) => self.catalog_note = format!("the price file {e}"),
        }
    }

    fn spec(&self, member: &str) -> Option<&LitellmModelSpec> {
        self.catalog
            .get(member)
            .or_else(|| self.catalog.get(member.split_once('/')?.1))
    }

    /// Price of `provider/model`: the person's own entry, then free when it runs on this computer, then the price file.
    pub fn price(&self, cfg: &Config, member: &str) -> Option<Price> {
        let own = cfg.prices.get(member).or_else(|| {
            cfg.prices
                .iter()
                .filter(|(k, _)| k.ends_with('*') && matches(k, member))
                .max_by_key(|(k, _)| k.len())
                .map(|(_, p)| p)
        });
        if own.is_some() {
            return own.copied();
        }
        if cfg
            .provider(member.split('/').next().unwrap_or(""))
            .is_some_and(runs_here)
        {
            return Some(Price::default());
        }
        let s = self.spec(member)?;
        Some(Price {
            input: s.input_cost_per_token? * 1e6,
            output: s.output_cost_per_token.unwrap_or(0.0) * 1e6,
        })
    }

    /// Longest prompt of a model according to the price file.
    pub fn context(&self, member: &str) -> Option<u32> {
        self.spec(member)?
            .max_input_tokens
            .and_then(|n| u32::try_from(n).ok())
    }

    /// US dollars spent against a budget in its current period.
    pub fn spent(&self, b: &Budget) -> f64 {
        self.spent_on(b, &today())
    }

    fn spent_on(&self, b: &Budget, today: &str) -> f64 {
        let prefix = if b.period == Period::Day {
            today
        } else {
            &today[..7]
        };
        self.days
            .iter()
            .filter(|(d, _)| d.starts_with(prefix))
            .flat_map(|(_, clients)| clients)
            .filter(|(c, _)| {
                b.scope
                    .strip_prefix("client:")
                    .is_none_or(|n| n == c.as_str())
            })
            .flat_map(|(_, members)| members)
            .filter(|(m, _)| {
                b.scope
                    .strip_prefix("provider:")
                    .is_none_or(|p| m.split('/').next() == Some(p))
            })
            .map(|(_, r)| r.usd)
            .sum()
    }

    /// May `client` call `member` now? An error says why not; the router then tries the next model.
    pub fn check(&self, cfg: &Config, client: Option<&str>, member: &str) -> Result<(), String> {
        let provider = member.split('/').next().unwrap_or("");
        let mut in_force = cfg
            .budgets
            .iter()
            .filter(|b| match b.scope.split_once(':') {
                None => true,
                Some(("provider", p)) => p == provider,
                Some((_, name)) => client == Some(name),
            })
            .peekable();
        if in_force.peek().is_none() {
            return Ok(());
        }
        let price = self.price(cfg, member);
        if price.is_some_and(|p| p.is_free()) {
            return Ok(());
        }
        // SECURITY: no price means the limit cannot be kept, so the call is refused (CWE-636).
        price.ok_or_else(|| {
            format!("no price is known for {member}, and a spending limit applies; add its price")
        })?;
        if let Some(why) = &self.broken {
            return Err(why.clone());
        }
        for b in in_force {
            let spent = self.spent(b);
            if spent >= b.usd {
                let period = if b.period == Period::Day {
                    "daily"
                } else {
                    "monthly"
                };
                return Err(format!(
                    "the {period} spending limit of ${} for {} is used up (${spent:.2})",
                    b.usd, b.scope
                ));
            }
        }
        Ok(())
    }

    /// Books a finished call and saves the record. The caller must hold the only reference (mutex).
    pub fn book(
        &mut self,
        cfg: &Config,
        client: Option<&str>,
        member: &str,
        tokens_in: u64,
        tokens_out: u64,
    ) {
        if self.broken.is_some() {
            return; // never write over a record that could not be read
        }
        let price = self.price(cfg, member);
        let day = self.days.entry(today()).or_default();
        let rows: usize = day.values().map(BTreeMap::len).sum();
        let models = day.entry(client.unwrap_or("").to_string()).or_default();
        // SECURITY: bounded record (CWE-770). The provider stays right, so provider limits still count it.
        let key = if rows >= MAX_ROWS_PER_DAY && !models.contains_key(member) {
            format!("{}/(other)", member.split('/').next().unwrap_or(""))
        } else {
            member.to_string()
        };
        let r = models.entry(key).or_default();
        r.calls += 1;
        r.tokens_in = r.tokens_in.saturating_add(tokens_in);
        r.tokens_out = r.tokens_out.saturating_add(tokens_out);
        match price {
            Some(p) => r.usd += p.cost(tokens_in, tokens_out),
            None => r.unpriced += 1,
        }
        while self.days.len() > KEEP_DAYS {
            self.days.pop_first();
        }
        self.save();
    }

    fn save(&mut self) {
        let Some(p) = &self.path else { return };
        let tmp = p.with_extension("json.tmp");
        // A crash never leaves half a record: write beside it, then rename.
        let r = serde_json::to_string(&self.days)
            .map_err(std::io::Error::other)
            .and_then(|t| {
                p.parent()
                    .map_or(Ok(()), std::fs::create_dir_all)
                    .and_then(|()| std::fs::write(&tmp, t))
            })
            .and_then(|()| std::fs::rename(&tmp, p));
        if let Err(e) = r {
            // SECURITY: spending that cannot be written down would be forgotten at the next start: stop paid calls.
            self.broken = Some(format!("the spending record cannot be saved: {}", e.kind()));
        }
    }

    /// Counts a request of an app against its speed limit. The error is the number of seconds to wait.
    pub fn admit(&mut self, c: &Client) -> Result<(), u64> {
        if c.per_minute == 0 {
            return Ok(());
        }
        let (now, minute) = (Instant::now(), Duration::from_secs(60));
        let q = self.minute.entry(c.name.clone()).or_default();
        while q.front().is_some_and(|t| now.duration_since(*t) >= minute) {
            q.pop_front();
        }
        if q.len() >= c.per_minute as usize {
            let oldest = q.front().map_or(Duration::ZERO, |t| now.duration_since(*t));
            return Err((minute - oldest).as_secs() + 1);
        }
        q.push_back(now);
        Ok(())
    }

    pub fn started(&mut self, member: &str) {
        *self.active.entry(member.to_string()).or_default() += 1;
    }

    /// A call ended. `first_ms`: time to the first content, when there was any.
    pub fn ended(&mut self, member: &str, first_ms: Option<f64>) {
        if let Some(n) = self.active.get_mut(member) {
            *n -= 1;
            if *n == 0 {
                self.active.remove(member);
            }
        }
        if let Some(ms) = first_ms {
            // Moving average: a new measurement counts 30%, so one slow answer does not decide alone.
            let e = self.first_ms.entry(member.to_string()).or_insert(ms);
            *e = 0.7 * *e + 0.3 * ms;
        }
    }

    pub fn active(&self, member: &str) -> u32 {
        self.active.get(member).copied().unwrap_or(0)
    }

    pub fn first_ms(&self, member: &str) -> Option<f64> {
        self.first_ms.get(member).copied()
    }

    /// Notes whether a call worked. `true`: it failed `limit` times in a row, so the member should rest.
    pub fn outcome(&mut self, member: &str, ok: bool, limit: u32) -> bool {
        if ok || limit == 0 {
            self.failures.remove(member);
            return false;
        }
        let n = self.failures.entry(member.to_string()).or_default();
        *n += 1;
        let rest = *n >= limit;
        if rest {
            self.failures.remove(member);
        }
        rest
    }

    /// The spending page of the desktop app.
    pub fn snapshot(&self, cfg: &Config) -> Value {
        let budgets: Vec<Value> = cfg
            .budgets
            .iter()
            .map(|b| json!({"scope": b.scope, "period": b.period, "usd": b.usd, "spent": self.spent(b)}))
            .collect();
        let mut members: Vec<&str> = cfg
            .combos
            .iter()
            .flat_map(|c| &c.models)
            .map(|m| m.model())
            .collect();
        members.sort_unstable();
        members.dedup();
        let prices: BTreeMap<&str, Option<Price>> = members
            .into_iter()
            .map(|m| (m, self.price(cfg, m)))
            .collect();
        json!({"today": today(), "days": self.days, "budgets": budgets, "prices": prices, "price_file": self.catalog_note, "problem": self.broken})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(more: &str) -> Config {
        Config::from_json(&format!(
            r#"{{"providers":[{{"id":"here","format":"openai","base_url":"http://127.0.0.1:1/v1"}},{{"id":"far","format":"openai","base_url":"https://api.example/v1"}}]{more}}}"#
        ))
        .unwrap()
    }

    #[test]
    fn dates() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(951_782_400), "2000-02-29");
        assert_eq!(date(1_798_243_200), "2026-12-26");
        assert_eq!(date(1_798_761_599), "2026-12-31");
    }

    #[test]
    fn prices_come_from_the_person_then_this_computer_then_the_file() {
        let c = cfg(r#","prices":{"far/*":{"in":1,"out":2},"far/big*":{"in":10,"out":20}}"#);
        let l = Ledger {
            catalog: parse_litellm_catalog_json(
                r#"{"other":{"input_cost_per_token":0.000003,"output_cost_per_token":0.000015}}"#,
            )
            .unwrap(),
            ..Default::default()
        };
        assert_eq!(l.price(&c, "far/big-1").unwrap().input, 10.0);
        assert_eq!(l.price(&c, "far/x").unwrap().cost(1_000_000, 500_000), 2.0);
        assert!(l.price(&c, "here/x").unwrap().is_free());
        let p = l.price(&cfg(""), "far/other").unwrap();
        assert!((p.input - 3.0).abs() < 1e-9 && (p.output - 15.0).abs() < 1e-9);
        assert_eq!(l.price(&cfg(""), "far/unknown"), None);
    }

    #[test]
    fn a_look_alike_address_is_not_this_computer() {
        for (url, here) in [
            ("http://localhost:1/v1", true),
            ("http://[::1]:1/v1", true),
            ("http://localhost.evil.example/v1", false),
            ("http://127.0.0.1.evil.example", false),
        ] {
            let c = Config::from_json(&format!(
                r#"{{"providers":[{{"id":"x","format":"openai","base_url":"{url}"}}]}}"#
            ))
            .unwrap();
            assert_eq!(runs_here(&c.providers[0]), here, "{url}");
        }
    }

    #[test]
    fn limits_stop_paid_models_and_fail_closed() {
        let c = cfg(
            r#","prices":{"far/m":{"in":1,"out":1}},"budgets":[{"scope":"all","usd":1.0,"period":"day"},{"scope":"client:app","usd":0.1,"period":"month"}],"clients":[{"name":"app","key_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}]"#,
        );
        let mut l = Ledger::default();
        l.check(&c, None, "far/m").unwrap();
        assert!(l
            .check(&c, None, "far/nobody-knows")
            .unwrap_err()
            .contains("no price"));
        l.book(&c, Some("app"), "far/m", 100_000, 0);
        l.check(&c, None, "far/m").unwrap();
        assert!(l
            .check(&c, Some("app"), "far/m")
            .unwrap_err()
            .contains("client:app"));
        l.book(&c, None, "far/m", 900_000, 0);
        assert!(l.check(&c, None, "far/m").unwrap_err().contains("daily"));
        // Free models on this computer keep working.
        l.check(&c, Some("app"), "here/m").unwrap();
        l = Ledger {
            broken: Some("damaged".into()),
            ..Default::default()
        };
        assert!(l.check(&c, None, "far/m").is_err());
        l.check(&c, None, "here/m").unwrap();
    }

    #[test]
    fn periods_and_scopes_add_up() {
        let mut l = Ledger::default();
        for (d, usd) in [
            ("2026-11-30", 1.0),
            ("2026-12-01", 2.0),
            ("2026-12-26", 4.0),
        ] {
            l.days
                .entry(d.into())
                .or_default()
                .entry("a".into())
                .or_default()
                .insert(
                    "far/m".into(),
                    Row {
                        usd,
                        ..Default::default()
                    },
                );
        }
        let b = |scope: &str, period| Budget {
            scope: scope.into(),
            usd: 1.0,
            period,
        };
        assert_eq!(l.spent_on(&b("all", Period::Month), "2026-12-26"), 6.0);
        assert_eq!(
            l.spent_on(&b("provider:far", Period::Day), "2026-12-26"),
            4.0
        );
        assert_eq!(
            l.spent_on(&b("provider:fa", Period::Day), "2026-12-26"),
            0.0
        );
        assert_eq!(l.spent_on(&b("client:b", Period::Month), "2026-12-26"), 0.0);
    }

    #[test]
    fn a_damaged_record_is_never_overwritten() {
        let dir = std::env::temp_dir().join(crate::translate::rand_id("r9-spend-"));
        std::fs::create_dir_all(&dir).unwrap();
        let (conf, rec) = (dir.join("router9.json"), dir.join("router9-spend.json"));
        let c = cfg(
            r#","prices":{"far/m":{"in":1,"out":1}},"budgets":[{"scope":"all","usd":1,"period":"day"}]"#,
        );
        Ledger::open(&c, Some(&conf)).book(&c, None, "far/m", 1_000_000, 0);
        // A restart remembers what was spent.
        assert!(Ledger::open(&c, Some(&conf))
            .check(&c, None, "far/m")
            .is_err());
        std::fs::write(&rec, "{oops").unwrap();
        let mut l = Ledger::open(&c, Some(&conf));
        assert!(l.check(&c, None, "far/m").unwrap_err().contains("damaged"));
        l.book(&c, None, "far/m", 1, 1);
        assert_eq!(std::fs::read_to_string(&rec).unwrap(), "{oops");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keys_models_and_speed() {
        let key = new_key().unwrap();
        assert!(key.len() == 67 && key != new_key().unwrap());
        let c = Client {
            name: "app".into(),
            key_sha256: key_hash(&key),
            models: vec!["fast".into(), "far/*".into()],
            per_minute: 2,
        };
        assert_eq!(
            client_for(std::slice::from_ref(&c), &key).unwrap().name,
            "app"
        );
        assert!(client_for(std::slice::from_ref(&c), "r9-wrong").is_none());
        // The stored hash is not a key.
        assert!(client_for(std::slice::from_ref(&c), &c.key_sha256).is_none());
        assert!(
            c.may_use("fast") && c.may_use("far/x") && !c.may_use("faster") && !c.may_use("near/x")
        );
        let mut l = Ledger::default();
        assert!(l.admit(&c).is_ok() && l.admit(&c).is_ok());
        assert!((59..=60).contains(&l.admit(&c).unwrap_err()));
    }

    #[test]
    fn three_failures_in_a_row_ask_for_a_rest() {
        let mut l = Ledger::default();
        assert!(!l.outcome("m", false, 3) && !l.outcome("m", false, 3));
        l.outcome("m", true, 3);
        assert!(!l.outcome("m", false, 3) && !l.outcome("m", false, 3) && l.outcome("m", false, 3));
        assert!(!l.outcome("m", false, 0));
    }
}
