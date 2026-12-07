// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_traps.rs
// @security NIST SP 800-53 SI-10 / SI-7 / SC-13 / SC-39, NIST SSDF PW.5, OWASP ASVS L2 V5.1 / V5.3,
//           CWE-20 / CWE-22 / CWE-89 / CWE-190 / CWE-208 / CWE-400 / CWE-1333
// Purpose: Fourth mode Domain IX `<COMPUTE_TRAP>` co-processors and sampler controls
//          (2026-12-07, opt-in file). Each trap is a deterministic host function the
//          `H_compute_trap` port hands a payload to:
//            - hash / encoding trap: SHA-256, BLAKE3, Base64, hex, URL-encode (CAP-331)
//            - calendar, ISO-8601 duration, UTC-offset and cron solver (CAP-332)
//            - regex / glob compile + counterexample verifier + example synthesis (CAP-333)
//            - SQLite schema + `EXPLAIN QUERY PLAN` verification (CAP-344)
//            - RFC 6902 JSON Patch over RFC 6901 pointers, atomic (CAP-345)
//            - constant-time / side-channel linter (CWE-208) (CAP-347)
//            - workspace path / symbol completion mask (CAP-350)
//            - symbolic differentiation + tensor shape checker (CAP-351)
//            - counterfactual "what would flip this decision" explainer (CAP-353)
//            - Mermaid / Graphviz DOT / Vega-Lite syntax verifier (CAP-355)
//            - bounded pipeline of traps (CAP-357)
//            - Mirostat v2 and DRY samplers (CAP-341, CAP-342)
//            - seeded UCB1 MCTS over latent vectors (CAP-359)
// Inputs:  model-proposed payloads (UNTRUSTED).
// Outputs: exact results or typed errors.
// Security controls:
//   - CWE-20 / CWE-400: length, count, depth and iteration caps on every input.
//   - CWE-1333: regexes run on the linear-time `regex` engine with size and nest limits.
//   - CWE-89 / CWE-73: SQL is only prepared and EXPLAINed in a private in-memory
//     database; schema statements are allow-listed to CREATE TABLE / INDEX / VIEW (no
//     ATTACH, no VACUUM INTO, no triggers), DEFENSIVE mode on; the query is never run.
//   - CWE-327: hashes come from vetted crates (`sha2`, `blake3`), never home-made.
// Dependencies: `sha2`, `blake3` (=1.8.9, pure Rust build, added 2026-12-07 for CAP-331;
//          OSV query 2026-12-07: no advisories), `base64` 0.22.1, `regex`, `rusqlite`
//          (workspace pin, bundled SQLite), `serde_json`.
// =============================================================================

use crate::error::{Result, RuntimeError};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

// =============================================================================
// CAP-331: hash and encoding trap
// =============================================================================

/// Operations of the hash / encoding trap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashOp {
    Sha256,
    Blake3,
    Base64Encode,
    Base64Decode,
    HexEncode,
    HexDecode,
    UrlEncode,
    UrlDecode,
    ByteLength,
}

/// Largest trap input (1 MiB). SECURITY: CWE-400.
pub const MAX_HASH_INPUT: usize = 1 << 20;

/// Runs one hash / encoding operation on `input` bytes and returns text.
/// Decoders refuse malformed input instead of guessing.
pub fn hash_trap(op: HashOp, input: &[u8]) -> Result<String> {
    if input.len() > MAX_HASH_INPUT {
        return Err(bad("hash trap input above 1 MiB"));
    }
    let as_text = || std::str::from_utf8(input).map_err(|_| bad("input is not UTF-8"));
    Ok(match op {
        HashOp::Sha256 => hex::encode(Sha256::digest(input)),
        HashOp::Blake3 => blake3::hash(input).to_hex().to_string(),
        HashOp::Base64Encode => base64::engine::general_purpose::STANDARD.encode(input),
        HashOp::Base64Decode => {
            let raw = base64::engine::general_purpose::STANDARD
                .decode(input)
                .map_err(|_| bad("invalid base64"))?;
            String::from_utf8(raw).map_err(|_| bad("decoded bytes are not UTF-8"))?
        }
        HashOp::HexEncode => hex::encode(input),
        HashOp::HexDecode => String::from_utf8(hex::decode(input).map_err(|_| bad("invalid hex"))?)
            .map_err(|_| bad("decoded bytes are not UTF-8"))?,
        HashOp::UrlEncode => {
            // RFC 3986: unreserved characters stay, everything else is %XX (upper-case hex).
            let mut s = String::new();
            for &b in input {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                    s.push(b as char);
                } else {
                    s.push_str(&format!("%{b:02X}"));
                }
            }
            s
        }
        HashOp::UrlDecode => {
            let t = as_text()?.as_bytes();
            let mut out = Vec::new();
            let mut i = 0;
            while i < t.len() {
                if t[i] == b'%' {
                    let h = t
                        .get(i + 1..i + 3)
                        .ok_or_else(|| bad("truncated %-escape"))?;
                    out.push(
                        u8::from_str_radix(
                            std::str::from_utf8(h).map_err(|_| bad("bad escape"))?,
                            16,
                        )
                        .map_err(|_| bad("bad %-escape"))?,
                    );
                    i += 3;
                } else {
                    out.push(t[i]);
                    i += 1;
                }
            }
            String::from_utf8(out).map_err(|_| bad("decoded bytes are not UTF-8"))?
        }
        HashOp::ByteLength => input.len().to_string(),
    })
}

// =============================================================================
// CAP-332: calendar, durations, UTC offsets, cron
// =============================================================================

/// Days since 1970-01-01 for a proleptic Gregorian date (H. Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`].
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

pub fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

pub fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
    }
}

/// 0 = Sunday .. 6 = Saturday.
pub fn weekday(days: i64) -> u32 {
    (days + 4).rem_euclid(7) as u32
}

fn num(s: &str, lo: i64, hi: i64) -> Result<i64> {
    if s.is_empty() || s.len() > 6 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad(format!("'{s}' is not a number")));
    }
    let v: i64 = s.parse().map_err(|_| bad("number"))?;
    if !(lo..=hi).contains(&v) {
        return Err(bad(format!("{v} outside {lo}..={hi}")));
    }
    Ok(v)
}

/// Parses `YYYY-MM-DDTHH:MM:SS` followed by `Z` or `±HH:MM`; returns Unix seconds (UTC).
pub fn parse_rfc3339(s: &str) -> Result<i64> {
    if s.len() < 20 || s.len() > 25 || !s.is_ascii() {
        return Err(bad("timestamp must be YYYY-MM-DDTHH:MM:SS(Z|+HH:MM)"));
    }
    let (y, mo, d) = (
        num(&s[0..4], 0, 9999)?,
        num(&s[5..7], 1, 12)? as u32,
        num(&s[8..10], 1, 31)? as u32,
    );
    if &s[4..5] != "-"
        || &s[7..8] != "-"
        || !matches!(&s[10..11], "T" | "t")
        || &s[13..14] != ":"
        || &s[16..17] != ":"
    {
        return Err(bad("timestamp separators"));
    }
    if d > days_in_month(y, mo) {
        return Err(bad("day does not exist in that month"));
    }
    let (h, mi, se) = (
        num(&s[11..13], 0, 23)?,
        num(&s[14..16], 0, 59)?,
        num(&s[17..19], 0, 59)?,
    );
    let off = match &s[19..] {
        "Z" | "z" => 0,
        o if o.len() == 6 && (o.starts_with('+') || o.starts_with('-')) && &o[3..4] == ":" => {
            let v = num(&o[1..3], 0, 23)? * 3600 + num(&o[4..6], 0, 59)? * 60;
            if o.starts_with('-') {
                -v
            } else {
                v
            }
        }
        _ => return Err(bad("bad UTC offset")),
    };
    Ok(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se - off)
}

/// Formats Unix seconds as `YYYY-MM-DDTHH:MM:SS±HH:MM` at a fixed UTC offset (seconds).
pub fn format_at_offset(unix: i64, offset_secs: i64) -> Result<String> {
    if offset_secs.abs() > 24 * 3600 || offset_secs % 60 != 0 {
        return Err(bad("offset must be whole minutes within ±24h"));
    }
    let t = unix + offset_secs;
    let (y, m, d) = civil_from_days(t.div_euclid(86_400));
    let sod = t.rem_euclid(86_400);
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let o = offset_secs.abs();
    let tz = if offset_secs == 0 {
        "Z".to_string()
    } else {
        format!("{sign}{:02}:{:02}", o / 3600, (o % 3600) / 60)
    };
    Ok(format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}{tz}",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    ))
}

/// An ISO-8601 duration `PnYnMnWnDTnHnMnS` (integers only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsoDuration {
    pub years: i64,
    pub months: i64,
    pub days: i64,
    pub seconds: i64,
}

impl IsoDuration {
    pub fn parse(s: &str) -> Result<Self> {
        let body = s
            .strip_prefix('P')
            .ok_or_else(|| bad("duration must start with P"))?;
        if body.is_empty() || s.len() > 64 {
            return Err(bad("empty or overlong duration"));
        }
        let mut d = Self::default();
        let mut in_time = false;
        let mut n = String::new();
        let mut seen: Vec<String> = Vec::new();
        for c in body.chars() {
            match c {
                '0'..='9' => n.push(c),
                'T' if !in_time && n.is_empty() => in_time = true,
                u => {
                    let key = format!("{}{u}", if in_time { "T" } else { "" });
                    if n.is_empty() || seen.contains(&key) {
                        return Err(bad("bad or repeated duration field"));
                    }
                    seen.push(key);
                    let v = num(&n, 0, 99_999)?;
                    n.clear();
                    match (in_time, u) {
                        (false, 'Y') => d.years = v,
                        (false, 'M') => d.months = v,
                        (false, 'W') => d.days += v * 7,
                        (false, 'D') => d.days += v,
                        (true, 'H') => d.seconds += v * 3600,
                        (true, 'M') => d.seconds += v * 60,
                        (true, 'S') => d.seconds += v,
                        _ => return Err(bad("unknown duration designator")),
                    }
                }
            }
        }
        // A duration needs at least one field, and a `T` needs at least one time field.
        if !n.is_empty() || seen.is_empty() || (in_time && !seen.iter().any(|k| k.starts_with('T')))
        {
            return Err(bad(
                "number without designator, empty duration or empty time part",
            ));
        }
        Ok(d)
    }

    /// Adds the duration to a UTC instant: years and months first (day clamped to the
    /// month's last day, as `2024-01-31 + P1M = 2024-02-29`), then days and seconds.
    pub fn add_to(&self, unix: i64) -> i64 {
        let day = unix.div_euclid(86_400);
        let sod = unix.rem_euclid(86_400);
        let (y, m, d) = civil_from_days(day);
        let total_m = y * 12 + (m as i64 - 1) + self.years * 12 + self.months;
        let (ny, nm) = (total_m.div_euclid(12), (total_m.rem_euclid(12) + 1) as u32);
        let nd = d.min(days_in_month(ny, nm));
        (days_from_civil(ny, nm, nd) + self.days) * 86_400 + sod + self.seconds
    }
}

/// A parsed 5-field cron expression (minute hour day-of-month month day-of-week).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    minutes: BTreeSet<u32>,
    hours: BTreeSet<u32>,
    dom: BTreeSet<u32>,
    months: BTreeSet<u32>,
    dow: BTreeSet<u32>,
    dom_star: bool,
    dow_star: bool,
}

fn cron_field(f: &str, lo: u32, hi: u32, names: &[&str]) -> Result<(BTreeSet<u32>, bool)> {
    let mut set = BTreeSet::new();
    let lookup = |t: &str| -> Result<u32> {
        if let Some(i) = names.iter().position(|n| n.eq_ignore_ascii_case(t)) {
            return Ok(lo + i as u32);
        }
        Ok(num(t, lo as i64, hi as i64)? as u32)
    };
    for part in f.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => (r, num(s, 1, hi as i64)? as u32),
            None => (part, 1),
        };
        let (a, b) = if range == "*" {
            (lo, hi)
        } else if let Some((x, y)) = range.split_once('-') {
            (lookup(x)?, lookup(y)?)
        } else {
            let v = lookup(range)?;
            (v, if part.contains('/') { hi } else { v })
        };
        if a > b {
            return Err(bad("cron range goes backwards"));
        }
        set.extend((a..=b).step_by(step as usize));
    }
    Ok((set, f == "*"))
}

impl Cron {
    /// Parses standard 5-field cron (lists, ranges, steps, `*`, JAN..DEC, SUN..SAT, 7 = Sunday).
    pub fn parse(expr: &str) -> Result<Self> {
        let f: Vec<&str> = expr.split_whitespace().collect();
        if f.len() != 5 || expr.len() > 256 {
            return Err(bad("cron needs exactly 5 fields"));
        }
        const MON: &[&str] = &[
            "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
        ];
        const DOW: &[&str] = &["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];
        let (minutes, _) = cron_field(f[0], 0, 59, &[])?;
        let (hours, _) = cron_field(f[1], 0, 23, &[])?;
        let (dom, dom_star) = cron_field(f[2], 1, 31, &[])?;
        let (months, _) = cron_field(f[3], 1, 12, MON)?;
        let (mut dow, dow_star) = cron_field(f[4], 0, 7, DOW)?;
        if dow.remove(&7) {
            dow.insert(0);
        }
        Ok(Self {
            minutes,
            hours,
            dom,
            months,
            dow,
            dom_star,
            dow_star,
        })
    }

    fn day_matches(&self, days: i64) -> bool {
        let (_, m, d) = civil_from_days(days);
        if !self.months.contains(&m) {
            return false;
        }
        let a = self.dom.contains(&d);
        let b = self.dow.contains(&weekday(days));
        // Vixie cron: when both day fields are restricted, either may match.
        match (self.dom_star, self.dow_star) {
            (true, true) => true,
            (true, false) => b,
            (false, true) => a,
            (false, false) => a || b,
        }
    }

    /// Whether the minute starting at `unix` (UTC) fires.
    pub fn matches(&self, unix: i64) -> bool {
        let sod = unix.rem_euclid(86_400);
        self.day_matches(unix.div_euclid(86_400))
            && self.hours.contains(&((sod / 3600) as u32))
            && self.minutes.contains(&(((sod % 3600) / 60) as u32))
    }

    /// First fire time strictly after `unix` (UTC), searching at most 8 years ahead.
    pub fn next_after(&self, unix: i64) -> Option<i64> {
        let start = (unix.div_euclid(60) + 1) * 60;
        let mut day = start.div_euclid(86_400);
        let mut first = true;
        for _ in 0..(366 * 8) {
            if self.day_matches(day) {
                let min_sod = if first { start.rem_euclid(86_400) } else { 0 };
                for &h in &self.hours {
                    for &m in &self.minutes {
                        let sod = (h * 3600 + m * 60) as i64;
                        if sod >= min_sod {
                            return Some(day * 86_400 + sod);
                        }
                    }
                }
            }
            first = false;
            day += 1;
        }
        None
    }
}

// =============================================================================
// CAP-333: regex / glob verifier and synthesis
// =============================================================================

/// Result of checking a model-proposed pattern against labelled samples.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegexVerdict {
    pub ok: bool,
    /// Positive samples the pattern does not fully match.
    pub missed_positives: Vec<String>,
    /// Negative samples the pattern wrongly matches.
    pub matched_negatives: Vec<String>,
}

fn compile_full(pattern: &str) -> Result<regex::Regex> {
    if pattern.len() > 4096 {
        return Err(bad("pattern above 4 KiB"));
    }
    // SECURITY: linear-time engine with compiled-size and nesting caps (CWE-1333, CWE-400).
    regex::RegexBuilder::new(&format!("^(?:{pattern})$"))
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .nest_limit(64)
        .build()
        .map_err(|e| bad(format!("pattern does not compile: {e}")))
}

/// Compiles `pattern` (full-match semantics) and checks every sample.
pub fn verify_regex(pattern: &str, positives: &[&str], negatives: &[&str]) -> Result<RegexVerdict> {
    if positives.len() + negatives.len() > 10_000 {
        return Err(bad("too many samples"));
    }
    let re = compile_full(pattern)?;
    let missed_positives: Vec<String> = positives
        .iter()
        .filter(|s| !re.is_match(s))
        .map(|s| s.to_string())
        .collect();
    let matched_negatives: Vec<String> = negatives
        .iter()
        .filter(|s| re.is_match(s))
        .map(|s| s.to_string())
        .collect();
    Ok(RegexVerdict {
        ok: missed_positives.is_empty() && matched_negatives.is_empty(),
        missed_positives,
        matched_negatives,
    })
}

/// Translates a glob (`*`, `?`, `**`, `[a-z]`, `[!x]`, `{a,b}`) into an anchored-ready regex.
/// `*` and `?` never cross `/`; `**/` matches zero or more directories.
pub fn glob_to_regex(glob: &str) -> Result<String> {
    if glob.len() > 1024 {
        return Err(bad("glob above 1 KiB"));
    }
    let c: Vec<char> = glob.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    let mut brace = 0usize;
    while i < c.len() {
        match c[i] {
            '*' if c.get(i + 1) == Some(&'*') => {
                if c.get(i + 2) == Some(&'/') {
                    out.push_str("(?:[^/]*/)*");
                    i += 3;
                } else {
                    out.push_str(".*");
                    i += 2;
                }
                continue;
            }
            '*' => out.push_str("[^/]*"),
            '?' => out.push_str("[^/]"),
            '[' => {
                let close = c[i + 1..]
                    .iter()
                    .position(|&x| x == ']')
                    .ok_or_else(|| bad("unclosed ["))?
                    + i
                    + 1;
                let mut cls: String = c[i + 1..close].iter().collect();
                if cls.is_empty() {
                    return Err(bad("empty character class"));
                }
                if let Some(rest) = cls.strip_prefix('!') {
                    cls = format!("^{rest}");
                }
                out.push('[');
                out.push_str(&cls.replace('\\', "\\\\").replace('[', "\\["));
                out.push(']');
                i = close;
            }
            '{' => {
                brace += 1;
                out.push_str("(?:");
            }
            ',' if brace > 0 => out.push('|'),
            '}' if brace > 0 => {
                brace -= 1;
                out.push(')');
            }
            ch => out.push_str(&regex::escape(&ch.to_string())),
        }
        i += 1;
    }
    if brace != 0 {
        return Err(bad("unclosed {"));
    }
    Ok(out)
}

fn char_class(ch: char) -> &'static str {
    if ch.is_ascii_digit() {
        "\\d"
    } else if ch.is_ascii_lowercase() {
        "[a-z]"
    } else if ch.is_ascii_uppercase() {
        "[A-Z]"
    } else {
        ""
    }
}

/// Synthesises a pattern consistent with every example: first a class-generalised
/// pattern (`\d{2,4}-[a-z]{3}`), checked against the negatives; if that is too broad,
/// the exact alternation of the positives. The result is always verified before return.
pub fn synthesize_regex(positives: &[&str], negatives: &[&str]) -> Result<String> {
    if positives.is_empty() || positives.len() > 1000 {
        return Err(bad("need 1..1000 positive examples"));
    }
    if positives.iter().any(|p| negatives.contains(p)) {
        return Err(bad("an example is both positive and negative"));
    }
    // Run-length class tokens per example: (class-or-literal, count).
    let toks = |s: &str| -> Vec<(String, usize)> {
        let mut v: Vec<(String, usize)> = Vec::new();
        for ch in s.chars() {
            let k = match char_class(ch) {
                "" => regex::escape(&ch.to_string()),
                c => c.to_string(),
            };
            match v.last_mut() {
                Some((lk, n)) if *lk == k => *n += 1,
                _ => v.push((k, 1)),
            }
        }
        v
    };
    let all: Vec<Vec<(String, usize)>> = positives.iter().map(|p| toks(p)).collect();
    let shape_same = all
        .iter()
        .all(|t| t.len() == all[0].len() && t.iter().zip(&all[0]).all(|(a, b)| a.0 == b.0));
    if shape_same {
        let mut pat = String::new();
        for (k, (cls, _)) in all[0].iter().enumerate() {
            let lo = all.iter().map(|t| t[k].1).min().unwrap_or(1);
            let hi = all.iter().map(|t| t[k].1).max().unwrap_or(1);
            pat.push_str(cls);
            if lo == hi {
                if lo > 1 {
                    pat.push_str(&format!("{{{lo}}}"));
                }
            } else {
                pat.push_str(&format!("{{{lo},{hi}}}"));
            }
        }
        if verify_regex(&pat, positives, negatives)?.ok {
            return Ok(pat);
        }
    }
    let alt = positives
        .iter()
        .map(|p| regex::escape(p))
        .collect::<Vec<_>>()
        .join("|");
    if verify_regex(&alt, positives, negatives)?.ok {
        Ok(alt)
    } else {
        Err(bad("no consistent pattern"))
    }
}

// =============================================================================
// CAP-344: SQL schema + EXPLAIN QUERY PLAN trap
// =============================================================================

/// What the SQL trap found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlVerdict {
    /// Query prepares against the schema and is read-only.
    pub ok: bool,
    pub error: Option<String>,
    /// `EXPLAIN QUERY PLAN` detail lines.
    pub plan: Vec<String>,
    /// Tables read by a full scan (no index).
    pub full_scans: Vec<String>,
    /// Indexes the plan uses.
    pub indexes_used: Vec<String>,
}

fn strip_sql_comments_lead(s: &str) -> &str {
    let mut t = s.trim_start();
    loop {
        if let Some(r) = t.strip_prefix("--") {
            t = r.split_once('\n').map(|x| x.1).unwrap_or("").trim_start();
        } else if let Some(r) = t.strip_prefix("/*") {
            t = r.split_once("*/").map(|x| x.1).unwrap_or("").trim_start();
        } else {
            return t;
        }
    }
}

/// Builds `schema_sql` in a private in-memory database and verifies `query` with
/// `EXPLAIN QUERY PLAN`. The query itself is never executed.
pub fn verify_sql_query(schema_sql: &str, query: &str) -> Result<SqlVerdict> {
    use rusqlite::fallible_iterator::FallibleIterator;
    if schema_sql.len() > 256 * 1024 || query.len() > 64 * 1024 {
        return Err(bad("schema or query too large"));
    }
    let conn = rusqlite::Connection::open_in_memory().map_err(|e| bad(e.to_string()))?;
    // SECURITY: defensive mode blocks writable_schema tricks and shadow-table writes (CWE-20).
    let _ = conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true);
    let _ = conn.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER,
        false,
    );
    let mut batch = rusqlite::Batch::new(&conn, schema_sql);
    let mut n = 0;
    while let Some(mut stmt) = batch.next().map_err(|e| bad(format!("schema: {e}")))? {
        n += 1;
        if n > 512 {
            return Err(bad("schema has too many statements"));
        }
        let sql = stmt.expanded_sql().unwrap_or_default();
        let head = strip_sql_comments_lead(&sql).to_ascii_uppercase();
        // SECURITY: allow-list; ATTACH / VACUUM INTO / PRAGMA / triggers could touch files or state (CWE-73).
        let allowed = [
            "CREATE TABLE",
            "CREATE INDEX",
            "CREATE UNIQUE INDEX",
            "CREATE VIEW",
        ]
        .iter()
        .any(|p| head.starts_with(p));
        if !allowed {
            return Err(bad("schema may only contain CREATE TABLE / INDEX / VIEW"));
        }
        stmt.execute([]).map_err(|e| bad(format!("schema: {e}")))?;
    }
    let mut v = SqlVerdict {
        ok: false,
        error: None,
        plan: vec![],
        full_scans: vec![],
        indexes_used: vec![],
    };
    let stmt = match conn.prepare(query) {
        Ok(s) => s,
        Err(e) => {
            v.error = Some(e.to_string());
            return Ok(v);
        }
    };
    if !stmt.readonly() {
        v.error = Some("query is not read-only".into());
        return Ok(v);
    }
    drop(stmt);
    let mut plan = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {query}"))
        .map_err(|e| bad(e.to_string()))?;
    let rows = plan
        .query_map([], |r| r.get::<_, String>(3))
        .map_err(|e| bad(e.to_string()))?;
    for r in rows {
        let d = r.map_err(|e| bad(e.to_string()))?;
        if let Some(t) = d.strip_prefix("SCAN ") {
            let table = t.split_whitespace().next().unwrap_or("").to_string();
            if !d.contains("USING INDEX") && !d.contains("USING COVERING INDEX") {
                v.full_scans.push(table);
            }
        }
        if let Some(p) = d.find("USING ").map(|i| &d[i..]) {
            if let Some(ix) = p.split("INDEX ").nth(1) {
                v.indexes_used
                    .push(ix.split_whitespace().next().unwrap_or("").to_string());
            }
        }
        v.plan.push(d);
    }
    v.ok = true;
    Ok(v)
}

// =============================================================================
// CAP-345: RFC 6902 JSON Patch
// =============================================================================

fn pointer_tokens(ptr: &str) -> Result<Vec<String>> {
    if ptr.is_empty() {
        return Ok(vec![]);
    }
    let rest = ptr
        .strip_prefix('/')
        .ok_or_else(|| bad("JSON pointer must start with /"))?;
    rest.split('/')
        .map(|t| {
            // RFC 6901: ~1 -> /, then ~0 -> ~; any other ~ escape is invalid.
            if t.match_indices('~')
                .any(|(i, _)| !matches!(t.as_bytes().get(i + 1), Some(b'0') | Some(b'1')))
            {
                return Err(bad("invalid ~ escape in JSON pointer"));
            }
            Ok(t.replace("~1", "/").replace("~0", "~"))
        })
        .collect()
}

fn array_index(tok: &str, len: usize, allow_end: bool) -> Result<usize> {
    if tok == "-" && allow_end {
        return Ok(len);
    }
    if tok.is_empty()
        || (tok.len() > 1 && tok.starts_with('0'))
        || !tok.bytes().all(|b| b.is_ascii_digit())
        || tok.len() > 10
    {
        return Err(bad(format!("bad array index '{tok}'")));
    }
    let i: usize = tok.parse().map_err(|_| bad("index"))?;
    if i > len || (!allow_end && i == len) {
        return Err(bad("array index out of range"));
    }
    Ok(i)
}

fn get_ptr<'a>(doc: &'a Value, toks: &[String]) -> Result<&'a Value> {
    let mut cur = doc;
    for t in toks {
        cur = match cur {
            Value::Object(m) => m
                .get(t)
                .ok_or_else(|| bad(format!("path member '{t}' missing")))?,
            Value::Array(a) => &a[array_index(t, a.len(), false)?],
            _ => return Err(bad("path goes through a scalar")),
        };
    }
    Ok(cur)
}

fn parent_mut<'a>(doc: &'a mut Value, toks: &[String]) -> Result<&'a mut Value> {
    let mut cur = doc;
    for t in &toks[..toks.len() - 1] {
        cur = match cur {
            Value::Object(m) => m
                .get_mut(t)
                .ok_or_else(|| bad(format!("path member '{t}' missing")))?,
            Value::Array(a) => {
                let i = array_index(t, a.len(), false)?;
                &mut a[i]
            }
            _ => return Err(bad("path goes through a scalar")),
        };
    }
    Ok(cur)
}

fn add_at(doc: &mut Value, toks: &[String], v: Value) -> Result<()> {
    if toks.is_empty() {
        *doc = v;
        return Ok(());
    }
    let last = &toks[toks.len() - 1];
    match parent_mut(doc, toks)? {
        Value::Object(m) => {
            m.insert(last.clone(), v);
        }
        Value::Array(a) => {
            let i = array_index(last, a.len(), true)?;
            a.insert(i, v);
        }
        _ => return Err(bad("add target parent is a scalar")),
    }
    Ok(())
}

fn remove_at(doc: &mut Value, toks: &[String]) -> Result<Value> {
    if toks.is_empty() {
        return Err(bad("cannot remove the whole document"));
    }
    let last = &toks[toks.len() - 1];
    match parent_mut(doc, toks)? {
        Value::Object(m) => m.remove(last).ok_or_else(|| bad("remove target missing")),
        Value::Array(a) => {
            let i = array_index(last, a.len(), false)?;
            Ok(a.remove(i))
        }
        _ => Err(bad("remove target parent is a scalar")),
    }
}

/// Applies an RFC 6902 patch atomically: on any failing operation (including a failed
/// `test`) the original document is returned untouched as an error.
pub fn apply_json_patch(doc: &Value, patch: &Value) -> Result<Value> {
    let ops = patch
        .as_array()
        .ok_or_else(|| bad("patch must be an array"))?;
    if ops.len() > 10_000 {
        return Err(bad("patch has too many operations"));
    }
    let mut d = doc.clone();
    for (k, op) in ops.iter().enumerate() {
        let o = op
            .as_object()
            .ok_or_else(|| bad(format!("op {k} is not an object")))?;
        let name = o
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| bad(format!("op {k} lacks op")))?;
        let path = pointer_tokens(
            o.get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| bad(format!("op {k} lacks path")))?,
        )?;
        let value = || {
            o.get("value")
                .cloned()
                .ok_or_else(|| bad(format!("op {k} lacks value")))
        };
        let from = || -> Result<Vec<String>> {
            pointer_tokens(
                o.get("from")
                    .and_then(Value::as_str)
                    .ok_or_else(|| bad(format!("op {k} lacks from")))?,
            )
        };
        match name {
            "add" => add_at(&mut d, &path, value()?)?,
            "remove" => {
                remove_at(&mut d, &path)?;
            }
            "replace" => {
                get_ptr(&d, &path)?;
                if path.is_empty() {
                    d = value()?;
                } else {
                    remove_at(&mut d, &path)?;
                    add_at(&mut d, &path, value()?)?;
                }
            }
            "move" => {
                let f = from()?;
                if path.len() > f.len() && path[..f.len()] == f[..] {
                    return Err(bad("cannot move a value into its own child"));
                }
                let v = remove_at(&mut d, &f)?;
                add_at(&mut d, &path, v)?;
            }
            "copy" => {
                let v = get_ptr(&d, &from()?)?.clone();
                add_at(&mut d, &path, v)?;
            }
            "test" => {
                if get_ptr(&d, &path)? != &value()? {
                    return Err(bad(format!("test op {k} failed")));
                }
            }
            other => return Err(bad(format!("unknown op '{other}'"))),
        }
    }
    Ok(d)
}

// =============================================================================
// CAP-347: constant-time / side-channel linter (CWE-208)
// =============================================================================

/// One finding of the side-channel linter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtFinding {
    pub line: usize,
    pub rule: String,
    pub snippet: String,
}

const SECRET_WORDS: &[&str] = &[
    "mac",
    "tag",
    "hmac",
    "signature",
    "sig",
    "digest",
    "token",
    "secret",
    "password",
    "passwd",
    "key",
    "nonce",
    "otp",
    "hash",
];

fn secretish(ident: &str) -> bool {
    let l = ident.to_ascii_lowercase();
    l.split(|c: char| c == '_' || c == '.')
        .any(|w| SECRET_WORDS.contains(&w))
}

/// Flags, in Rust/C-like code: `==`/`!=` or `memcmp`/`.eq(`/`starts_with` on
/// secret-named operands; `if`/`match` branching on a secret; table lookups indexed by
/// a secret. Code inside string literals and comments is ignored. Calls to known
/// constant-time helpers (`ct_eq`, `constant_time_eq`, `verify_slices_are_equal`,
/// `ConstantTimeEq`) are accepted.
pub fn lint_constant_time(src: &str) -> Result<Vec<CtFinding>> {
    use crate::fourth_mode_typed_output::{tokenize_rust_like, TokKind};
    let toks = tokenize_rust_like(src)?;
    let sig: Vec<(usize, &str)> = toks
        .iter()
        .filter(|t| {
            !matches!(
                t.kind,
                TokKind::Whitespace | TokKind::Comment | TokKind::Literal
            )
        })
        .map(|t| (t.start, &src[t.start..t.end]))
        .collect();
    let line_of = |pos: usize| src[..pos].matches('\n').count() + 1;
    let mut out = Vec::new();
    let mut push = |pos: usize, rule: &str| {
        let ln = line_of(pos);
        let snippet = src
            .lines()
            .nth(ln - 1)
            .unwrap_or("")
            .trim()
            .chars()
            .take(120)
            .collect();
        if !out
            .iter()
            .any(|f: &CtFinding| f.line == ln && f.rule == rule)
        {
            out.push(CtFinding {
                line: ln,
                rule: rule.into(),
                snippet,
            });
        }
    };
    for k in 0..sig.len() {
        let (pos, t) = sig[k];
        let prev = |n: usize| k.checked_sub(n).map(|i| sig[i].1).unwrap_or("");
        let next = |n: usize| sig.get(k + n).map(|x| x.1).unwrap_or("");
        // `==` / `!=` are two punct tokens.
        if (t == "=" || t == "!")
            && next(1) == "="
            && !matches!(prev(1), "=" | "<" | ">" | "!")
            && next(2) != "="
        {
            // Left operand: back to a statement / condition boundary. A single `&` or `|`
            // (bit operation) stays inside the operand; `&&` / `||` end it.
            let mut left: Vec<&str> = Vec::new();
            let mut j = k;
            while j > 0 {
                j -= 1;
                let s = sig[j].1;
                let pair = j > 0
                    && ((s == "&" && sig[j - 1].1 == "&") || (s == "|" && sig[j - 1].1 == "|"));
                if pair
                    || matches!(
                        s,
                        ";" | "{"
                            | "}"
                            | "("
                            | ","
                            | "="
                            | "if"
                            | "let"
                            | "return"
                            | "assert"
                            | "while"
                            | "match"
                    )
                {
                    break;
                }
                left.push(s);
            }
            let mut right: Vec<&str> = Vec::new();
            for (n, s) in sig[k + 2..].iter().map(|x| x.1).enumerate().take(16) {
                let pair = (s == "&" || s == "|") && sig.get(k + 3 + n).map(|x| x.1) == Some(s);
                if pair || matches!(s, ";" | "{" | "}" | ")" | ",") {
                    break;
                }
                right.push(s);
            }
            // Lengths and flags of secrets are public; comparing them is fine.
            let public_shape = |v: &[&str]| {
                v.iter().any(|s| {
                    matches!(
                        *s,
                        "len"
                            | "is_empty"
                            | "count"
                            | "capacity"
                            | "is_some"
                            | "is_none"
                            | "is_ok"
                            | "is_err"
                    )
                })
            };
            let secret = |v: &[&str]| v.iter().any(|s| secretish(s));
            if !public_shape(&left) && !public_shape(&right) && (secret(&left) || secret(&right)) {
                push(pos, "CWE-208: non-constant-time comparison of a secret (==/!=); use ring::constant_time / subtle::ConstantTimeEq");
            }
        }
        if matches!(t, "memcmp" | "strcmp" | "strncmp" | "bcmp") && next(1) == "(" {
            let args: String = sig[k + 1..].iter().map(|x| x.1).take(16).collect();
            if secretish(&args.replace(['(', ')', ',', '&', '*'], "_")) {
                push(
                    pos,
                    "CWE-208: memcmp-style early-exit comparison of a secret",
                );
            }
        }
        if t == "."
            && matches!(next(1), "eq" | "starts_with" | "ends_with")
            && next(2) == "("
            && secretish(prev(1))
        {
            push(pos, "CWE-208: early-exit comparison method on a secret");
        }
        if matches!(t, "if" | "match" | "while") {
            // Branching directly on a secret-derived value (not a function call result like is_empty()).
            let cond: Vec<&str> = sig[k + 1..]
                .iter()
                .map(|x| x.1)
                .take_while(|s| *s != "{")
                .take(16)
                .collect();
            let has_cmp_call = cond.iter().any(|s| {
                matches!(
                    *s,
                    "ct_eq"
                        | "constant_time_eq"
                        | "verify_slices_are_equal"
                        | "is_empty"
                        | "len"
                        | "is_some"
                        | "is_none"
                        | "is_ok"
                        | "is_err"
                )
            });
            if !has_cmp_call && cond.iter().any(|s| secretish(s)) {
                push(pos, "CWE-208: branch on a secret-derived value");
            }
        }
        if t == "["
            && k >= 1
            && prev(1).chars().all(|c| c.is_ascii_uppercase() || c == '_')
            && prev(1).len() > 1
        {
            let idx: Vec<&str> = sig[k + 1..]
                .iter()
                .map(|x| x.1)
                .take_while(|s| *s != "]")
                .take(12)
                .collect();
            if idx.iter().any(|s| secretish(s)) {
                push(
                    pos,
                    "CWE-208: table lookup indexed by a secret (cache-timing)",
                );
            }
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-350: workspace path / symbol completion mask
// =============================================================================

/// The set of real workspace paths and symbol names the model may complete to.
#[derive(Debug, Clone, Default)]
pub struct CompletionTrie {
    entries: BTreeSet<String>,
}

impl CompletionTrie {
    pub fn new<I: IntoIterator<Item = S>, S: Into<String>>(entries: I) -> Result<Self> {
        let entries: BTreeSet<String> = entries.into_iter().map(Into::into).collect();
        if entries.len() > 1_000_000 {
            return Err(bad("too many completion entries"));
        }
        Ok(Self { entries })
    }

    /// True if `s` is a prefix of at least one real entry (sorted-set range lookup).
    pub fn is_live_prefix(&self, s: &str) -> bool {
        self.entries
            .range(s.to_string()..)
            .next()
            .is_some_and(|e| e.starts_with(s))
    }

    pub fn is_complete(&self, s: &str) -> bool {
        self.entries.contains(s)
    }

    /// Logit mask: `true` for vocabulary tokens that keep `emitted` on a path to a real
    /// entry. A token may also close a complete entry with `terminators` (e.g. `"`, `)`).
    pub fn mask(&self, emitted: &str, vocab: &[String], terminators: &[char]) -> Vec<bool> {
        vocab
            .iter()
            .map(|tok| {
                let cand = format!("{emitted}{tok}");
                if self.is_live_prefix(&cand) {
                    return true;
                }
                // Token = rest-of-entry + terminator(s).
                (0..tok.len())
                    .filter(|&i| tok.is_char_boundary(i))
                    .any(|i| {
                        let (body, tail) = tok.split_at(i);
                        !tail.is_empty()
                            && tail.chars().all(|c| terminators.contains(&c))
                            && self.is_complete(&format!("{emitted}{body}"))
                    })
            })
            .collect()
    }
}

// =============================================================================
// CAP-351: symbolic differentiation + tensor shape checker
// =============================================================================

/// A symbolic expression in one or more variables.
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Num(f64),
    Var(String),
    Add(Box<Expr>, Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
    Mul(Box<Expr>, Box<Expr>),
    Div(Box<Expr>, Box<Expr>),
    Pow(Box<Expr>, f64),
    Neg(Box<Expr>),
    Func(String, Box<Expr>),
}

struct ExprParser<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl ExprParser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i] == b' ' {
            self.i += 1;
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.s.get(self.i).copied()
    }
    fn expr(&mut self) -> Result<Expr> {
        self.depth += 1;
        if self.depth > 64 {
            return Err(bad("expression nested too deeply"));
        }
        let mut l = self.term()?;
        while let Some(c @ (b'+' | b'-')) = self.peek() {
            self.i += 1;
            let r = self.term()?;
            l = if c == b'+' {
                Expr::Add(l.into(), r.into())
            } else {
                Expr::Sub(l.into(), r.into())
            };
        }
        self.depth -= 1;
        Ok(l)
    }
    fn term(&mut self) -> Result<Expr> {
        let mut l = self.factor()?;
        while let Some(c @ (b'*' | b'/')) = self.peek() {
            self.i += 1;
            let r = self.factor()?;
            l = if c == b'*' {
                Expr::Mul(l.into(), r.into())
            } else {
                Expr::Div(l.into(), r.into())
            };
        }
        Ok(l)
    }
    fn factor(&mut self) -> Result<Expr> {
        if self.peek() == Some(b'-') {
            self.i += 1;
            return Ok(Expr::Neg(self.factor()?.into()));
        }
        let base = self.atom()?;
        if self.peek() == Some(b'^') {
            self.i += 1;
            let neg = if self.peek() == Some(b'-') {
                self.i += 1;
                true
            } else {
                false
            };
            match self.atom()? {
                Expr::Num(n) => return Ok(Expr::Pow(base.into(), if neg { -n } else { n })),
                _ => return Err(bad("exponent must be a number")),
            }
        }
        Ok(base)
    }
    fn atom(&mut self) -> Result<Expr> {
        match self.peek() {
            Some(b'(') => {
                self.i += 1;
                let e = self.expr()?;
                if self.peek() != Some(b')') {
                    return Err(bad("missing )"));
                }
                self.i += 1;
                Ok(e)
            }
            Some(c) if c.is_ascii_digit() || c == b'.' => {
                let st = self.i;
                while self.i < self.s.len()
                    && (self.s[self.i].is_ascii_digit() || self.s[self.i] == b'.')
                {
                    self.i += 1;
                }
                let t = std::str::from_utf8(&self.s[st..self.i]).map_err(|_| bad("num"))?;
                Ok(Expr::Num(t.parse().map_err(|_| bad("bad number"))?))
            }
            Some(c) if c.is_ascii_alphabetic() => {
                let st = self.i;
                while self.i < self.s.len()
                    && (self.s[self.i].is_ascii_alphanumeric() || self.s[self.i] == b'_')
                {
                    self.i += 1;
                }
                let name = std::str::from_utf8(&self.s[st..self.i])
                    .map_err(|_| bad("name"))?
                    .to_string();
                if self.peek() == Some(b'(') {
                    if !matches!(
                        name.as_str(),
                        "sin" | "cos" | "exp" | "ln" | "sqrt" | "tanh"
                    ) {
                        return Err(bad(format!("unknown function {name}")));
                    }
                    self.i += 1;
                    let a = self.expr()?;
                    if self.peek() != Some(b')') {
                        return Err(bad("missing )"));
                    }
                    self.i += 1;
                    Ok(Expr::Func(name, a.into()))
                } else {
                    Ok(Expr::Var(name))
                }
            }
            _ => Err(bad("unexpected token in expression")),
        }
    }
}

impl Expr {
    /// Parses `+ - * / ^`, parentheses, numbers, variables and sin/cos/exp/ln/sqrt/tanh.
    pub fn parse(s: &str) -> Result<Self> {
        if s.len() > 2048 || !s.is_ascii() {
            return Err(bad("expression must be ASCII and at most 2 KiB"));
        }
        let mut p = ExprParser {
            s: s.as_bytes(),
            i: 0,
            depth: 0,
        };
        let e = p.expr()?;
        if p.peek().is_some() {
            return Err(bad("trailing input after expression"));
        }
        Ok(e)
    }

    /// Evaluates with variable bindings.
    pub fn eval(&self, vars: &BTreeMap<String, f64>) -> Result<f64> {
        Ok(match self {
            Expr::Num(n) => *n,
            Expr::Var(v) => *vars
                .get(v)
                .ok_or_else(|| bad(format!("unbound variable {v}")))?,
            Expr::Add(a, b) => a.eval(vars)? + b.eval(vars)?,
            Expr::Sub(a, b) => a.eval(vars)? - b.eval(vars)?,
            Expr::Mul(a, b) => a.eval(vars)? * b.eval(vars)?,
            Expr::Div(a, b) => a.eval(vars)? / b.eval(vars)?,
            Expr::Pow(a, n) => a.eval(vars)?.powf(*n),
            Expr::Neg(a) => -a.eval(vars)?,
            Expr::Func(f, a) => {
                let x = a.eval(vars)?;
                match f.as_str() {
                    "sin" => x.sin(),
                    "cos" => x.cos(),
                    "exp" => x.exp(),
                    "ln" => x.ln(),
                    "sqrt" => x.sqrt(),
                    _ => x.tanh(),
                }
            }
        })
    }

    fn simp(self) -> Expr {
        use Expr::*;
        match self {
            Add(a, b) => match (a.simp(), b.simp()) {
                (Num(x), Num(y)) => Num(x + y),
                (Num(z), e) | (e, Num(z)) if z == 0.0 => e,
                (x, y) => Add(x.into(), y.into()),
            },
            Sub(a, b) => match (a.simp(), b.simp()) {
                (Num(x), Num(y)) => Num(x - y),
                (e, Num(z)) if z == 0.0 => e,
                (x, y) => Sub(x.into(), y.into()),
            },
            Mul(a, b) => match (a.simp(), b.simp()) {
                (Num(x), Num(y)) => Num(x * y),
                (Num(z), _) | (_, Num(z)) if z == 0.0 => Num(0.0),
                (Num(o), e) | (e, Num(o)) if o == 1.0 => e,
                (x, y) => Mul(x.into(), y.into()),
            },
            Div(a, b) => match (a.simp(), b.simp()) {
                (Num(z), _) if z == 0.0 => Num(0.0),
                (e, Num(o)) if o == 1.0 => e,
                (x, y) => Div(x.into(), y.into()),
            },
            Neg(a) => match a.simp() {
                Num(x) => Num(-x),
                e => Neg(e.into()),
            },
            Pow(a, n) => match (a.simp(), n) {
                (_, z) if z == 0.0 => Num(1.0),
                (e, o) if o == 1.0 => e,
                (e, n) => Pow(e.into(), n),
            },
            Func(f, a) => Func(f, a.simp().into()),
            e => e,
        }
    }

    /// Symbolic derivative with respect to `x` (sum, product, quotient, power and chain rules), simplified.
    pub fn derivative(&self, x: &str) -> Expr {
        use Expr::*;
        let d = match self {
            Num(_) => Num(0.0),
            Var(v) => Num(if v == x { 1.0 } else { 0.0 }),
            Add(a, b) => Add(a.derivative(x).into(), b.derivative(x).into()),
            Sub(a, b) => Sub(a.derivative(x).into(), b.derivative(x).into()),
            Mul(a, b) => Add(
                Mul(a.derivative(x).into(), b.clone()).into(),
                Mul(a.clone(), b.derivative(x).into()).into(),
            ),
            Div(a, b) => Div(
                Sub(
                    Mul(a.derivative(x).into(), b.clone()).into(),
                    Mul(a.clone(), b.derivative(x).into()).into(),
                )
                .into(),
                Pow(b.clone(), 2.0).into(),
            ),
            Pow(a, n) => Mul(
                Mul(Num(*n).into(), Pow(a.clone(), n - 1.0).into()).into(),
                a.derivative(x).into(),
            ),
            Neg(a) => Neg(a.derivative(x).into()),
            Func(f, a) => {
                let inner = a.derivative(x);
                let outer = match f.as_str() {
                    "sin" => Func("cos".into(), a.clone()),
                    "cos" => Neg(Func("sin".into(), a.clone()).into()),
                    "exp" => Func("exp".into(), a.clone()),
                    "ln" => Div(Num(1.0).into(), a.clone()),
                    "sqrt" => Div(Num(0.5).into(), Func("sqrt".into(), a.clone()).into()),
                    _ => Sub(
                        Num(1.0).into(),
                        Pow(Func("tanh".into(), a.clone()).into(), 2.0).into(),
                    ),
                };
                Mul(outer.into(), inner.into())
            }
        };
        d.simp()
    }
}

/// A tensor dimension: a known size or a named symbol (`B`, `N`, `D`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dim {
    Known(u64),
    Sym(String),
}

fn parse_dim(s: &str) -> Result<Dim> {
    let s = s.trim();
    if let Ok(n) = s.parse::<u64>() {
        return Ok(Dim::Known(n));
    }
    if !s.is_empty() && s.len() <= 32 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Ok(Dim::Sym(s.into()));
    }
    Err(bad(format!("bad dimension '{s}'")))
}

fn fmt_shape(s: &[Dim]) -> String {
    let parts: Vec<String> = s
        .iter()
        .map(|d| match d {
            Dim::Known(n) => n.to_string(),
            Dim::Sym(x) => x.clone(),
        })
        .collect();
    format!("[{}]", parts.join(", "))
}

/// Checks a shape program, one statement per line:
/// `x: [B, N, D]` (input), `y = matmul(a, b)`, `y = transpose(a, i, j)`,
/// `y = add(a, b)` (numpy broadcasting), `y = reshape(a, [..])`, `y = concat(a, b, axis)`,
/// `y = softmax(a, axis)`. Returns every variable's shape, or the first mismatch with its line.
pub fn check_shapes(program: &str) -> std::result::Result<BTreeMap<String, Vec<Dim>>, String> {
    let mut env: BTreeMap<String, Vec<Dim>> = BTreeMap::new();
    for (ln, raw) in program.lines().enumerate().take(10_000) {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let err = |m: String| format!("line {}: {m}", ln + 1);
        if let Some((name, shape)) = line.split_once(':') {
            let inner = shape
                .trim()
                .strip_prefix('[')
                .and_then(|r| r.strip_suffix(']'))
                .ok_or_else(|| err("shape must be [..]".into()))?;
            let dims = inner
                .split(',')
                .filter(|s| !s.trim().is_empty())
                .map(parse_dim)
                .collect::<Result<Vec<_>>>()
                .map_err(|e| err(e.to_string()))?;
            env.insert(name.trim().into(), dims);
            continue;
        }
        let (lhs, rhs) = line
            .split_once('=')
            .ok_or_else(|| err("expected `name = op(..)`".into()))?;
        let rhs = rhs.trim();
        let (op, args) = rhs
            .split_once('(')
            .ok_or_else(|| err("expected op(".into()))?;
        let args = args
            .strip_suffix(')')
            .ok_or_else(|| err("missing )".into()))?;
        // Split args at top-level commas (a reshape target contains commas inside [..]).
        let mut parts = Vec::new();
        let (mut depth, mut cur) = (0i32, String::new());
        for c in args.chars() {
            match c {
                '[' => depth += 1,
                ']' => depth -= 1,
                ',' if depth == 0 => {
                    parts.push(std::mem::take(&mut cur).trim().to_string());
                    continue;
                }
                _ => {}
            }
            cur.push(c);
        }
        parts.push(cur.trim().to_string());
        let get = |n: &str| {
            env.get(n)
                .cloned()
                .ok_or_else(|| err(format!("unknown tensor {n}")))
        };
        let idx = |s: &str, rank: usize| -> std::result::Result<usize, String> {
            let i: i64 = s.parse().map_err(|_| err(format!("bad axis {s}")))?;
            let r = rank as i64;
            let i = if i < 0 { i + r } else { i };
            if i < 0 || i >= r {
                return Err(err(format!("axis {s} out of range for rank {rank}")));
            }
            Ok(i as usize)
        };
        let out = match (op.trim(), parts.len()) {
            ("matmul", 2) => {
                let (a, b) = (get(&parts[0])?, get(&parts[1])?);
                if a.len() < 2 || b.len() < 2 {
                    return Err(err("matmul needs rank >= 2".into()));
                }
                if a[a.len() - 1] != b[b.len() - 2] {
                    return Err(err(format!(
                        "matmul inner dims differ: {} @ {}",
                        fmt_shape(&a),
                        fmt_shape(&b)
                    )));
                }
                let batch = broadcast(&a[..a.len() - 2], &b[..b.len() - 2])
                    .ok_or_else(|| err("matmul batch dims do not broadcast".into()))?;
                let mut s = batch;
                s.push(a[a.len() - 2].clone());
                s.push(b[b.len() - 1].clone());
                s
            }
            ("transpose", 3) => {
                let mut a = get(&parts[0])?;
                let (i, j) = (idx(&parts[1], a.len())?, idx(&parts[2], a.len())?);
                a.swap(i, j);
                a
            }
            ("add", 2) => {
                let (a, b) = (get(&parts[0])?, get(&parts[1])?);
                broadcast(&a, &b).ok_or_else(|| {
                    err(format!(
                        "add cannot broadcast {} and {}",
                        fmt_shape(&a),
                        fmt_shape(&b)
                    ))
                })?
            }
            ("reshape", 2) => {
                let a = get(&parts[0])?;
                let inner = parts[1]
                    .strip_prefix('[')
                    .and_then(|r| r.strip_suffix(']'))
                    .ok_or_else(|| err("reshape target must be [..]".into()))?;
                let t = inner
                    .split(',')
                    .map(parse_dim)
                    .collect::<Result<Vec<_>>>()
                    .map_err(|e| err(e.to_string()))?;
                if !same_volume(&a, &t) {
                    return Err(err(format!(
                        "reshape {} -> {} changes the element count",
                        fmt_shape(&a),
                        fmt_shape(&t)
                    )));
                }
                t
            }
            ("concat", 3) => {
                let (a, b) = (get(&parts[0])?, get(&parts[1])?);
                if a.len() != b.len() {
                    return Err(err("concat rank mismatch".into()));
                }
                let ax = idx(&parts[2], a.len())?;
                let mut s = a.clone();
                for k in 0..a.len() {
                    if k != ax && a[k] != b[k] {
                        return Err(err(format!(
                            "concat dim {k} differs: {} vs {}",
                            fmt_shape(&a),
                            fmt_shape(&b)
                        )));
                    }
                }
                s[ax] = match (&a[ax], &b[ax]) {
                    (Dim::Known(x), Dim::Known(y)) => Dim::Known(x + y),
                    (x, y) => Dim::Sym(format!(
                        "({}+{})",
                        fmt_shape(&[x.clone()]).trim_matches(['[', ']']),
                        fmt_shape(&[y.clone()]).trim_matches(['[', ']'])
                    )),
                };
                s
            }
            ("softmax", 2) => {
                let a = get(&parts[0])?;
                idx(&parts[1], a.len())?;
                a
            }
            (o, n) => return Err(err(format!("unknown op {o}/{n}"))),
        };
        env.insert(lhs.trim().into(), out);
    }
    Ok(env)
}

fn broadcast(a: &[Dim], b: &[Dim]) -> Option<Vec<Dim>> {
    let n = a.len().max(b.len());
    let mut out = Vec::with_capacity(n);
    for k in 0..n {
        let x = if k + a.len() >= n {
            Some(&a[k + a.len() - n])
        } else {
            None
        };
        let y = if k + b.len() >= n {
            Some(&b[k + b.len() - n])
        } else {
            None
        };
        out.push(match (x, y) {
            (Some(x), None) => x.clone(),
            (None, Some(y)) => y.clone(),
            (Some(x), Some(y)) if x == y => x.clone(),
            (Some(Dim::Known(1)), Some(y)) => y.clone(),
            (Some(x), Some(Dim::Known(1))) => x.clone(),
            _ => return None,
        });
    }
    Some(out)
}

fn same_volume(a: &[Dim], b: &[Dim]) -> bool {
    let split = |s: &[Dim]| {
        let mut known: u128 = 1;
        let mut syms: Vec<String> = Vec::new();
        for d in s {
            match d {
                Dim::Known(n) => known = known.saturating_mul(*n as u128),
                Dim::Sym(x) => syms.push(x.clone()),
            }
        }
        syms.sort();
        (known, syms)
    };
    split(a) == split(b)
}

// =============================================================================
// CAP-353: counterfactual explanation of a weighted decision
// =============================================================================

/// A weighted multi-criteria decision: `scores[option][criterion]`, `weights[criterion]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub options: Vec<String>,
    pub criteria: Vec<String>,
    pub scores: Vec<Vec<f64>>,
    pub weights: Vec<f64>,
}

/// The smallest single-weight change that changes the winner.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Counterfactual {
    pub winner: String,
    pub criterion: String,
    pub new_weight: f64,
    pub delta: f64,
    pub new_winner: String,
}

impl Decision {
    fn validate(&self) -> Result<()> {
        let (o, c) = (self.options.len(), self.criteria.len());
        if o < 2
            || c == 0
            || o > 256
            || c > 64
            || self.weights.len() != c
            || self.scores.len() != o
            || self.scores.iter().any(|r| r.len() != c)
        {
            return Err(bad("decision dimensions are inconsistent"));
        }
        if self
            .scores
            .iter()
            .flatten()
            .chain(&self.weights)
            .any(|v| !v.is_finite())
        {
            return Err(bad("non-finite score or weight"));
        }
        Ok(())
    }

    fn total(&self, o: usize, w: &[f64]) -> f64 {
        self.scores[o].iter().zip(w).map(|(s, w)| s * w).sum()
    }

    /// Winner index (ties: lowest index).
    pub fn winner(&self, w: &[f64]) -> usize {
        (0..self.options.len()).fold(0, |b, o| {
            if self.total(o, w) > self.total(b, w) {
                o
            } else {
                b
            }
        })
    }

    /// For each criterion, the weight change at which another option overtakes the
    /// winner is linear in the weight, so it is solved exactly; the smallest |delta|
    /// over all criteria and rivals is returned (nudged 1e-9 past the tie).
    pub fn minimal_flip(&self) -> Result<Option<Counterfactual>> {
        self.validate()?;
        let w0 = self.weights.clone();
        let win = self.winner(&w0);
        let mut best: Option<Counterfactual> = None;
        for c in 0..self.criteria.len() {
            for r in (0..self.options.len()).filter(|&r| r != win) {
                let gap = self.total(win, &w0) - self.total(r, &w0);
                let slope = self.scores[r][c] - self.scores[win][c];
                if slope == 0.0 {
                    continue;
                }
                let tie = gap / slope;
                // Step just past the tie (relative nudge, so tiny gaps are not overshot).
                let delta = if tie == 0.0 {
                    slope.signum() * 1e-12
                } else {
                    tie * (1.0 + 1e-9) + tie.signum() * 1e-15
                };
                let mut w = w0.clone();
                w[c] += delta;
                let nw = self.winner(&w);
                if nw != win && best.as_ref().is_none_or(|b| delta.abs() < b.delta.abs()) {
                    best = Some(Counterfactual {
                        winner: self.options[win].clone(),
                        criterion: self.criteria[c].clone(),
                        new_weight: w[c],
                        delta,
                        new_winner: self.options[nw].clone(),
                    });
                }
            }
        }
        Ok(best)
    }
}

// =============================================================================
// CAP-355: Mermaid / Graphviz DOT / Vega-Lite verifier
// =============================================================================

/// Diagram syntax family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagramKind {
    Mermaid,
    Dot,
    VegaLite,
}

const MERMAID_LABEL_OPEN: &[(&str, &str)] = &[
    ("((", "))"),
    ("[(", ")]"),
    ("[[", "]]"),
    ("{{", "}}"),
    ("[", "]"),
    ("(", ")"),
    ("{", "}"),
    (">", "]"),
];

fn mermaid_node(s: &str, fix: bool) -> std::result::Result<String, String> {
    let s = s.trim();
    let id_end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .unwrap_or(s.len());
    let (id, rest) = s.split_at(id_end);
    if id.is_empty() {
        return Err(format!("node '{s}' has no id"));
    }
    if rest.is_empty() {
        return Ok(id.into());
    }
    let (o, c) = MERMAID_LABEL_OPEN
        .iter()
        .find(|(o, _)| rest.starts_with(o))
        .ok_or_else(|| format!("node '{s}' has a bad shape"))?;
    let label = rest[o.len()..]
        .strip_suffix(c)
        .ok_or_else(|| format!("node '{s}' label not closed with {c}"))?;
    let quoted = label.len() >= 2
        && label.starts_with('"')
        && label.ends_with('"')
        && !label[1..label.len() - 1].contains('"');
    let risky = label.contains(['(', ')', '[', ']', '{', '}', '|', '"', '<', '>']);
    if !quoted && risky {
        if !fix {
            return Err(format!("label '{label}' needs quotes"));
        }
        let safe = label.replace('"', "#quot;");
        return Ok(format!("{id}{o}\"{safe}\"{c}"));
    }
    Ok(format!("{id}{o}{label}{c}"))
}

/// Verifies (and with `fix`, auto-quotes) a Mermaid `graph`/`flowchart` block.
fn mermaid(src: &str, fix: bool) -> std::result::Result<String, String> {
    let mut lines = src.lines().filter(|l| !l.trim().is_empty());
    let head = lines.next().ok_or("empty diagram")?.trim();
    let mut hw = head.split_whitespace();
    if !matches!(hw.next(), Some("graph" | "flowchart"))
        || !matches!(hw.next(), Some("TD" | "TB" | "BT" | "LR" | "RL"))
        || hw.next().is_some()
    {
        return Err("first line must be `graph|flowchart TD|TB|BT|LR|RL`".into());
    }
    let mut out = vec![head.to_string()];
    let mut sub = 0i32;
    for (k, l) in lines.enumerate() {
        let t = l.trim();
        if t.starts_with("%%")
            || t.starts_with("classDef ")
            || t.starts_with("class ")
            || t.starts_with("style ")
        {
            out.push(l.into());
            continue;
        }
        if t.starts_with("subgraph ") {
            sub += 1;
            out.push(l.into());
            continue;
        }
        if t == "end" {
            sub -= 1;
            if sub < 0 {
                return Err(format!("line {}: `end` without subgraph", k + 2));
            }
            out.push(l.into());
            continue;
        }
        // Split on edge operators; an edge may carry |label|.
        let mut nodes = Vec::new();
        let mut ops = Vec::new();
        let mut rest = t;
        loop {
            let found = ["-.->", "==>", "-->", "---", "-.-", "--o", "--x"]
                .iter()
                .filter_map(|op| rest.find(op).map(|i| (i, *op)))
                .min();
            match found {
                Some((i, op)) => {
                    nodes.push(&rest[..i]);
                    let mut after = &rest[i + op.len()..];
                    let mut lab = String::new();
                    if let Some(r) = after.strip_prefix('|') {
                        let e = r
                            .find('|')
                            .ok_or_else(|| format!("line {}: edge label not closed", k + 2))?;
                        lab = format!("|{}|", &r[..e]);
                        after = &r[e + 1..];
                    }
                    ops.push(format!("{op}{lab}"));
                    rest = after;
                }
                None => {
                    nodes.push(rest);
                    break;
                }
            }
        }
        let fixed = nodes
            .iter()
            .map(|n| mermaid_node(n, fix))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| format!("line {}: {e}", k + 2))?;
        let mut line = fixed[0].clone();
        for (op, n) in ops.iter().zip(&fixed[1..]) {
            line.push_str(&format!(" {op} {n}"));
        }
        out.push(format!("    {line}"));
    }
    if sub != 0 {
        return Err("subgraph not closed with end".into());
    }
    Ok(out.join("\n"))
}

fn dot(src: &str) -> std::result::Result<String, String> {
    let t = src.trim();
    let directed = if t.starts_with("digraph") || t.starts_with("strict digraph") {
        true
    } else if t.starts_with("graph") || t.starts_with("strict graph") {
        false
    } else {
        return Err("DOT must start with graph or digraph".into());
    };
    let (mut brace, mut bracket, mut in_str, mut esc) = (0i32, 0i32, false, false);
    let b = t.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        if in_str {
            match (esc, c) {
                (true, _) => esc = false,
                (false, b'\\') => esc = true,
                (false, b'"') => in_str = false,
                _ => {}
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'{' => brace += 1,
            b'}' => brace -= 1,
            b'[' => bracket += 1,
            b']' => bracket -= 1,
            b'-' if b.get(i + 1) == Some(&b'>') && !directed => {
                return Err("`->` used in an undirected graph".into())
            }
            b'-' if b.get(i + 1) == Some(&b'-') && directed => {
                return Err("`--` used in a digraph".into())
            }
            _ => {}
        }
        if brace < 0 || bracket < 0 {
            return Err("unbalanced braces or brackets".into());
        }
    }
    if in_str || brace != 0 || bracket != 0 || !t.ends_with('}') {
        return Err("unclosed string, brace or bracket".into());
    }
    Ok(t.into())
}

fn vega_lite(src: &str) -> std::result::Result<String, String> {
    let v: Value = serde_json::from_str(src).map_err(|e| format!("not JSON: {e}"))?;
    let o = v.as_object().ok_or("spec must be an object")?;
    const MARKS: &[&str] = &[
        "arc",
        "area",
        "bar",
        "boxplot",
        "circle",
        "errorband",
        "errorbar",
        "geoshape",
        "image",
        "line",
        "point",
        "rect",
        "rule",
        "square",
        "text",
        "tick",
        "trail",
    ];
    let mark = o.get("mark").ok_or("missing mark")?;
    let mt = mark
        .as_str()
        .or_else(|| mark.get("type").and_then(Value::as_str))
        .ok_or("mark must be a string or {type}")?;
    if !MARKS.contains(&mt) {
        return Err(format!("unknown mark {mt}"));
    }
    if !o.contains_key("data") {
        return Err("missing data".into());
    }
    if let Some(enc) = o.get("encoding") {
        for (ch, def) in enc.as_object().ok_or("encoding must be an object")? {
            if let Some(t) = def.get("type") {
                if !matches!(
                    t.as_str(),
                    Some("quantitative" | "nominal" | "ordinal" | "temporal" | "geojson")
                ) {
                    return Err(format!("channel {ch} has an invalid type"));
                }
            }
            if def.get("field").is_none()
                && def.get("value").is_none()
                && def.get("aggregate").is_none()
                && def.get("datum").is_none()
            {
                return Err(format!(
                    "channel {ch} needs field, value, datum or aggregate"
                ));
            }
        }
    }
    Ok(src.into())
}

/// Verifies a diagram block; with `fix`, Mermaid labels that need quotes are quoted.
/// Returns the (possibly fixed) source, or the first syntax error.
pub fn verify_diagram(
    kind: DiagramKind,
    src: &str,
    fix: bool,
) -> std::result::Result<String, String> {
    if src.len() > 256 * 1024 {
        return Err("diagram above 256 KiB".into());
    }
    match kind {
        DiagramKind::Mermaid => mermaid(src, fix),
        DiagramKind::Dot => dot(src),
        DiagramKind::VegaLite => vega_lite(src),
    }
}

// =============================================================================
// CAP-341 / CAP-342: Mirostat v2 and DRY samplers
// =============================================================================

/// Deterministic xorshift64* stream for seeded sampling (not for secrets).
#[derive(Debug, Clone)]
pub struct SeededRng(u64);

impl SeededRng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    pub fn next_f64(&mut self) -> f64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) as f64 / (1u64 << 53) as f64
    }
}

fn softmax(logits: &[f32]) -> Result<Vec<f64>> {
    let m = logits
        .iter()
        .filter(|v| v.is_finite())
        .fold(f32::NEG_INFINITY, |a, &b| a.max(b));
    if !m.is_finite() {
        return Err(bad("no finite logit"));
    }
    let e: Vec<f64> = logits
        .iter()
        .map(|&v| {
            if v.is_finite() {
                ((v - m) as f64).exp()
            } else {
                0.0
            }
        })
        .collect();
    let z: f64 = e.iter().sum();
    Ok(e.into_iter().map(|x| x / z).collect())
}

/// Mirostat v2: keeps the observed surprise (bits) near the target `tau` by truncating
/// tokens whose surprise exceeds `mu` and adapting `mu` after every sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MirostatV2 {
    pub tau: f64,
    pub eta: f64,
    pub mu: f64,
}

impl MirostatV2 {
    pub fn new(tau: f64, eta: f64) -> Result<Self> {
        if !(tau.is_finite() && tau > 0.0 && eta.is_finite() && eta > 0.0 && eta <= 1.0) {
            return Err(bad("tau > 0 and 0 < eta <= 1 required"));
        }
        Ok(Self {
            tau,
            eta,
            mu: 2.0 * tau,
        })
    }

    /// Samples one token; returns `(token, observed_surprise_bits)`.
    pub fn sample(&mut self, logits: &[f32], rng: &mut SeededRng) -> Result<(usize, f64)> {
        let p = softmax(logits)?;
        let mut idx: Vec<usize> = (0..p.len()).filter(|&i| p[i] > 0.0).collect();
        idx.sort_by(|&a, &b| p[b].total_cmp(&p[a]).then(a.cmp(&b)));
        // Keep tokens with surprise <= mu; always keep the most likely one.
        let keep: Vec<usize> = idx
            .iter()
            .copied()
            .enumerate()
            .filter(|(k, i)| *k == 0 || -p[*i].log2() <= self.mu)
            .map(|(_, i)| i)
            .collect();
        let z: f64 = keep.iter().map(|&i| p[i]).sum();
        let mut r = rng.next_f64() * z;
        let mut tok = keep[keep.len() - 1];
        for &i in &keep {
            r -= p[i];
            if r <= 0.0 {
                tok = i;
                break;
            }
        }
        // Mirostat v2 measures surprise on the truncated, renormalised distribution.
        let s = -(p[tok] / z).log2();
        self.mu -= self.eta * (s - self.tau);
        Ok((tok, s))
    }
}

/// DRY ("don't repeat yourself") penalty for every candidate token.
///
/// For candidate `t`, `n` = the longest suffix of `history` that also occurred earlier
/// and was followed there by `t`. When `n >= allowed_len` the penalty is
/// `multiplier * base^(n - allowed_len)`, subtracted from the logit. Sequence breakers end
/// a match. Runs in O(len^2) worst case with a 4096-token window. SECURITY: CWE-400.
pub fn dry_penalties(
    history: &[u32],
    vocab: usize,
    multiplier: f32,
    base: f32,
    allowed_len: usize,
    breakers: &[u32],
) -> Vec<f32> {
    let h = &history[history.len().saturating_sub(4096)..];
    let n = h.len();
    let mut longest = vec![0usize; vocab];
    if n == 0 {
        return vec![0.0; vocab];
    }
    for j in 0..n.saturating_sub(1) {
        // Match length of suffix of h ending at j with suffix of h ending at n-1.
        let mut l = 0usize;
        while l <= j && h[j - l] == h[n - 1 - l] && !breakers.contains(&h[j - l]) {
            l += 1;
        }
        let next = h[j + 1] as usize;
        if l > 0 && next < vocab && !breakers.contains(&h[j + 1]) {
            longest[next] = longest[next].max(l);
        }
    }
    longest
        .into_iter()
        .map(|l| {
            if l >= allowed_len && l > 0 {
                multiplier * base.powi((l - allowed_len) as i32)
            } else {
                0.0
            }
        })
        .collect()
}

// =============================================================================
// CAP-359: seeded UCB1 MCTS over latent vectors
// =============================================================================

struct MctsNode {
    latent: Vec<f32>,
    parent: Option<usize>,
    action: usize,
    children: Vec<usize>,
    visits: u32,
    value_sum: f64,
    depth: usize,
}

/// Result of a latent MCTS search.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MctsResult {
    /// Most-visited action path from the root.
    pub best_path: Vec<usize>,
    pub root_visits: u32,
    pub nodes: usize,
}

/// UCB1 Monte-Carlo tree search where every node holds a latent thought vector.
/// `step(latent, action)` produces a child latent; `value(latent)` scores a leaf in
/// [0, 1]. Rollouts pick random actions from a seeded RNG, so a seed fully determines
/// the result. Node count is capped (`max_nodes`). SECURITY: CWE-400.
#[allow(clippy::too_many_arguments)]
pub fn latent_mcts(
    root: Vec<f32>,
    actions: usize,
    max_depth: usize,
    iterations: usize,
    max_nodes: usize,
    exploration: f64,
    seed: u64,
    step: &dyn Fn(&[f32], usize) -> Vec<f32>,
    value: &dyn Fn(&[f32]) -> f64,
) -> Result<MctsResult> {
    if actions == 0
        || actions > 64
        || max_depth == 0
        || max_depth > 64
        || iterations > 1_000_000
        || max_nodes == 0
        || max_nodes > 4_000_000
    {
        return Err(bad("MCTS limits out of range"));
    }
    let mut rng = SeededRng::new(seed);
    let mut t = vec![MctsNode {
        latent: root,
        parent: None,
        action: 0,
        children: vec![],
        visits: 0,
        value_sum: 0.0,
        depth: 0,
    }];
    for _ in 0..iterations {
        // Select.
        let mut n = 0usize;
        while t[n].children.len() == actions && t[n].depth < max_depth {
            let lp = (t[n].visits.max(1) as f64).ln();
            n = *t[n]
                .children
                .iter()
                .max_by(|&&a, &&b| {
                    let u = |c: usize| {
                        t[c].value_sum / t[c].visits.max(1) as f64
                            + exploration * (lp / t[c].visits.max(1) as f64).sqrt()
                    };
                    u(a).total_cmp(&u(b)).then(b.cmp(&a))
                })
                .unwrap_or(&n);
        }
        // Expand one untried action.
        if t[n].depth < max_depth && t.len() < max_nodes {
            let a = t[n].children.len();
            let latent = step(&t[n].latent, a);
            let d = t[n].depth + 1;
            t.push(MctsNode {
                latent,
                parent: Some(n),
                action: a,
                children: vec![],
                visits: 0,
                value_sum: 0.0,
                depth: d,
            });
            let id = t.len() - 1;
            t[n].children.push(id);
            n = id;
        }
        // Roll out to max depth with seeded random actions.
        let mut lat = t[n].latent.clone();
        for _ in t[n].depth..max_depth {
            let a = ((rng.next_f64() * actions as f64) as usize).min(actions - 1);
            lat = step(&lat, a);
        }
        let v = value(&lat);
        let v = if v.is_finite() {
            v.clamp(0.0, 1.0)
        } else {
            0.0
        };
        // Back-propagate.
        let mut c = Some(n);
        while let Some(i) = c {
            t[i].visits += 1;
            t[i].value_sum += v;
            c = t[i].parent;
        }
    }
    let mut path = Vec::new();
    let mut n = 0;
    while let Some(&b) = t[n]
        .children
        .iter()
        .max_by(|&&a, &&b| t[a].visits.cmp(&t[b].visits).then(b.cmp(&a)))
    {
        path.push(t[b].action);
        n = b;
    }
    Ok(MctsResult {
        best_path: path,
        root_visits: t[0].visits,
        nodes: t.len(),
    })
}

// =============================================================================
// CAP-357: bounded pipeline of traps
// =============================================================================

/// One stage of a trap pipeline. `$prev` in a text argument is replaced by the previous
/// stage's output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "trap", rename_all = "snake_case")]
pub enum TrapStage {
    /// Tokenizes Rust-like code and returns the identifier list (AST-parse stage).
    Parse {
        code: String,
    },
    /// Taint check: does any identifier in `$prev` named as a source reach a sink call?
    Taint {
        code: String,
        sources: Vec<String>,
        sinks: Vec<String>,
    },
    /// Arithmetic expression.
    Math {
        expr: String,
    },
    Hash {
        op: HashOp,
        input: String,
    },
    Regex {
        pattern: String,
        positives: Vec<String>,
        negatives: Vec<String>,
    },
    JsonPatch {
        doc: Value,
        patch: Value,
    },
}

/// Output of a pipeline run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PipelineResult {
    pub outputs: Vec<Value>,
    /// SHA-256 over every stage's canonical output, chained.
    pub composite_sha256: String,
}

/// Lexical taint: assignments `let x = <expr>` propagate taint from any tainted name in
/// `<expr>` (sources are taint roots); a call `sink(args)` with a tainted arg is a flow.
pub fn taint_flows(
    code: &str,
    sources: &[String],
    sinks: &[String],
) -> Result<Vec<(String, usize)>> {
    use crate::fourth_mode_typed_output::{tokenize_rust_like, TokKind};
    let toks = tokenize_rust_like(code)?;
    let sig: Vec<&str> = toks
        .iter()
        .filter(|t| !matches!(t.kind, TokKind::Whitespace | TokKind::Comment))
        .map(|t| &code[t.start..t.end])
        .collect();
    let mut tainted: BTreeSet<String> = BTreeSet::new();
    let mut flows = Vec::new();
    let mut k = 0;
    // Iterate statements separated by `;`.
    let mut line_no = 0;
    while k < sig.len() {
        let end = sig[k..]
            .iter()
            .position(|s| *s == ";")
            .map(|p| k + p)
            .unwrap_or(sig.len());
        let stmt = &sig[k..end];
        line_no += 1;
        let mut new_taint = None;
        {
            let is_tainted = |s: &&str| tainted.contains(*s) || sources.iter().any(|x| x == s);
            if stmt.first() == Some(&"let") {
                let name_at = if stmt.get(1) == Some(&"mut") { 2 } else { 1 };
                if let (Some(name), Some(eq)) =
                    (stmt.get(name_at), stmt.iter().position(|s| *s == "="))
                {
                    if stmt[eq + 1..].iter().any(is_tainted) {
                        new_taint = Some(name.to_string());
                    }
                }
            }
        }
        if let Some(n) = new_taint {
            tainted.insert(n);
        }
        let is_tainted = |s: &&str| tainted.contains(*s) || sources.iter().any(|x| x == s);
        for (i, s) in stmt.iter().enumerate() {
            if sinks.iter().any(|x| x == s) && stmt.get(i + 1) == Some(&"(") {
                let close = stmt[i..]
                    .iter()
                    .position(|x| *x == ")")
                    .map(|p| i + p)
                    .unwrap_or(stmt.len());
                if stmt[i + 2..close].iter().any(is_tainted) {
                    flows.push((s.to_string(), line_no));
                }
            }
        }
        k = end + 1;
    }
    Ok(flows)
}

/// Runs at most 3 stages in one call and returns every output plus a chained digest.
pub fn run_trap_pipeline(stages: &[TrapStage]) -> Result<PipelineResult> {
    if stages.is_empty() || stages.len() > 3 {
        return Err(bad("a pipeline has 1..=3 stages"));
    }
    let mut outputs: Vec<Value> = Vec::new();
    let mut chain = Sha256::new();
    for st in stages {
        let prev = outputs.last().map(|v| match v {
            Value::String(s) => s.clone(),
            o => o.to_string(),
        });
        let sub = |s: &str| {
            prev.as_ref()
                .map(|p| s.replace("$prev", p))
                .unwrap_or_else(|| s.to_string())
        };
        let out = match st {
            TrapStage::Parse { code } => {
                use crate::fourth_mode_typed_output::{tokenize_rust_like, TokKind};
                let c = sub(code);
                let ids: Vec<String> = tokenize_rust_like(&c)?
                    .iter()
                    .filter(|t| t.kind == TokKind::Ident)
                    .map(|t| c[t.start..t.end].to_string())
                    .collect();
                serde_json::json!(ids)
            }
            TrapStage::Taint {
                code,
                sources,
                sinks,
            } => {
                let f = taint_flows(&sub(code), sources, sinks)?;
                serde_json::json!(f
                    .iter()
                    .map(|(s, l)| serde_json::json!({"sink": s, "statement": l}))
                    .collect::<Vec<_>>())
            }
            TrapStage::Math { expr } => {
                let v = crate::fourth_mode::eval_deterministic_compute_trap(&sub(expr))?;
                serde_json::json!(v)
            }
            TrapStage::Hash { op, input } => Value::String(hash_trap(*op, sub(input).as_bytes())?),
            TrapStage::Regex {
                pattern,
                positives,
                negatives,
            } => {
                let p: Vec<&str> = positives.iter().map(String::as_str).collect();
                let n: Vec<&str> = negatives.iter().map(String::as_str).collect();
                serde_json::to_value(verify_regex(&sub(pattern), &p, &n)?)
                    .map_err(|e| bad(e.to_string()))?
            }
            TrapStage::JsonPatch { doc, patch } => apply_json_patch(doc, patch)?,
        };
        chain.update(out.to_string().as_bytes());
        chain.update([0u8]);
        outputs.push(out);
    }
    Ok(PipelineResult {
        outputs,
        composite_sha256: hex::encode(chain.finalize()),
    })
}
