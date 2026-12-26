//! File: crates/nexus-audit/src/parse.rs
//!
//! Purpose: turns scanner output (SARIF, cppcheck XML, gcc-style text, ShellCheck, Bandit, cargo-audit, YARA) into one
//! list of findings.
//! Inputs: output bytes of a scanner that read untrusted code. Outputs: [`Finding`]s.
//! Security: everything is treated as hostile text: sizes and counts are capped, control and direction characters are
//! removed, secrets are redacted, and paths outside the project are dropped (CWE-20, CWE-117, CWE-400, CWE-532). The
//! XML reader takes attributes of one element name only; it has no entities or external references (CWE-611).
//! Dependencies: serde_json, regex, nexus-redact.

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// Most findings kept per tool.
pub const MAX_FINDINGS: usize = 5000;

/// One lead. It is not a proven weakness until somebody checked it: see `verification`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub tool: String,
    pub rule: String,
    /// `error`, `warning` or `note`.
    pub level: String,
    pub message: String,
    /// Path below the project, or empty when the finding is about the whole project.
    pub path: String,
    pub line: u32,
    pub cwe: String,
    /// Same value for the same finding in a later run, even when lines moved.
    pub fingerprint: String,
    /// `unverified`, `verified` or `false-positive`.
    pub verification: String,
}

/// Path inside the sandbox -> path below the project. `None` for anything outside it.
pub fn project_path(raw: &str) -> Option<String> {
    let s = raw.strip_prefix("file://").unwrap_or(raw);
    let s = match s.strip_prefix(crate::sandbox::SRC) {
        Some(rest) => rest.trim_start_matches('/'),
        None if s.starts_with('/') => return None,
        None => s.trim_start_matches("./"),
    };
    if s.split('/').any(|c| c == "..") || s.len() > 1024 {
        return None;
    }
    Some(crate::clean(s, 1024))
}

fn level(s: &str) -> &'static str {
    match s.to_ascii_lowercase().as_str() {
        "error" | "high" | "critical" => "error",
        "note" | "none" | "info" | "information" | "low" | "style" | "portability" => "note",
        _ => "warning",
    }
}

static CWE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bcwe[-_ :]?0*([1-9][0-9]{0,4})\b").expect("constant"));

fn first_cwe(texts: &[&str]) -> String {
    texts
        .iter()
        .find_map(|t| CWE.captures(t))
        .map(|c| format!("CWE-{}", &c[1]))
        .unwrap_or_default()
}

/// Builds a finding with cleaned, redacted text.
pub fn finding(
    tool: &str,
    rule: &str,
    lvl: &str,
    message: &str,
    path: &str,
    line: u64,
    cwe: &str,
) -> Finding {
    Finding {
        tool: tool.into(),
        rule: crate::clean(rule, 160),
        level: level(lvl).into(),
        // SECURITY: a scanner may quote the secret it found (CWE-532).
        message: crate::clean(&nexus_redact::redact(&crate::clean(message, 2000)), 600),
        path: path.into(),
        line: line.min(u64::from(u32::MAX)) as u32,
        cwe: cwe.into(),
        fingerprint: String::new(),
        verification: "unverified".into(),
    }
}

fn s<'a>(v: &'a Value, path: &str) -> &'a str {
    v.pointer(path).and_then(Value::as_str).unwrap_or("")
}

/// SARIF 2.1.0.
pub fn sarif(tool: &str, text: &str) -> Result<Vec<Finding>, String> {
    let v: Value = serde_json::from_str(text).map_err(|_| "the report is not valid JSON")?;
    let runs = v
        .get("runs")
        .and_then(Value::as_array)
        .ok_or("the report has no runs")?;
    let mut out = Vec::new();
    for run in runs {
        // Rule id -> (tags and text used to find a CWE, default level).
        let mut rules: BTreeMap<&str, (String, &str)> = BTreeMap::new();
        let list = run.pointer("/tool/driver/rules").and_then(Value::as_array);
        for r in list.into_iter().flatten().take(20_000) {
            let about = format!(
                "{} {} {}",
                r.get("properties").unwrap_or(&Value::Null),
                s(r, "/helpUri"),
                r.get("relationships").unwrap_or(&Value::Null)
            );
            rules.insert(s(r, "/id"), (about, s(r, "/defaultConfiguration/level")));
        }
        for r in run
            .get("results")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if out.len() >= MAX_FINDINGS {
                return Ok(out);
            }
            let id = s(r, "/ruleId");
            let (about, default) = rules
                .get(id)
                .map(|(a, d)| (a.as_str(), *d))
                .unwrap_or(("", ""));
            let lvl = [s(r, "/level"), default, "warning"]
                .into_iter()
                .find(|x| !x.is_empty())
                .unwrap_or("warning");
            let loc = "/locations/0/physicalLocation";
            let raw = s(r, &format!("{loc}/artifactLocation/uri"));
            let Some(path) = project_path(raw) else {
                continue;
            };
            let line = r
                .pointer(&format!("{loc}/region/startLine"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let msg = s(r, "/message/text");
            let mut cwe = first_cwe(&[id, about, msg]);
            if cwe.is_empty() && tool == "gitleaks" {
                cwe = "CWE-798".into();
            }
            out.push(finding(tool, id, lvl, msg, &path, line, &cwe));
        }
    }
    Ok(out)
}

static ATTR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"([A-Za-z]+)="([^"]*)""#).expect("constant"));

fn unxml(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// cppcheck XML version 2: `<error id severity msg cwe>` with `<location file line>` children.
pub fn cppcheck(text: &str) -> Result<Vec<Finding>, String> {
    if !text.contains("<results") {
        return Err("the report has no results element".into());
    }
    let mut out = Vec::new();
    for block in text.split("<error ").skip(1).take(MAX_FINDINGS) {
        let head = block.split('>').next().unwrap_or("");
        let a: BTreeMap<String, String> = ATTR
            .captures_iter(head)
            .map(|c| (c[1].to_string(), unxml(&c[2])))
            .collect();
        let get = |k: &str| a.get(k).map(String::as_str).unwrap_or("");
        let loc: BTreeMap<String, String> = block
            .split("</error>")
            .next()
            .and_then(|b| b.split("<location ").nth(1))
            .and_then(|l| l.split('>').next())
            .map(|l| {
                ATTR.captures_iter(l)
                    .map(|c| (c[1].to_string(), unxml(&c[2])))
                    .collect()
            })
            .unwrap_or_default();
        let Some(path) = loc.get("file").and_then(|f| project_path(f)) else {
            continue;
        };
        let line = loc.get("line").and_then(|l| l.parse().ok()).unwrap_or(0);
        let cwe = if get("cwe").is_empty() {
            String::new()
        } else {
            first_cwe(&[&format!("CWE-{}", get("cwe"))])
        };
        out.push(finding(
            "cppcheck",
            get("id"),
            get("severity"),
            get("msg"),
            &path,
            line,
            &cwe,
        ));
    }
    Ok(out)
}

static GCC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:%(?:Error|Warning)[^:]*:\s*)?([^\s:][^:]*):(\d+):(?:(\d+):)?\s*(fatal error|error|warning|note)?(?:\[[^\]]*\])?:?\s*(.+)$")
        .expect("constant")
});

/// Compiler-style text: `file:line:column: warning: message`.
pub fn gcc(tool: &str, text: &str) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for l in text.lines() {
        if out.len() >= MAX_FINDINGS {
            break;
        }
        let Some(c) = GCC.captures(l) else { continue };
        let kind = c.get(4).map_or("warning", |m| m.as_str());
        if kind == "note" {
            continue; // Notes explain the line before; they are not findings of their own.
        }
        let Some(path) = project_path(&c[1]) else {
            continue;
        };
        let msg = &c[5];
        // `[-Wname]` at the end names the rule.
        let rule = msg
            .rsplit_once('[')
            .map(|(_, r)| r.trim_end_matches(']'))
            .filter(|r| r.starts_with("-W"))
            .unwrap_or(kind);
        let f = finding(
            tool,
            rule,
            if kind.contains("error") {
                "error"
            } else {
                kind
            },
            msg,
            &path,
            c[2].parse().unwrap_or(0),
            &first_cwe(&[msg]),
        );
        if !out.contains(&f) {
            out.push(f);
        }
    }
    out
}

/// ShellCheck `json1`.
pub fn shellcheck(text: &str) -> Result<Vec<Finding>, String> {
    let v: Value = serde_json::from_str(text).map_err(|_| "the report is not valid JSON")?;
    let list = v
        .get("comments")
        .and_then(Value::as_array)
        .ok_or("the report has no comments list")?;
    Ok(list
        .iter()
        .take(MAX_FINDINGS)
        .filter_map(|c| {
            let code = c.get("code").and_then(Value::as_u64).unwrap_or(0);
            let line = c.get("line").and_then(Value::as_u64).unwrap_or(0);
            Some(finding(
                "shellcheck",
                &format!("SC{code}"),
                s(c, "/level"),
                s(c, "/message"),
                &project_path(s(c, "/file"))?,
                line,
                "",
            ))
        })
        .collect())
}

/// Bandit JSON.
pub fn bandit(text: &str) -> Result<Vec<Finding>, String> {
    let v: Value = serde_json::from_str(text).map_err(|_| "the report is not valid JSON")?;
    let list = v
        .get("results")
        .and_then(Value::as_array)
        .ok_or("the report has no results")?;
    Ok(list
        .iter()
        .take(MAX_FINDINGS)
        .filter_map(|c| {
            let cwe = c
                .pointer("/issue_cwe/id")
                .and_then(Value::as_u64)
                .map(|n| format!("CWE-{n}"))
                .unwrap_or_default();
            let line = c.get("line_number").and_then(Value::as_u64).unwrap_or(0);
            let sev = match s(c, "/issue_severity") {
                "MEDIUM" => "warning",
                other => other,
            };
            Some(finding(
                "bandit",
                s(c, "/test_id"),
                sev,
                s(c, "/issue_text"),
                &project_path(s(c, "/filename"))?,
                line,
                &cwe,
            ))
        })
        .collect())
}

/// `cargo audit --json`.
pub fn cargo_audit(text: &str) -> Result<Vec<Finding>, String> {
    let v: Value = serde_json::from_str(text).map_err(|_| "the report is not valid JSON")?;
    let mut out = Vec::new();
    let vulns = v
        .pointer("/vulnerabilities/list")
        .and_then(Value::as_array)
        .ok_or("the report has no vulnerability list")?;
    let warns = v.get("warnings").and_then(Value::as_object);
    let warns = warns
        .into_iter()
        .flat_map(|m| m.values())
        .filter_map(Value::as_array)
        .flatten();
    for (x, lvl) in vulns
        .iter()
        .map(|x| (x, "error"))
        .chain(warns.map(|x| (x, "note")))
        .take(MAX_FINDINGS)
    {
        let msg = format!(
            "{} {}: {}",
            s(x, "/package/name"),
            s(x, "/package/version"),
            s(x, "/advisory/title")
        );
        out.push(finding(
            "cargo-audit",
            s(x, "/advisory/id"),
            lvl,
            &msg,
            "Cargo.lock",
            0,
            "CWE-1395",
        ));
    }
    Ok(out)
}

/// YARA text output: `rule path`.
pub fn yara(text: &str) -> Vec<Finding> {
    text.lines()
        .take(MAX_FINDINGS)
        .filter_map(|l| {
            let (rule, path) = l.split_once(' ')?;
            Some(finding(
                "yara",
                rule,
                "warning",
                &format!("The file matches the rule {rule}"),
                &project_path(path)?,
                0,
                "",
            ))
        })
        .collect()
}

/// Gives every finding its fingerprint: tool, rule, path and the text of the line (without spaces), plus a counter for
/// equal lines. `line_text` returns a line of a project file.
pub fn fingerprint(
    findings: &mut [Finding],
    line_text: &mut dyn FnMut(&str, u32) -> Option<String>,
) {
    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    for f in findings {
        let text = if f.line > 0 {
            line_text(&f.path, f.line)
        } else {
            None
        };
        let text = text.unwrap_or_else(|| f.message.clone());
        let squeezed: String = text
            .chars()
            .filter(|c| !c.is_whitespace())
            .take(400)
            .collect();
        let key = format!("{}\0{}\0{}\0{}", f.tool, f.rule, f.path, squeezed);
        let n = seen.entry(key.clone()).or_insert(0);
        *n += 1;
        f.fingerprint = crate::sha256_hex(format!("{key}\0{n}").as_bytes())[..32].to_string();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sarif_reads_rules_levels_and_refuses_outside_paths() {
        let t = r#"{"runs":[{"tool":{"driver":{"name":"x","rules":[{"id":"R1","properties":{"tags":["CWE-089: SQL"]},"defaultConfiguration":{"level":"error"}}]}},
          "results":[{"ruleId":"R1","message":{"text":"bad\u001b[31m \u202eword"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///work/src/a/b.py"},"region":{"startLine":7}}}]},
                     {"ruleId":"R1","message":{"text":"x"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/etc/passwd"}}}]},
                     {"ruleId":"R1","message":{"text":"x"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"../../etc/passwd"}}}]}]}]}"#;
        let f = sarif("semgrep", t).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(
            (
                f[0].path.as_str(),
                f[0].line,
                f[0].level.as_str(),
                f[0].cwe.as_str()
            ),
            ("a/b.py", 7, "error", "CWE-89")
        );
        assert!(!f[0].message.contains('\u{1b}') && !f[0].message.contains('\u{202e}'));
        assert!(sarif("x", "{}").is_err() && sarif("x", "nope").is_err());
    }

    #[test]
    fn secrets_in_scanner_messages_are_redacted() {
        let token = format!("ghp_{}", "a1B2c3D4e5".repeat(4)); // built here so that no secret scan sees a literal
        let f = finding("t", "r", "error", &format!("found {token}"), "a", 1, "");
        assert!(!f.message.contains(&token), "{}", f.message);
    }

    #[test]
    fn cppcheck_xml_and_gcc_text() {
        let x = r#"<results version="2"><errors><error id="bufferAccessOutOfBounds" severity="error" msg="Array &apos;a[4]&apos; index 9" cwe="788"><location file="/work/src/x.c" line="3" column="2"/></error>
        <error id="toomany" severity="information" msg="m"/></errors></results>"#;
        let f = cppcheck(x).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(
            (f[0].cwe.as_str(), f[0].line, f[0].message.as_str()),
            ("CWE-788", 3, "Array 'a[4]' index 9")
        );
        let g = gcc("sparse", "/work/src/k.c:12:5: warning: incorrect type in argument 1 (different address spaces)\n/work/src/k.c:12:5:    expected void\nk2.c:1: error: broken [-Wfoo]\nnoise\nk.c:3:1: note: here");
        assert_eq!(g[0].path, "k.c");
        assert!(g.iter().any(|f| f.rule == "-Wfoo" && f.level == "error"));
        assert!(!g.iter().any(|f| f.message == "here"));
        let v = gcc(
            "verilator-lint",
            "%Warning-WIDTH: a.v:4:3: Operator expects 8 bits",
        );
        assert_eq!((v[0].path.as_str(), v[0].line), ("a.v", 4));
    }

    #[test]
    fn fingerprints_survive_moved_lines_and_tell_twins_apart() {
        let mk = |line| finding("t", "r", "error", "m", "a.c", line, "");
        let mut one = vec![mk(3), mk(9)];
        let mut two = vec![mk(5), mk(11)];
        fingerprint(&mut one, &mut |_, _| Some("  gets(x);".into()));
        fingerprint(&mut two, &mut |_, _| Some("gets( x );".into()));
        assert_eq!(one[0].fingerprint, two[0].fingerprint);
        assert_eq!(one[1].fingerprint, two[1].fingerprint);
        assert_ne!(one[0].fingerprint, one[1].fingerprint);
    }
}
