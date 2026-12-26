// =============================================================================
// File: claude-rust/core/src/share_people_cli.rs
// Purpose: the `nexus share` commands about people and availability (community sharing hub plan rows CSH-31, CSH-50,
//          CSH-51, CSH-54, CSH-55, CSH-57; docs/commands/nexus-share-cli.md): publishers you trust, "it worked here",
//          keeping an item available, reporting a listing, and scores on hardware like yours. This module turns the
//          command line into one request to the local runtime; `share_cli` sends it.
// Inputs / trust boundaries: command-line arguments (local user).
// Outputs: a request (route, body, method), and for a request that makes something public the sentence that says what.
// Security controls:
//   - CWE-862 / CWE-359: a vote, a report and an announced promise leave this computer. Without `--yes` nothing is sent;
//     the program prints exactly what would be sent and to whom, and ends with exit code 2.
//   - CWE-20 / CWE-74: keys, addresses and checksums have a fixed form and are checked before they go into a URL.
//   - CWE-117 / CWE-150: names and notes are one line without control or direction characters, with a length limit.
//   - CWE-602: the runtime checks every rule again (used here, own item, withdrawn, limits).
// Dependencies: serde_json (workspace); share_cli (addresses, runtime address).
// =============================================================================

//! `nexus share trust`, `works`, `keep`, `report` and their relatives.

use serde_json::{json, Value};

use crate::share_cli::{is_address, runtime_url, CliErr, DEFAULT_RUNTIME};

/// The commands of this module.
pub const COMMANDS: &[&str] = &[
    "publishers",
    "publisher",
    "trust",
    "forget",
    "seen",
    "tried",
    "works",
    "broken",
    "kept",
    "keep",
    "unkeep",
    "keepers",
    "needed",
    "report",
    "hardware",
];

/// The reasons a report can give (nexus-share `hub::REPORT_REASONS`; the runtime refuses every other one).
const REASONS: &[&str] = &[
    "malware",
    "secret_leak",
    "illegal",
    "child_safety",
    "spam",
    "licence",
    "impersonation",
    "other",
];

/// Longest name for a publisher, in characters (the runtime's limit).
const MAX_NAME: usize = 60;
/// Longest note of a vote, in characters (the runtime's limit).
const MAX_VOTE_NOTE: usize = 280;
/// Longest note of a report, in characters (nexus-share `hub::MAX_REPORT_NOTE`).
const MAX_REPORT_NOTE: usize = 500;
/// Longest promise, in days (the runtime's limit).
const MAX_DAYS: u64 = 30;

/// One request to the local runtime.
#[derive(Debug, PartialEq)]
pub struct Request {
    /// Full address of the route.
    pub url: String,
    /// JSON body of a POST.
    pub body: Option<Value>,
    /// `GET` or `POST`.
    pub method: &'static str,
}

/// A usage error (exit code 2).
fn usage<T>(text: impl Into<String>) -> Result<T, CliErr> {
    Err((2, text.into()))
}

/// Checks a line of the person's own words.
///
/// # Security
/// No control or direction character, so it cannot forge a line or turn text around for a reader (CWE-117, CWE-150).
fn line(option: &str, s: &str, max: usize) -> Result<String, CliErr> {
    let bad = |c: char| {
        c.is_control()
            || matches!(c, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    let s = s.trim();
    if s.is_empty() || s.chars().count() > max || s.chars().any(bad) {
        return usage(format!(
            "{option} must be one line of 1 to {max} characters"
        ));
    }
    Ok(s.to_string())
}

/// True for `n` lowercase hexadecimal digits.
fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The options that a command takes, as `(name, has a value)`.
fn options(cmd: &str) -> &'static [(&'static str, bool)] {
    match cmd {
        "publisher" => &[("--mature", false)],
        "trust" => &[("--name", true)],
        "tried" => &[("--ask-hub", false)],
        "works" | "broken" => &[("--with", true), ("--note", true), ("--yes", false)],
        "keep" => &[("--days", true), ("--announce", false), ("--yes", false)],
        "report" => &[("--reason", true), ("--note", true), ("--yes", false)],
        _ => &[],
    }
}

/// Turns the command line of one of [`COMMANDS`] into a request.
///
/// @param cmd one of [`COMMANDS`]
/// @param rest everything after it
///
/// # Errors
/// Exit code 2 with a sentence for a wrong argument, and for a public action without `--yes`: then the sentence says
/// what would be sent.
///
/// # Security
/// `--yes` is read from this command line only, never from the environment or a file, so each public action is one
/// decision of the person who typed it (CWE-862).
pub fn plan(cmd: &str, rest: &[String]) -> Result<Request, CliErr> {
    let mut runtime = DEFAULT_RUNTIME.to_string();
    let mut given: Vec<(&str, String)> = Vec::new();
    let mut pos: Vec<&str> = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let known = options(cmd).iter().find(|(n, _)| n == a);
        let takes_value = a == "--runtime" || known.is_some_and(|(_, v)| *v);
        if !a.starts_with("--") {
            pos.push(a);
        } else if takes_value {
            let Some(v) = it.next() else {
                return usage(format!("{a} needs a value"));
            };
            match known {
                None => runtime = v.clone(),
                // SECURITY: an option given twice could hide what is sent (CWE-20).
                Some((n, _)) if given.iter().any(|(g, _)| g == n) => {
                    return usage(format!("{a} is given twice"))
                }
                Some((n, _)) => given.push((n, v.clone())),
            }
        } else if let Some((n, _)) = known {
            given.push((n, String::new()));
        } else {
            return usage(format!("unknown option {a}"));
        }
    }
    runtime_url(&runtime).map_err(|e| (2, e))?;
    let share = format!("{}/v1/nexus/swarm/share", runtime.trim_end_matches('/'));
    let option = |n: &str| given.iter().find(|(g, _)| *g == n).map(|(_, v)| v.as_str());
    let has = |n: &str| option(n).is_some();
    let get = |path: String| {
        Ok(Request {
            url: format!("{share}/{path}"),
            body: None,
            method: "GET",
        })
    };
    let post = |path: &str, body: Value| {
        Ok(Request {
            url: format!("{share}/{path}"),
            body: Some(body),
            method: "POST",
        })
    };

    // Commands without an argument.
    match (cmd, pos.as_slice()) {
        ("publishers", []) => return get("publishers".into()),
        ("kept", []) => return get("keep".into()),
        ("needed", []) => return post("needed", json!({})),
        _ => {}
    }
    let [arg] = pos.as_slice() else {
        return usage(format!(
            "wrong arguments for {cmd}; see `nexus share --help`"
        ));
    };

    // Commands about a publisher.
    if matches!(cmd, "publisher" | "trust" | "forget" | "seen") {
        // SECURITY: the whole key, never a name: two publishers can use the same name (CWE-345).
        if !hex(arg, 64) {
            return usage("KEY must be the publisher's whole key: 64 characters 0-9 and a-f; `nexus share installed` and `search` show it");
        }
        return match cmd {
            "publisher" => get(format!("publisher?key={arg}&mature={}", has("--mature"))),
            "trust" => {
                let mut body = json!({"key": arg, "action": "trust"});
                if let Some(n) = option("--name") {
                    body["name"] = line("--name", n, MAX_NAME)?.into();
                }
                post("publishers", body)
            }
            _ => post("publishers", json!({"key": arg, "action": cmd})),
        };
    }

    // Everything else is about one item.
    if !is_address(arg) {
        return usage("CID must be the address of an item (bafkrei...); `nexus share installed` and `nexus share search` show it");
    }
    // SECURITY: a public action needs `--yes`; without it the person reads what would be sent (CWE-862, CWE-359).
    let agreed = |what: String| {
        if has("--yes") {
            Ok(())
        } else {
            usage(format!("nothing was sent. {what} Add --yes to send it."))
        }
    };
    match cmd {
        "hardware" => get(format!("hardware?cid={arg}")),
        "tried" if has("--ask-hub") => post("votes", json!({"cid": arg})),
        "tried" => get(format!("votes?cid={arg}")),
        "works" | "broken" => {
            let works = cmd == "works";
            let mut body = json!({"cid": arg, "works": works});
            let mut also = String::new();
            if let Some(w) = option("--with") {
                if !w.strip_prefix("sha256:").is_some_and(|h| hex(h, 64)) {
                    return usage("--with must be sha256: and 64 characters 0-9 and a-f; `nexus share tried CID` shows the models you used the item with");
                }
                body["with"] = w.into();
                also.push_str(&format!(", the checksum of your model file ({w})"));
            }
            if let Some(n) = option("--note") {
                let n = line("--note", n, MAX_VOTE_NOTE)?;
                also.push_str(&format!(", your note \"{n}\""));
                body["note"] = n.into();
            }
            agreed(format!(
                "Your hub would show everyone: \"{}\" for {arg}{also}, the time and your publisher key.",
                if works { "it worked" } else { "it did not work" }
            ))?;
            post("vote", body)
        }
        "keep" => {
            let days = match option("--days").map(str::parse::<u64>) {
                Some(Ok(d)) if (1..=MAX_DAYS).contains(&d) => d,
                _ => return usage(format!("--days must be a number from 1 to {MAX_DAYS}")),
            };
            let announce = has("--announce");
            if announce {
                agreed(format!(
                    "Your hub would show everyone that your publisher key keeps {arg} available for {days} days."
                ))?;
            }
            post(
                "keep",
                json!({"cid": arg, "days": days, "announce": announce}),
            )
        }
        "unkeep" => post("keep/stop", json!({"cid": arg})),
        "keepers" => post("keepers", json!({"cid": arg})),
        "report" => {
            let reason = option("--reason").unwrap_or("");
            if !REASONS.contains(&reason) {
                return usage(format!("--reason must be one of {}", REASONS.join(", ")));
            }
            let note = match option("--note") {
                Some(n) => line("--note", n, MAX_REPORT_NOTE)?,
                None => String::new(),
            };
            let said = if note.is_empty() {
                String::new()
            } else {
                format!(", your note \"{note}\"")
            };
            agreed(format!(
                "The moderators of your hub would get the item {arg}, the reason {reason}{said}. Your key is not sent; the \
                 server sees your network address."
            ))?;
            post(
                "report",
                json!({"cid": arg, "reason": reason, "note": note}),
            )
        }
        _ => usage(format!(
            "wrong arguments for {cmd}; see `nexus share --help`"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CID: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    const SHARE: &str = "http://127.0.0.1:11436/v1/nexus/swarm/share";

    fn run(line: &[&str]) -> Result<Request, CliErr> {
        let rest: Vec<String> = line[1..].iter().map(|s| s.to_string()).collect();
        plan(line[0], &rest)
    }
    fn is(r: Result<Request, CliErr>, method: &str, path: &str, body: Option<Value>) {
        let r = r.unwrap();
        assert_eq!(
            (r.method, r.url, r.body),
            (method, format!("{SHARE}/{path}"), body)
        );
    }

    #[test]
    fn each_command_asks_its_own_route() {
        let key = "ab".repeat(32);
        let k = key.as_str();
        is(run(&["publishers"]), "GET", "publishers", None);
        is(run(&["kept"]), "GET", "keep", None);
        is(run(&["needed"]), "POST", "needed", Some(json!({})));
        is(
            run(&["publisher", k]),
            "GET",
            &format!("publisher?key={k}&mature=false"),
            None,
        );
        is(
            run(&["trust", k, "--name", " Ada "]),
            "POST",
            "publishers",
            Some(json!({"key": k, "action": "trust", "name": "Ada"})),
        );
        for c in ["forget", "seen"] {
            is(
                run(&[c, k]),
                "POST",
                "publishers",
                Some(json!({"key": k, "action": c})),
            );
        }
        is(
            run(&["hardware", CID]),
            "GET",
            &format!("hardware?cid={CID}"),
            None,
        );
        is(
            run(&["tried", CID]),
            "GET",
            &format!("votes?cid={CID}"),
            None,
        );
        is(
            run(&["tried", CID, "--ask-hub"]),
            "POST",
            "votes",
            Some(json!({"cid": CID})),
        );
        is(
            run(&["keep", CID, "--days", "14"]),
            "POST",
            "keep",
            Some(json!({"cid": CID, "days": 14, "announce": false})),
        );
        is(
            run(&["unkeep", CID]),
            "POST",
            "keep/stop",
            Some(json!({"cid": CID})),
        );
        is(
            run(&["keepers", CID]),
            "POST",
            "keepers",
            Some(json!({"cid": CID})),
        );
    }

    /// SECURITY: nothing public without `--yes`, and the refusal names everything that would be sent (CWE-862, CWE-359).
    #[test]
    fn a_public_action_says_what_it_sends_and_needs_a_yes() {
        let with = format!("sha256:{}", "0a".repeat(32));
        let vote = ["works", CID, "--with", &with, "--note", "fine on my laptop"];
        let (code, said) = run(&vote).unwrap_err();
        assert_eq!(code, 2);
        for part in [
            "nothing was sent",
            "it worked",
            CID,
            with.as_str(),
            "fine on my laptop",
            "publisher key",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }
        is(
            run(&[&vote[..], &["--yes"]].concat()),
            "POST",
            "vote",
            Some(json!({"cid": CID, "works": true, "with": with, "note": "fine on my laptop"})),
        );
        is(
            run(&["broken", CID, "--yes"]),
            "POST",
            "vote",
            Some(json!({"cid": CID, "works": false})),
        );
        let (code, said) = run(&["keep", CID, "--days", "7", "--announce"]).unwrap_err();
        assert!(code == 2 && said.contains("7 days"), "{said}");
        is(
            run(&["keep", CID, "--days", "7", "--announce", "--yes"]),
            "POST",
            "keep",
            Some(json!({"cid": CID, "days": 7, "announce": true})),
        );
        let (code, said) = run(&["report", CID, "--reason", "spam", "--note", "ads"]).unwrap_err();
        assert!(
            code == 2 && said.contains("spam") && said.contains("ads"),
            "{said}"
        );
        is(
            run(&["report", CID, "--reason", "spam", "--yes"]),
            "POST",
            "report",
            Some(json!({"cid": CID, "reason": "spam", "note": ""})),
        );
    }

    #[test]
    fn wrong_arguments_never_become_a_request() {
        let key = "ab".repeat(32);
        let upper = key.to_uppercase();
        let long = "n".repeat(61);
        let bad: &[&[&str]] = &[
            &["publishers", "x"],
            &["publisher", "Ada"],
            &["trust", &upper],
            &["trust", &key, "--name", ""],
            &["trust", &key, "--name", &long],
            &["trust", &key, "--name", "a\nb"],
            &["trust", &key, "--name", "a\u{202e}b"],
            &["trust", &key, "--name", "a", "--name", "b"],
            &["forget", &key, "--name", "a"],
            &["publisher", &key, "--runtime", "http://192.168.1.5:11435"],
            &["works"],
            &["works", "../x", "--yes"],
            &["works", CID, CID, "--yes"],
            &["works", CID, "--with", "my-model.gguf", "--yes"],
            &["works", CID, "--note"],
            &["keep", CID],
            &["keep", CID, "--days", "0"],
            &["keep", CID, "--days", "31"],
            &["keep", CID, "--days", "-1"],
            &["report", CID, "--yes"],
            &["report", CID, "--reason", "boring", "--yes"],
            &["kept", "--yes"],
            &["hardware", "x&y=1"],
        ];
        for b in bad {
            assert_eq!(run(b).unwrap_err().0, 2, "{b:?}");
        }
    }
}
