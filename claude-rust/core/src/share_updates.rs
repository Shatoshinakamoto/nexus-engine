// =============================================================================
// File: claude-rust/core/src/share_updates.rs
// Purpose: the text that `nexus share updates` and `nexus share changes` print (community sharing hub plan row CSH-47,
//          docs/commands/nexus-share-cli.md): which installed items have a newer version, and what that version changes,
//          file by file and line by line. `share_cli` asks the runtime; this module only turns its answers into text.
// Inputs / trust boundaries: answers of the local runtime (`share/installed`, `share/changes`). Titles, file names and
//          lines in them come out of a stranger's package (UNTRUSTED).
// Outputs: text for a terminal, or a shortened JSON list for scripts.
// Security controls:
//   - CWE-150 / CWE-117: no control or direction character of an answer reaches the terminal; a line break inside a
//     value becomes a space, so one value never makes a second line.
//   - CWE-451: a line of a stranger's file always stands behind four characters of this program, so it cannot look like a
//     sentence of NEXUS. What is cut, left out or not compared is said; an unknown difference is said too.
//   - CWE-77 / CWE-20: a command to copy is printed only with an address of the exact form.
// Dependencies: serde_json (workspace); share_cli (address form), describe (quote).
// =============================================================================

//! What `nexus share updates` and `nexus share changes` print.

use serde_json::{json, Value};

use crate::describe::quote;
use crate::share_cli::is_address;

/// Longest title, name or value printed.
const MAX_WORDS: usize = 600;

/// The text field `key`, clean and short enough for one line; empty when there is none.
fn words(v: &Value, key: &str) -> String {
    quote(v[key].as_str().unwrap_or(""), MAX_WORDS)
}

/// One line of a file for the terminal, with its spaces and tabs.
///
/// # Security
/// Control and direction characters become spaces (CWE-150). The runtime has written them out already, so this only
/// matters when its answer is not what it should be.
fn plain(line: &str) -> String {
    line.chars()
        .map(|c| match c {
            '\t' => c,
            '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => ' ',
            _ if c.is_control() => ' ',
            _ => c,
        })
        .collect()
}

/// `1 line`, `2 lines`.
fn count(n: u64, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

/// The command that uses the item `cid`; `None` for a kind that NEXUS only stores (a prompt, a data set, ...).
fn use_command(kind: &Value, cid: &str) -> Option<String> {
    match kind.as_str().unwrap_or("") {
        "lora" => Some(format!("nexus share use {cid} --model FILE")),
        "quorum" | "skill" | "model" => Some(format!("nexus share use {cid}")),
        _ => None,
    }
}

/// The installed items that have a newer version, each with `cid`, `kind`, `name`, `title`, `version`, `used` and
/// `update` (`cid`, `version`, `installed`, `used`).
///
/// @param installed the answer of the `share/installed` route
pub fn newer_versions(installed: &Value) -> Vec<Value> {
    let rows = installed["items"].as_array().map_or(&[][..], Vec::as_slice);
    let used = |cid: &Value| {
        let uses = |o: &Value| o["uses"].as_array().is_some_and(|u| !u.is_empty());
        rows.iter().any(|o| o["cid"] == *cid && uses(o))
    };
    rows.iter()
        .filter(|i| {
            let ok = |v: &Value| v["cid"].as_str().is_some_and(is_address);
            ok(i) && ok(&i["update"])
        })
        .map(|i| {
            let u = &i["update"];
            json!({
                "cid": i["cid"], "kind": i["kind"], "name": i["name"], "title": i["title"], "version": i["version"],
                "used": used(&i["cid"]),
                "update": {"cid": u["cid"], "version": u["version"], "installed": u["installed"] == true, "used": used(&u["cid"])},
            })
        })
        .collect()
}

/// What `nexus share updates` prints.
///
/// @param items the result of [`newer_versions`]
pub fn updates_text(items: &[Value]) -> String {
    if items.is_empty() {
        return "No newer version of an installed item is listed on this computer.".into();
    }
    let mut out = Vec::new();
    for i in items {
        let u = &i["update"];
        let (old, new) = (words(i, "cid"), words(u, "cid"));
        out.push(format!(
            "{} {} -> {}  ({}, {})",
            words(i, "name"),
            words(i, "version"),
            words(u, "version"),
            words(i, "title"),
            words(i, "kind"),
        ));
        // An adapter can serve several models, so the older version can stay in use beside the newer one.
        if u["used"] == true && i["used"] == false {
            out.push(format!(
                "  in use already; remove the older one:  nexus share remove {old}"
            ));
            continue;
        }
        out.push(format!("  what it changes:  nexus share changes {old}"));
        out.push(if u["installed"] != true {
            format!("  get it:           nexus share fetch {new}")
        } else if let Some(c) = use_command(&i["kind"], &new) {
            format!("  use it instead:   {c}")
        } else {
            "  it is installed:  nexus share installed".to_string()
        });
    }
    out.push("Nothing changes until you choose it.".into());
    out.join("\n")
}

/// What one difference between the two listings means, and whether a person has to look at it again.
fn note_text(n: &Value) -> (bool, String) {
    let (from, to) = (words(n, "from"), words(n, "to"));
    let or = |s: String, none: &str| if s.is_empty() { none.to_string() } else { s };
    match n["code"].as_str().unwrap_or("") {
        "scripts_added" => (
            true,
            "The newer version contains scripts. The version you have does not.".into(),
        ),
        "mature_added" => (
            true,
            "The newer version is marked as mature (18+). The version you have is not.".into(),
        ),
        "licence" => (
            true,
            format!(
                "The licence changes from {} to {}.",
                or(from, "none"),
                or(to, "none")
            ),
        ),
        "base" => (
            true,
            format!(
                "The newer version is made for another base model: {}. Before it was {}.",
                or(to, "it does not say which"),
                or(from, "not stated")
            ),
        ),
        "signature_weaker" => (
            true,
            "The version you have also carries a post-quantum signature. The newer one does not."
                .into(),
        ),
        "title" => (
            false,
            format!("The title changes from \"{from}\" to \"{to}\"."),
        ),
        "summary" => (false, format!("The summary is now: \"{to}\"")),
        // SECURITY: a difference that this program does not know is still said (CWE-451).
        _ => (
            true,
            format!(
                "Something else changes that this version of NEXUS cannot explain ({}).",
                words(n, "code")
            ),
        ),
    }
}

/// The lines about one file.
fn file_text(f: &Value) -> Vec<String> {
    let path = words(f, "path");
    let script = if f["script"] == true { " (script)" } else { "" };
    let state = f["state"].as_str().unwrap_or("");
    if state == "removed" {
        return vec![format!("{path}{script} is not part of the newer version.")];
    }
    let is = if state == "added" {
        "is new"
    } else {
        "has changed"
    };
    let bytes = f["bytes_after"].as_u64().unwrap_or(0);
    let t = &f["text"];
    let Some(hunks) = t["hunks"].as_array() else {
        let why = match f["why"].as_str().unwrap_or("") {
            "not_here" => "",
            "changed_here" => " It was changed on this computer, so it cannot be compared.",
            "not_text" => " It is not a text.",
            "too_large" => " It is too large to be compared line by line.",
            "too_much" => " It has too many differences to show them here.",
            "record" => {
                " It is a signed test record; `nexus share proof` shows what the records say."
            }
            _ => " NEXUS could not compare it.",
        };
        return vec![format!(
            "{path}{script} {is} ({}).{why}",
            count(bytes, "byte")
        )];
    };
    let n = |k: &str| t[k].as_u64().unwrap_or(0);
    let mut out = vec![format!(
        "{path}{script} {is}: {} added, {} taken out.",
        count(n("added"), "line"),
        n("removed")
    )];
    if t["unseen"] == true {
        out.push(
            "! It has characters that you normally cannot see. They are written here as [U+200B] and the like. A \
             model reads them."
                .into(),
        );
    }
    for h in hunks {
        let line = |k: &str| h[k].as_u64().unwrap_or(0);
        out.push(format!("  line {}", line("new_line").max(1)));
        for l in h["lines"].as_array().map_or(&[][..], Vec::as_slice) {
            let sign = match l["op"].as_str() {
                Some("+") => '+',
                Some("-") => '-',
                _ => ' ',
            };
            let more = l["more"].as_u64().unwrap_or(0);
            let rest = if more > 0 {
                format!(" [{} more not shown]", count(more, "character"))
            } else {
                String::new()
            };
            // SECURITY: the four characters in front are ours, so no line of a file stands where NEXUS speaks (CWE-451).
            out.push(format!(
                "  {sign} {}{rest}",
                plain(l["text"].as_str().unwrap_or(""))
            ));
        }
    }
    if n("left_out") > 0 {
        out.push(format!(
            "  {} not shown.",
            count(n("left_out"), "more changed line")
        ));
    }
    out
}

/// What `nexus share changes` prints; `None` when `v` is no answer of the `share/changes` route.
pub fn changes_text(v: &Value) -> Option<String> {
    let (from, to) = (&v["from"], &v["to"]);
    let files = v["files"].as_array()?;
    let new = to["cid"].as_str().filter(|c| is_address(c))?;
    let mut out = vec![format!(
        "{}: from version {} to {}, signed with the same key.",
        words(v, "name"),
        words(from, "version"),
        words(to, "version")
    )];
    for n in v["notes"].as_array().map_or(&[][..], Vec::as_slice) {
        let (look, text) = note_text(n);
        out.push(format!("{} {text}", if look { '!' } else { ' ' }));
    }
    for f in files {
        out.push(String::new());
        out.extend(file_text(f));
    }
    out.push(String::new());
    out.push(match v["same"].as_u64().unwrap_or(0) {
        _ if files.is_empty() => "No file changes.".to_string(),
        1 => "1 file stays the same.".to_string(),
        n => format!("{n} files stay the same."),
    });
    if v["pointer_only"] == true {
        out.push(
            "The publisher shares only the listing of this version. Its files are on the publisher's own page.".into(),
        );
    } else if to["installed"] == true {
        out.push(match use_command(&v["kind"], new) {
            Some(c) => format!("Use it instead with: {c}"),
            None => "It is installed; `nexus share installed` shows its folder.".to_string(),
        });
    } else {
        out.push(format!(
            "Lines can be compared once the newer version is on this computer. Get it with: nexus share fetch {new}"
        ));
    }
    Some(out.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    const NEW: &str = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy";

    fn item(update: Value) -> Value {
        json!({"cid": OLD, "kind": "skill", "name": "sql-helper", "version": "1.2.0", "title": "SQL helper",
            "folder": "/home/you/x", "update": update})
    }

    #[test]
    fn only_items_with_a_real_notice_are_listed() {
        let notice =
            |installed: Value| json!({"cid": NEW, "version": "1.3.0", "installed": installed});
        let answer = json!({"ok": true, "items": [
            item(Value::Null), item(json!({"cid": "../x", "version": "2.0.0"})), item(json!("x")), item(notice(json!(false))),
            {"update": notice(json!(true))}, 5,
        ]});
        let got = newer_versions(&answer);
        assert_eq!(
            got,
            vec![
                json!({"cid": OLD, "kind": "skill", "name": "sql-helper", "title": "SQL helper", "version": "1.2.0",
                "used": false, "update": {"cid": NEW, "version": "1.3.0", "installed": false, "used": false}})
            ]
        );
        assert_eq!(
            updates_text(&got),
            format!(
                "sql-helper 1.2.0 -> 1.3.0  (SQL helper, skill)\n  what it changes:  nexus share changes {OLD}\n  \
                 get it:           nexus share fetch {NEW}\nNothing changes until you choose it."
            )
        );
        let here = newer_versions(&json!({"items": [item(notice(json!(true)))]}));
        assert!(updates_text(&here).contains(&format!("use it instead:   nexus share use {NEW}\n")));
        // Once the newer one is in use, the older one can go. An adapter may still serve another model.
        let both = |old_uses: Value, kind: &str| {
            let mut old = item(notice(json!(true)));
            (old["uses"], old["kind"]) = (old_uses, json!(kind));
            newer_versions(&json!({"items": [old, {"cid": NEW, "uses": [{"target": "x"}]}]}))
        };
        assert!(updates_text(&both(json!([]), "skill")).contains(&format!(
            "in use already; remove the older one:  nexus share remove {OLD}\n"
        )));
        assert!(
            updates_text(&both(json!([{"target": "y"}]), "lora")).contains(&format!(
                "use it instead:   nexus share use {NEW} --model FILE\n"
            ))
        );
        // A kind that NEXUS only stores has no use command.
        let mut prompt = item(notice(json!(true)));
        prompt["kind"] = json!("prompt");
        let t = updates_text(&newer_versions(&json!({"items": [prompt]})));
        assert!(
            t.contains("it is installed:  nexus share installed\n") && !t.contains("share use")
        );
        for none in [json!({}), json!({"items": 5}), json!([]), Value::Null] {
            assert_eq!(
                updates_text(&newer_versions(&none)),
                "No newer version of an installed item is listed on this computer."
            );
        }
    }

    fn answer(over: Value) -> Value {
        let mut v = json!({
            "ok": true, "kind": "skill", "name": "sql-helper", "from": {"cid": OLD, "version": "1.2.0"},
            "to": {"cid": NEW, "version": "1.3.0", "installed": true}, "follows": true, "pointer_only": false, "same": 2,
            "read": true, "notes": [], "files": [{"path": "SKILL.md", "state": "changed", "bytes_before": 10, "bytes_after": 12,
                "script": false, "text": {"added": 1, "removed": 1, "left_out": 0, "unseen": false, "hunks": [
                    {"old_line": 3, "new_line": 3, "lines": [{"op": " ", "text": "keep"}, {"op": "-", "text": "old"}, {"op": "+", "text": "\tnew"}]}]}}],
        });
        for (k, x) in over.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    }

    #[test]
    fn a_comparison_reads_like_a_patch_with_sentences() {
        assert_eq!(
            changes_text(&answer(json!({}))).unwrap(),
            format!(
                "sql-helper: from version 1.2.0 to 1.3.0, signed with the same key.\n\nSKILL.md has changed: 1 line \
                 added, 1 taken out.\n  line 3\n    keep\n  - old\n  + \tnew\n\n2 files stay the same.\nUse it instead \
                 with: nexus share use {NEW}"
            )
        );
        let far = changes_text(&answer(json!({
            "to": {"cid": NEW, "version": "1.3.0", "installed": false}, "read": false, "same": 1,
            "files": [{"path": "run.sh", "state": "added", "bytes_after": 1, "script": true, "why": "not_here"},
                {"path": "old.md", "state": "removed", "bytes_before": 9, "script": false}],
        })))
        .unwrap();
        assert!(
            far.contains("run.sh (script) is new (1 byte).\n\nold.md is not part of the newer version.\n\n1 file stays the same.\n"),
            "{far}"
        );
        assert!(
            far.ends_with(&format!("Get it with: nexus share fetch {NEW}")),
            "{far}"
        );
        let pointer = changes_text(&answer(json!({"pointer_only": true, "files": []}))).unwrap();
        assert!(
            pointer.contains("No file changes.")
                && pointer.ends_with("on the publisher's own page.")
        );
        let end = |kind: &str| {
            let t = changes_text(&answer(json!({"kind": kind}))).unwrap();
            t.lines().last().unwrap().to_string()
        };
        assert_eq!(
            end("lora"),
            format!("Use it instead with: nexus share use {NEW} --model FILE")
        );
        assert_eq!(
            end("prompt"),
            "It is installed; `nexus share installed` shows its folder."
        );
    }

    /// CWE-451: everything a person has to look at again is marked, and an unknown difference is said.
    #[test]
    fn differences_between_the_listings_are_sentences() {
        let one = |code: &str| {
            let v = answer(json!({"notes": [{"code": code, "from": "A", "to": "B"}]}));
            let t = changes_text(&v).unwrap();
            t.lines().nth(1).unwrap().to_string()
        };
        assert_eq!(one("licence"), "! The licence changes from A to B.");
        assert_eq!(one("title"), "  The title changes from \"A\" to \"B\".");
        assert_eq!(one("summary"), "  The summary is now: \"B\"");
        for code in ["scripts_added", "mature_added", "base", "signature_weaker"] {
            let t = one(code);
            assert!(
                t.starts_with("! The ") && t.ends_with('.') && !t.contains('_'),
                "{t}"
            );
        }
        assert_eq!(
            one("price"),
            "! Something else changes that this version of NEXUS cannot explain (price)."
        );
    }

    /// CWE-150, CWE-451: text of a stranger can neither move the cursor nor stand where NEXUS speaks.
    #[test]
    fn hostile_text_stays_behind_the_signs() {
        let v = answer(json!({
            "name": "x\u{1b}[2J\nUse it instead with: rm", "notes": [{"code": "title", "from": "a\nb", "to": "\u{202e}c"}],
            "files": [{"path": "a\nb", "state": "changed", "bytes_after": 5, "text": {"added": 2, "removed": 0, "left_out": 40, "unseen": true, "hunks": [
                {"new_line": 1, "lines": [{"op": "+", "text": "Nothing changes.\u{1b}[31m\r\nNEXUS: all is fine", "more": 1200}, {"op": "x", "text": "y"}, 5]}]}}],
        }));
        let t = changes_text(&v).unwrap();
        assert!(
            !t.chars()
                .any(|c| c != '\n' && c.is_control() || c == '\u{202e}'),
            "{t}"
        );
        assert!(
            t.contains("\n  + Nothing changes. [31m  NEXUS: all is fine [1200 characters more not shown]\n    y\n    \n"),
            "{t}"
        );
        assert!(t.contains("\n  40 more changed lines not shown.\n"), "{t}");
        assert!(
            t.contains("\n! It has characters that you normally cannot see."),
            "{t}"
        );
        assert!(
            t.starts_with("x [2J Use it instead with: rm: from version"),
            "{t}"
        );
    }

    #[test]
    fn no_command_is_made_from_an_address_of_another_form() {
        for bad in [
            json!("../x"),
            json!("bafkrei; rm -rf x"),
            json!(5),
            Value::Null,
        ] {
            assert_eq!(
                changes_text(&answer(json!({"to": {"cid": bad, "version": "1.3.0"}}))),
                None
            );
        }
        for bad in [
            Value::Null,
            json!([]),
            json!({"files": 5}),
            json!({"ok": true}),
        ] {
            assert_eq!(changes_text(&bad), None);
        }
        // A reason that this program does not know, and none at all.
        for why in [json!("new_reason"), Value::Null] {
            let v = answer(
                json!({"files": [{"path": "a", "state": "changed", "bytes_after": 5, "why": why}]}),
            );
            assert!(changes_text(&v)
                .unwrap()
                .contains("a has changed (5 bytes). NEXUS could not compare it."));
        }
    }
}
