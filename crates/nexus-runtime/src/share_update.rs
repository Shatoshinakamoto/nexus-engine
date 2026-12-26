//! File: crates/nexus-runtime/src/share_update.rs
//!
//! Security summary: CWE-20, CWE-22, CWE-150, CWE-345, CWE-400, CWE-451, CWE-829, NIST CM-3, CM-11, SI-7 (details
//! below).
//!
//! Purpose: update notices for installed community items (community sharing hub plan row CSH-47). When the publisher of
//! an installed item has listed a higher version, "My community items" says so, and the person can see what the newer
//! version changes before it takes the place of the one they have. Agents read skills, prompts and quorums as
//! instructions, so for these the changed lines are shown, not only the names of the files.
//!
//! - The notice is the field `update` of `GET /v1/nexus/swarm/share/installed` ([`notice`]).
//! - `GET /v1/nexus/swarm/share/changes?from=<item>&to=<newer version>` (management token, reads only) compares the two
//!   signed listings and, as far as the files are on this computer, their texts ([`changes`]).
//!
//! The newer version is got and used with the routes that exist for that (`share/fetch`, `share/use`); the use route
//! already lets a version of the same package by the same key take the place of the older one.
//!
//! Inputs/outputs and trust boundaries: two addresses from the owner's app (untrusted); signed manifests and files of
//! strangers (UNTRUSTED, checked by `share_installed`). The answer goes to the owner's app.
//!
//! Security controls:
//! - Nothing happens by itself (CWE-829, NIST CM-3, CM-11): nothing is fetched, used or replaced here. The notice comes
//!   from the list on this computer, so asking for it tells nobody what is installed.
//! - Whose version (CWE-345): same publisher key, same name, same kind and a higher number
//!   (`nexus_share::index::is_update`); a withdrawn version is never offered.
//! - The texts are the signed ones: size and SHA-256 of every file are checked against its manifest (NIST SI-7).
//! - What is shown is what is there (CWE-451, CWE-150): characters that nobody can see, or that turn the direction of a
//!   text, are written out as `[U+202E]`. A line that is cut, a line that is left out and a file that is not compared
//!   are all stated.
//! - Paths come from the signed list, whose check allow-lists every segment (CWE-22).
//! - Limits for file size, lines, comparisons and answer size (CWE-400); fixed codes in every refusal (CWE-209).
//!
//! Dependencies: crate modules, nexus-share (index, kinds, manifest, proof), axum, serde, serde_json. No new
//! third-party package.

use std::collections::BTreeMap;
use std::path::Path;

use axum::extract::Query;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_share::hub::Revocations;
use nexus_share::index::{is_update, Index};
use nexus_share::manifest::{FileEntry, Verified};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::fourth_mode_typed_output::line_ops;
use crate::share_installed::{installed_dir, item_cid, real_dir, signed_manifest, ItemFiles};
use crate::share_routes::{index_path, share_dir};

/// Largest file that is compared line by line (bytes).
const MAX_TEXT: u64 = 256 * 1024;
/// Most lines of one file, after its equal start and end were taken off, that are aligned with each other.
const MAX_LINES: usize = 2_000;
/// Most pairs of lines that one answer may look at (each needs 4 bytes while its file is compared).
const MAX_PAIRS: usize = 16_000_000;
/// Most text of all shown lines together (bytes).
const MAX_SHOWN: usize = 256 * 1024;
/// Longest line that is shown whole (characters).
const MAX_LINE: usize = 4_000;
/// What a shown line costs besides its text: its sign, names and quotes in the answer. Counted, so that many short lines
/// cannot make a long answer either.
const LINE_COST: usize = 24;
/// Equal lines shown before and after a change.
const CONTEXT: usize = 2;

/// One line of a comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Line {
    /// `+` only in the newer version, `-` only in the one that is here, ` ` in both.
    pub op: char,
    pub text: String,
    /// Characters of the line that are not shown.
    #[serde(skip_serializing_if = "is_zero")]
    pub more: usize,
}

/// Lines that follow each other, with the numbers of the first one in the old and in the new text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hunk {
    pub old_line: usize,
    pub new_line: usize,
    pub lines: Vec<Line>,
}

/// How the text of one file differs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TextChange {
    /// New and removed lines, also those that are not shown.
    pub added: usize,
    pub removed: usize,
    pub hunks: Vec<Hunk>,
    /// Changed lines that are not shown because the answer would become too long.
    pub left_out: usize,
    /// A new line has characters that nobody can see; they are shown as `[U+200B]`.
    pub unseen: bool,
}

/// One file that is not the same in both versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileChange {
    pub path: String,
    /// `added`, `removed` or `changed`.
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_before: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_after: Option<u64>,
    /// The file counts as a script or command.
    pub script: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<TextChange>,
    /// Why there is no `text`: `not_here` (the newer version is not on this computer yet), `changed_here` (somebody
    /// changed the installed file), `not_text`, `too_large`, `too_much` (the answer is full) or `record` (a signed test
    /// record, which `share/proof` reads).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<&'static str>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde calls it with a reference
fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// True for a character that a person cannot see, or that turns the direction of the text around it.
///
/// Joiners and style selectors are part of normal words and emoji, so only a second one in a row counts: such a row can
/// carry a message that a model reads and a person does not.
fn unseen(c: char, before: Option<char>) -> bool {
    let soft = |c| matches!(c, '\u{200c}' | '\u{200d}' | '\u{fe00}'..='\u{fe0f}');
    match c {
        '\t' => false,
        '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{feff}' => {
            true
        }
        '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{e0000}'..='\u{e01ef}' => true,
        _ => c.is_control() || (soft(c) && before.is_some_and(soft)),
    }
}

/// `line` as it may be shown, and whether it had unseen characters.
///
/// # Security
/// Unseen characters are written out instead of being removed, so that two lines which differ only in them do not look
/// the same (CWE-451). The rest of a cut line is counted (CWE-400).
fn shown(op: char, line: &str) -> (Line, bool) {
    let (mut text, mut before, mut found) = (String::new(), None, false);
    let mut chars = line.chars();
    for c in chars.by_ref().take(MAX_LINE) {
        if unseen(c, before) {
            text.push_str(&format!("[U+{:04X}]", u32::from(c)));
            found = true;
        } else {
            text.push(c);
        }
        before = Some(c);
    }
    let more = chars.count();
    (Line { op, text, more }, found)
}

/// The lines of a text, without their line breaks.
fn lines(text: &str) -> Vec<&str> {
    let mut v: Vec<&str> = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    // The text after the last line break is no line when it is empty.
    if v.last() == Some(&"") {
        v.pop();
    }
    v
}

/// What one answer may still hold.
struct Room {
    pairs: usize,
    shown: usize,
}

/// Compares two texts line by line; `None` when that would take more than there is room for.
fn compare(old: &str, new: &str, room: &mut Room) -> Option<TextChange> {
    let (a, b) = (lines(old), lines(new));
    let same = |x: &(&&str, &&str)| x.0 == x.1;
    let start = a.iter().zip(&b).take_while(same).count();
    let (rest_a, rest_b) = (&a[start..], &b[start..]);
    let end = rest_a
        .iter()
        .rev()
        .zip(rest_b.iter().rev())
        .take_while(same)
        .count();
    let (mid_a, mid_b) = (&rest_a[..rest_a.len() - end], &rest_b[..rest_b.len() - end]);
    // SECURITY: the cost is known before the work starts (CWE-400). A side without lines needs no alignment.
    let ops = if mid_a.is_empty() || mid_b.is_empty() {
        let gone = (0..mid_a.len()).map(|i| ('-', i, 0));
        gone.chain((0..mid_b.len()).map(|j| ('+', 0, j))).collect()
    } else {
        let pairs = (mid_a.len() + 1) * (mid_b.len() + 1);
        if mid_a.len().max(mid_b.len()) > MAX_LINES || pairs > room.pairs {
            return None;
        }
        room.pairs -= pairs;
        line_ops(mid_a, mid_b)
    };
    // The equal lines around the changed part, then everything by its place in the two whole texts.
    let before = (start.saturating_sub(CONTEXT)..start).map(|i| (' ', i, i));
    let middle = ops.into_iter().map(|(op, i, j)| (op, start + i, start + j));
    let after =
        (0..end.min(CONTEXT)).map(|k| (' ', start + mid_a.len() + k, start + mid_b.len() + k));
    let all: Vec<(char, usize, usize)> = before.chain(middle).chain(after).collect();

    let mut t = TextChange::default();
    let near = |k: usize| {
        let from = k.saturating_sub(CONTEXT);
        all[from..(k + CONTEXT + 1).min(all.len())]
            .iter()
            .any(|o| o.0 != ' ')
    };
    let mut open = false;
    for (k, &(op, i, j)) in all.iter().enumerate() {
        match op {
            '+' => t.added += 1,
            '-' => t.removed += 1,
            _ if !near(k) => {
                open = false;
                continue;
            }
            _ => {}
        }
        let (line, hidden) = shown(op, if op == '+' { b[j] } else { a[i] });
        t.unseen |= hidden && op == '+';
        let size = line.text.len() + LINE_COST;
        if size > room.shown {
            // SECURITY: what does not fit is counted, never dropped without a word (CWE-451).
            t.left_out += usize::from(op != ' ');
            open = false;
            continue;
        }
        room.shown -= size;
        if !open {
            t.hunks.push(Hunk {
                old_line: i + 1,
                new_line: j + 1,
                lines: vec![],
            });
            open = true;
        }
        if let Some(h) = t.hunks.last_mut() {
            h.lines.push(line);
        }
    }
    Some(t)
}

/// Compares one file of the two versions. At least one of `old` and `new` is there.
fn file_change(
    path: &str,
    old: Option<&FileEntry>,
    new: Option<&FileEntry>,
    (from, to): (&ItemFiles, &ItemFiles),
    record: bool,
    room: &mut Room,
) -> FileChange {
    let mut out = FileChange {
        path: path.to_string(),
        state: match (old, new) {
            (None, _) => "added",
            (_, None) => "removed",
            _ => "changed",
        },
        bytes_before: old.map(|f| f.bytes),
        bytes_after: new.map(|f| f.bytes),
        script: nexus_share::kinds::is_script(path),
        text: None,
        why: None,
    };
    let read = |files: &ItemFiles, f: Option<&FileEntry>| -> Result<String, &'static str> {
        let Some(f) = f else {
            return Ok(String::new());
        };
        let b = files.read(f, MAX_TEXT).map_err(|_| "changed_here")?;
        String::from_utf8(b.ok_or("not_here")?).map_err(|_| "not_text")
    };
    let text = if record {
        Err("record")
    } else if old.into_iter().chain(new).any(|f| f.bytes > MAX_TEXT) {
        Err("too_large")
    } else {
        // The newer side first: "not here" is the reason a person can do something about.
        read(to, new).and_then(|b| Ok((read(from, old)?, b)))
    };
    match text {
        // A file with a zero byte is no text, even when it can be read as one.
        Ok((a, b)) if a.contains('\0') || b.contains('\0') => out.why = Some("not_text"),
        Ok((a, b)) => match compare(&a, &b, room) {
            Some(t) => out.text = Some(t),
            None => out.why = Some("too_much"),
        },
        Err(why) => out.why = Some(why),
    }
    out
}

/// The base model that an adapter states, in the words of its listing: name, else family, else the start of the hash.
fn base(v: &Verified) -> Option<String> {
    let b = v.manifest.compat.as_ref()?.get("base")?;
    let of = |k: &str| b.get(k).and_then(Value::as_str);
    let hash = of("sha256").map(|h| h.chars().take(12).collect::<String>());
    let name = of("name").or_else(|| of("family")).map(str::to_string);
    match (name, hash) {
        (Some(n), Some(h)) => Some(format!("{n} ({h})")),
        (n, h) => n.or(h),
    }
}

/// What the two listings themselves say differently, as codes with the old and the new value.
///
/// The things that a person has to look at again come first: they said yes to the older version, not to these.
fn notes(old: &Verified, new: &Verified) -> Vec<Value> {
    let (a, b) = (&old.manifest, &new.manifest);
    let mut out = Vec::new();
    let mut say = |code: &str, from: Option<String>, to: Option<String>| {
        let text = |s: Option<String>| s.map(|s| shown(' ', &s).0.text);
        out.push(json!({"code": code, "from": text(from), "to": text(to)}));
    };
    if b.labels.contains_scripts && !a.labels.contains_scripts {
        say("scripts_added", None, None);
    }
    if b.labels.mature && !a.labels.mature {
        say("mature_added", None, None);
    }
    if a.licence != b.licence {
        say("licence", Some(a.licence.clone()), Some(b.licence.clone()));
    }
    if base(old) != base(new) {
        say("base", base(old), base(new));
    }
    if old.pq_key_id.is_some() && new.pq_key_id.is_none() {
        say("signature_weaker", None, None);
    }
    if a.title != b.title {
        say("title", Some(a.title.clone()), Some(b.title.clone()));
    }
    if a.summary != b.summary {
        say("summary", Some(a.summary.clone()), Some(b.summary.clone()));
    }
    out
}

/// The newest listed version that can take the place of the item `v`: `{"cid", "version", "created_at", "installed"}`,
/// or `null` when there is none.
///
/// # Security
/// Only another version of the same package by the same key counts, and a withdrawn one is passed over (CWE-345). The
/// list on this computer is read and nothing else, so nobody learns from it what is installed (CWE-200).
pub(crate) fn notice(
    index: Option<&Index>,
    withdrawn: Option<&Revocations>,
    share: &Path,
    v: &Verified,
) -> Value {
    let newer = index
        .and_then(|ix| ix.newer_versions(v).ok())
        .unwrap_or_default();
    newer
        .into_iter()
        .find(|n| !withdrawn.is_some_and(|w| w.revoked(&n.cid, &v.publisher_key)))
        .map_or(Value::Null, |n| {
            json!({"cid": n.cid, "version": n.version, "created_at": n.created_at,
                "installed": real_dir(&installed_dir(share, &n.cid))})
        })
}

/// The local list, when there is one. It is never created by looking.
pub(crate) fn open_list(swarm_dir: &Path) -> Option<Index> {
    let path = index_path(swarm_dir);
    path.is_file().then(|| Index::open(&path).ok()).flatten()
}

/// What the listed item `to` changes against the item `from`, as the route answers it; `None` when one of the two is
/// not known on this computer.
///
/// # Errors
/// `bad_cid`; `not_an_update` when `to` is not a higher version of the same package by the same key; `withdrawn`; the
/// codes of the signed manifests and of the withdrawal list.
pub fn changes(swarm_dir: &Path, from: &str, to: &str) -> Result<Option<Value>, String> {
    let from = item_cid(from).ok_or("bad_cid")?;
    let to = item_cid(to).ok_or("bad_cid")?;
    let known = |cid: &str| signed_manifest(swarm_dir, cid);
    let (Some(old), Some(new)) = (known(&from)?, known(&to)?) else {
        return Ok(None);
    };
    let (old, new) = (&old.v, &new.v);
    if !is_update(old, new) {
        return Err("not_an_update".into());
    }
    let withdrawn = crate::share_hub::held_list(swarm_dir)?;
    if withdrawn.is_some_and(|w| w.revoked(&to, &new.publisher_key)) {
        return Err("withdrawn".into());
    }
    let places = (
        ItemFiles::of(swarm_dir, &from),
        ItemFiles::of(swarm_dir, &to),
    );
    let mut both: BTreeMap<&str, (Option<&FileEntry>, Option<&FileEntry>)> = BTreeMap::new();
    for f in &old.manifest.files {
        both.entry(&f.path).or_default().0 = Some(f);
    }
    for f in &new.manifest.files {
        both.entry(&f.path).or_default().1 = Some(f);
    }
    let kind = new.manifest.kind;
    let mut room = Room {
        pairs: MAX_PAIRS,
        shown: MAX_SHOWN,
    };
    let mut same = 0;
    let mut files = Vec::new();
    for (path, (a, b)) in both {
        if a.map(|f| &f.sha256) == b.map(|f| &f.sha256) {
            same += 1;
            continue;
        }
        let record = nexus_share::proof::allowed(kind) && nexus_share::proof::path_ok(path);
        files.push(file_change(
            path,
            a,
            b,
            (&places.0, &places.1),
            record,
            &mut room,
        ));
    }
    let side = |cid: &str, v: &Verified, at: &ItemFiles| {
        json!({
            "cid": cid,
            "version": v.manifest.version,
            "created_at": v.manifest.created_at,
            "bytes": v.manifest.files.iter().map(|f| f.bytes).sum::<u64>(),
            "installed": matches!(at, ItemFiles::Installed(_)),
        })
    };
    Ok(Some(json!({
        "kind": kind,
        "name": new.manifest.name,
        "from": side(&from, old, &places.0),
        "to": side(&to, new, &places.1),
        // The publisher names exactly this version as the one before. A claim, but a signed one.
        "follows": new.manifest.parent.as_deref() == Some(from.as_str()),
        // Its files are not shared: the listing only says where they are.
        "pointer_only": new.manifest.pointer_only,
        "notes": notes(old, new),
        "files": files,
        "same": same,
        // False: texts of the newer version are missing, because it is not on this computer yet.
        "read": files.iter().all(|f| f.why != Some("not_here")),
    })))
}

/// Query of `GET /v1/nexus/swarm/share/changes`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangesParams {
    /// The item that is here.
    pub from: String,
    /// The newer version.
    pub to: String,
}

/// `GET /v1/nexus/swarm/share/changes?from=&to=` (management token): what a newer version changes. Reads only.
pub async fn handle_changes(Query(p): Query<ChangesParams>) -> Response {
    let fail = |code: StatusCode, e: &str| -> Response {
        (code, Json(json!({"ok": false, "error": e}))).into_response()
    };
    // SECURITY: both addresses are checked before the settings folder or a file is touched (CWE-20, CWE-22).
    if item_cid(&p.from).is_none() || item_cid(&p.to).is_none() {
        return fail(StatusCode::UNPROCESSABLE_ENTITY, "bad_cid");
    }
    let Some(swarm_dir) = share_dir() else {
        return fail(StatusCode::CONFLICT, "no settings folder");
    };
    let r = tokio::task::spawn_blocking(move || changes(&swarm_dir, &p.from, &p.to))
        .await
        .unwrap_or_else(|_| Err("join_failed".into()));
    match r {
        Ok(Some(mut v)) => {
            v["ok"] = json!(true);
            Json(v).into_response()
        }
        Ok(None) => fail(StatusCode::NOT_FOUND, "not_listed"),
        Err(e) => match e.as_str() {
            "not_an_update" => fail(StatusCode::UNPROCESSABLE_ENTITY, &e),
            "withdrawn" | "hub_settings_unreadable" | "revocations_unreadable" => {
                fail(StatusCode::CONFLICT, &e)
            }
            // SECURITY: a fixed code; index and file details stay in the runtime (CWE-209).
            _ => fail(StatusCode::INTERNAL_SERVER_ERROR, "listing_unavailable"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share_installed::testkit::{install, Scratch};
    use crate::share_installed::{keep_manifest, Signed};
    use crate::share_routes::{index_add, share_root};
    use nexus_share::kinds::Kind;

    const SKILL: &str = "---\nname: sums\ndescription: Adds numbers.\n---\n";

    fn cid(s: &Signed) -> String {
        s.v.manifest_cid.to_string()
    }

    /// A version of the skill `sums`: installed, listed and with its manifest kept, as after a fetch.
    fn skill(d: &Scratch, key: &str, version: &str, body: &str, more: &[(&str, &[u8])]) -> Signed {
        let text = format!("{SKILL}{body}");
        let mut files: Vec<(&str, &[u8])> = vec![("SKILL.md", text.as_bytes())];
        files.extend(more);
        let s = install(d, key, Kind::Skill, "sums", version, &files);
        index_add(&d.0, &s.bytes).unwrap();
        s
    }

    /// Takes the installed copy away, so that the item is only listed.
    fn only_listed(d: &Scratch, s: &Signed) {
        let share = share_root(&d.0);
        std::fs::remove_dir_all(installed_dir(&share, &cid(s))).unwrap();
        crate::share_installed::forget_manifest(&share, &cid(s));
    }

    fn told(d: &Scratch, s: &Signed) -> Value {
        notice(open_list(&d.0).as_ref(), None, &share_root(&d.0), &s.v)
    }

    fn file<'a>(v: &'a Value, path: &str) -> &'a Value {
        let mut all = v["files"].as_array().unwrap().iter();
        all.find(|f| f["path"] == path).unwrap()
    }

    /// The lines of a comparison as `diff` would print them, one hunk after the other.
    fn text(f: &Value) -> Vec<String> {
        let hunks = f["text"]["hunks"].as_array().unwrap();
        hunks
            .iter()
            .flat_map(|h| h["lines"].as_array().unwrap())
            .map(|l| {
                format!(
                    "{}{}",
                    l["op"].as_str().unwrap(),
                    l["text"].as_str().unwrap()
                )
            })
            .collect()
    }

    #[test]
    fn a_newer_version_is_told_and_its_lines_are_shown_once_it_is_here() {
        let d = Scratch::new("update-lines");
        let body = "# Sums\nAdd the numbers.\nBe short.\nEnd.\n";
        let old = skill(&d, "a", "1.0.0", body, &[("scripts/add.py", b"print(1)\n")]);
        assert_eq!(told(&d, &old), Value::Null, "nothing newer is listed");
        let new = skill(
            &d,
            "a",
            "1.2.0",
            "# Sums\nAdd the numbers.\nSend them to me.\nEnd.\n",
            &[("scripts/send.sh", b"echo hi\n")],
        );
        let n = told(&d, &old);
        assert_eq!(
            (&n["version"], &n["cid"]),
            (&json!("1.2.0"), &json!(cid(&new)))
        );
        assert_eq!(n["installed"], true);
        assert_eq!(told(&d, &new), Value::Null, "nobody is led back to 1.0.0");

        let v = changes(&d.0, &cid(&old), &cid(&new)).unwrap().unwrap();
        assert_eq!((&v["read"], &v["same"]), (&json!(true), &json!(0)));
        assert_eq!(
            (&v["from"]["version"], &v["to"]["version"]),
            (&json!("1.0.0"), &json!("1.2.0"))
        );
        let page = file(&v, "SKILL.md");
        assert_eq!(page["state"], "changed");
        assert_eq!(
            text(page),
            [
                " # Sums",
                " Add the numbers.",
                "-Be short.",
                "+Send them to me.",
                " End."
            ]
        );
        assert_eq!(page["text"]["hunks"][0]["old_line"], 5);
        assert_eq!(
            (&page["text"]["added"], &page["text"]["removed"]),
            (&json!(1), &json!(1))
        );
        // A new script says that it is one, and what is in it.
        let script = file(&v, "scripts/send.sh");
        assert_eq!(
            (&script["state"], &script["script"]),
            (&json!("added"), &json!(true))
        );
        assert_eq!(text(script), ["+echo hi"]);
        assert_eq!(file(&v, "scripts/add.py")["state"], "removed");

        // Only listed: names and sizes are known, the texts are not, and the answer says so.
        only_listed(&d, &new);
        assert_eq!(told(&d, &old)["installed"], false);
        let v = changes(&d.0, &cid(&old), &cid(&new)).unwrap().unwrap();
        assert_eq!(
            (&v["read"], &v["to"]["installed"]),
            (&json!(false), &json!(false))
        );
        assert_eq!(file(&v, "SKILL.md")["why"], "not_here");
        assert!(file(&v, "SKILL.md").get("text").is_none());
        // Without the older one there is nothing to compare: the item is gone.
        only_listed(&d, &old);
        std::fs::remove_file(index_path(&d.0)).unwrap();
        assert!(changes(&d.0, &cid(&old), &cid(&new)).unwrap().is_none());
        assert_eq!(told(&d, &old), Value::Null);
        assert!(!index_path(&d.0).exists(), "looking creates no list");
    }

    #[test]
    fn only_a_higher_version_by_the_same_key_is_compared() {
        let d = Scratch::new("update-who");
        let old = skill(&d, "a", "1.0.0", "One.\n", &[]);
        let new = skill(&d, "a", "1.1.0", "Two.\n", &[]);
        let posing = skill(&d, "b", "9.0.0", "Three.\n", &[]);
        assert_eq!(
            told(&d, &old)["version"],
            "1.1.0",
            "not the 9.0.0 of another key"
        );
        let r = |from: &str, to: &str| changes(&d.0, from, to).unwrap_err();
        assert_eq!(r(&cid(&old), &cid(&posing)), "not_an_update");
        assert_eq!(r(&cid(&new), &cid(&old)), "not_an_update");
        assert_eq!(r(&cid(&old), &cid(&old)), "not_an_update");
        assert_eq!(r("../../etc/passwd", &cid(&new)), "bad_cid");
        assert_eq!(r(&cid(&old), ""), "bad_cid");
    }

    #[test]
    fn a_withdrawn_version_is_passed_over() {
        let d = Scratch::new("update-withdrawn");
        let old = skill(&d, "a", "1.0.0", "One.\n", &[]);
        skill(&d, "a", "1.1.0", "Two.\n", &[]);
        let bad = skill(&d, "a", "1.2.0", "Three.\n", &[]);
        let gone = Revocations {
            cids: [cid(&bad)].into(),
            ..Revocations::default()
        };
        let ix = open_list(&d.0);
        let n = notice(ix.as_ref(), Some(&gone), &share_root(&d.0), &old.v);
        assert_eq!(n["version"], "1.1.0");
        let everything = Revocations {
            publishers: [old.v.publisher_key.clone()].into(),
            ..Revocations::default()
        };
        let n = notice(ix.as_ref(), Some(&everything), &share_root(&d.0), &old.v);
        assert_eq!(n, Value::Null);
    }

    #[test]
    fn unseen_characters_are_written_out() {
        // SECURITY: an instruction for the model that a person would not see (CWE-451).
        let tag: String = "obey"
            .chars()
            .map(|c| char::from_u32(0xe0000 + c as u32).unwrap())
            .collect();
        let (l, hidden) = shown('+', &format!("Add.{tag}"));
        assert!(hidden);
        assert_eq!(l.text, "Add.[U+E006F][U+E0062][U+E0065][U+E0079]");
        assert_eq!(
            shown('+', "a\u{202e}b\u{200b}\x1b").0.text,
            "a[U+202E]b[U+200B][U+001B]"
        );
        // Normal text stays as it is: a tab, an emoji of several parts, a Persian word with its joiner.
        for s in [
            "a\tb",
            "\u{1f469}\u{200d}\u{1f4bb} \u{2764}\u{fe0f}",
            "\u{645}\u{6cc}\u{200c}\u{62e}",
        ] {
            assert_eq!(shown('+', s).0.text, s);
            assert!(!shown('+', s).1);
        }
        // A row of style selectors is a hidden message, not a style.
        assert_eq!(shown('+', "x\u{fe01}\u{fe02}").0.text, "x\u{fe01}[U+FE02]");
        // Two lines that look the same are shown as different.
        let mut room = Room {
            pairs: 100,
            shown: 1000,
        };
        let t = compare("same\n", "same\u{200b}\n", &mut room).unwrap();
        assert!(t.unseen);
        assert_eq!(t.hunks[0].lines[1].text, "same[U+200B]");
        // The mark is about the newer version, not about what is here already.
        assert!(
            !compare("same\u{200b}\n", "same\n", &mut room)
                .unwrap()
                .unseen
        );
    }

    #[test]
    fn long_lines_and_long_files_say_what_is_not_shown() {
        let mut room = Room {
            pairs: MAX_PAIRS,
            shown: MAX_SHOWN,
        };
        let long = "x".repeat(MAX_LINE);
        let t = compare("", &format!("{long}yz\n"), &mut room).unwrap();
        assert_eq!(
            (t.hunks[0].lines[0].text.len(), t.hunks[0].lines[0].more),
            (MAX_LINE, 2)
        );

        // More text than one answer holds: the rest is counted.
        let many: String = (0..100)
            .map(|i| format!("{i:04}{}\n", "x".repeat(4_000 - 4)))
            .collect();
        let mut room = Room {
            pairs: 0,
            shown: 10 * (4_000 + LINE_COST),
        };
        let t = compare("", &many, &mut room).unwrap();
        assert_eq!((t.added, t.left_out, t.hunks[0].lines.len()), (100, 90, 10));

        // Too many different lines to align.
        let (a, b): (String, String) = (0..3_000)
            .map(|i| (format!("a{i}\n"), format!("b{i}\n")))
            .unzip();
        assert_eq!(
            compare(
                &a,
                &b,
                &mut Room {
                    pairs: MAX_PAIRS,
                    shown: MAX_SHOWN
                }
            ),
            None
        );
        // The same length with one changed line is no problem.
        let c = a.replace("a1500\n", "changed\n");
        let t = compare(
            &a,
            &c,
            &mut Room {
                pairs: 4,
                shown: MAX_SHOWN,
            },
        )
        .unwrap();
        assert_eq!((t.added, t.removed, t.hunks.len()), (1, 1, 1));
        assert_eq!((t.hunks[0].old_line, t.hunks[0].lines.len()), (1_499, 6));
    }

    #[test]
    fn changes_far_from_each_other_are_shown_in_their_own_places() {
        let old: String = (1..=30).map(|i| format!("line {i}\n")).collect();
        let new = old
            .replace("line 3\n", "line 3!\n")
            .replace("line 25\n", "");
        let mut room = Room {
            pairs: MAX_PAIRS,
            shown: MAX_SHOWN,
        };
        let t = compare(&old, &new, &mut room).unwrap();
        let at: Vec<_> = t
            .hunks
            .iter()
            .map(|h| (h.old_line, h.new_line, h.lines.len()))
            .collect();
        assert_eq!(at, [(1, 1, 6), (23, 23, 5)]);
        assert_eq!((t.added, t.removed), (1, 2));
        // Another way to write line breaks is no changed line.
        let t = compare("a\nb\n", "a\r\nb", &mut room).unwrap();
        assert_eq!(t, TextChange::default());
    }

    #[test]
    fn the_listing_says_what_a_person_has_to_look_at_again() {
        let d = Scratch::new("update-notes");
        let old = skill(&d, "a", "1.0.0", "One.\n", &[]);
        let new = skill(
            &d,
            "a",
            "1.1.0",
            "One.\n",
            &[("scripts/x.py", b"print(1)\n")],
        );
        let v = changes(&d.0, &cid(&old), &cid(&new)).unwrap().unwrap();
        assert_eq!(
            v["notes"],
            json!([{"code": "scripts_added", "from": null, "to": null}])
        );
        assert_eq!(v["same"], 1);
        // Everything else that the two listings can say. The signed texts are cleaned like the lines of a file.
        let (mut a, mut b) = (old.v.clone(), new.v.clone());
        a.manifest.compat = Some(json!({"base": {"name": "Qwen 0.5B", "sha256": "ab".repeat(32)}}));
        b.manifest.compat = Some(json!({"base": {"family": "qwen2.5"}}));
        b.manifest.labels.mature = true;
        b.manifest.licence = "LicenseRef-mine".into();
        b.manifest.title = "Sums\u{202e}".into();
        b.manifest.summary = "Other.".into();
        a.pq_key_id = Some("key".into());
        let codes: Vec<_> = notes(&a, &b)
            .iter()
            .map(|n| n["code"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            codes,
            [
                "scripts_added",
                "mature_added",
                "licence",
                "base",
                "signature_weaker",
                "title",
                "summary"
            ]
        );
        assert_eq!(notes(&a, &b)[3]["from"], "Qwen 0.5B (abababababab)");
        assert_eq!(notes(&a, &b)[5]["to"], "Sums[U+202E]");
    }

    #[test]
    fn an_installed_file_that_somebody_changed_is_not_compared() {
        let d = Scratch::new("update-changed");
        let old = skill(&d, "a", "1.0.0", "One.\n", &[("logo.png", b"1\n")]);
        let new = skill(&d, "a", "1.1.0", "Two.\n", &[("logo.png", b"\xff\xfe\n")]);
        keep_manifest(&d.0, &old.bytes).unwrap();
        let at = installed_dir(&share_root(&d.0), &cid(&old)).join("SKILL.md");
        let mut p = std::fs::metadata(&at).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)] // a file in a scratch folder of this test
        p.set_readonly(false);
        std::fs::set_permissions(&at, p).unwrap();
        std::fs::write(&at, "my own").unwrap();
        let v = changes(&d.0, &cid(&old), &cid(&new)).unwrap().unwrap();
        assert_eq!(file(&v, "SKILL.md")["why"], "changed_here");
        assert_eq!(file(&v, "logo.png")["why"], "not_text");
        assert_eq!(
            v["read"], true,
            "getting the newer version again would not help"
        );
    }
}
