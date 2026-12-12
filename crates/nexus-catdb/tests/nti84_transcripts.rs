//! File: crates/nexus-catdb/tests/nti84_transcripts.rs
//!
//! Purpose: contracts of the NTI-84 / NTI-46 transcript importer: both formats parse (Claude Code tool_use /
//! tool_result pairing, Codex call_id pairing with both exit-code forms); every source is off by default and
//! import is refused until the person enables it; links are not followed; a grown session replaces its passages and
//! only its NEW failed calls become lessons; lesson provenance is a session hash, never a path or the raw log;
//! forget removes the passages.
//!
//! Security tests: deny-by-default sources (privacy by default), CWE-59 (link refused), CWE-532 (planted token
//! absent from the raw file), CWE-200 (no session id or user name stored).
//!
//! Dependencies: nexus-catdb, serde_json (workspace pins).

use nexus_catdb::transcripts::{parse_claude, parse_codex, Source};
use nexus_catdb::CatDb;
use serde_json::{json, Value};

const T0: i64 = 1_797_000_000;

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("catdb-nti84-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn claude_rows(sid: &str, extra_fail: bool) -> Vec<Value> {
    let mut v = vec![
        json!({"type": "user", "sessionId": sid, "cwd": "/home/zed/Retro Board",
               "message": {"role": "user", "content": "fix the vote counter"}}),
        json!({"type": "assistant", "sessionId": sid, "message": {"role": "assistant", "content": [
            {"type": "text", "text": "running tests"},
            {"type": "tool_use", "id": "a", "name": "Bash", "input": {"command": "cargo tset"}}]}}),
        json!({"type": "user", "sessionId": sid, "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "a", "is_error": true,
             "content": [{"type": "text", "text": "error: no such command: `tset`"}]}]}}),
        json!({"type": "assistant", "sessionId": sid, "message": {"role": "assistant", "content": [
            {"type": "tool_use", "id": "b", "name": "Bash", "input": {"command": "cargo test"}}]}}),
        json!({"type": "user", "sessionId": sid, "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "b", "is_error": false, "content": "ok"}]}}),
    ];
    if extra_fail {
        v.push(json!({"type": "assistant", "sessionId": sid, "message": {"role": "assistant", "content": [
            {"type": "tool_use", "id": "c", "name": "Grep", "input": {"pattern": "vote("}}]}}));
        v.push(json!({"type": "user", "sessionId": sid, "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "c", "is_error": true, "content": "regex parse error: unclosed group"}]}}));
    }
    v
}

fn write(path: &std::path::Path, rows: &[Value]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let s: String = rows.iter().map(|r| format!("{r}\n")).collect();
    std::fs::write(path, s).unwrap();
}

#[test]
fn both_formats_parse_with_outcomes() {
    let s = parse_claude(&claude_rows("s1", false));
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].project, "retro-board");
    assert_eq!(s[0].turns.len(), 2);
    assert_eq!(s[0].tools.len(), 2);
    assert!(s[0].tools[0].failed && s[0].tools[0].error.contains("no such command"));
    assert!(!s[0].tools[1].failed);
    let c = parse_codex(&[
        json!({"type": "session_meta", "payload": {"id": "cx", "cwd": "C:\\Users\\zed\\site"}}),
        json!({"type": "response_item", "payload": {"role": "user", "content": [{"type": "input_text", "text": "build it"}]}}),
        json!({"type": "response_item", "payload": {"type": "function_call", "name": "shell_command", "call_id": "1",
                                                    "arguments": "{\"command\":\"npm run biuld\"}"}}),
        json!({"type": "response_item", "payload": {"type": "function_call_output", "call_id": "1",
                                                    "output": "Exit code: 1\nOutput:\nMissing script"}}),
        json!({"type": "response_item", "payload": {"type": "function_call", "name": "shell_command", "call_id": "2",
                                                    "arguments": "{\"command\":\"npm run build\"}"}}),
        json!({"type": "response_item", "payload": {"type": "function_call_output", "call_id": "2",
                                                    "output": "{\"output\":\"done\",\"metadata\":{\"exit_code\":0}}"}}),
    ]);
    assert_eq!((c.id.as_str(), c.project.as_str()), ("cx", "site"));
    assert_eq!(c.tools.len(), 2);
    assert!(c.tools[0].failed && c.tools[0].error == "Missing script");
    assert!(!c.tools[1].failed);
}

#[test]
fn off_by_default_links_refused_grown_sessions_and_provenance() {
    let d = tmp("flow");
    let root = d.join("projects");
    let token = concat!("ghp_", "Zx9Qw7Er5Ty3Ui1Op0AsDfGhJkLzXc");
    let mut rows = claude_rows("sess-1", false);
    rows[0]["message"]["content"] = json!(format!("fix the vote counter, token {token}"));
    write(&root.join("p/s.jsonl"), &rows);
    // A link to a session outside the tree.
    write(
        &d.join("outside.jsonl"),
        &claude_rows("sess-outside", false),
    );
    #[cfg(unix)]
    std::os::unix::fs::symlink(d.join("outside.jsonl"), root.join("p/link.jsonl")).unwrap();

    let dbp = d.join("t.catdb");
    let mut db = CatDb::open(&dbp).unwrap();
    assert_eq!(
        db.transcripts_import(Source::ClaudeCode, Some(&root), true, T0)
            .unwrap_err()
            .0,
        "source_off"
    );
    assert!(db.transcripts_status().unwrap().iter().all(|s| !s.enabled));
    db.transcripts_enable(Source::ClaudeCode, true).unwrap();
    let r = db
        .transcripts_import(Source::ClaudeCode, Some(&root), true, T0)
        .unwrap();
    assert_eq!(
        (r.sessions_imported, r.lessons_failures, r.lessons_fixes),
        (1, 1, 1)
    );
    assert!(r.redactions >= 1);
    // Provenance: a 64-hex session hash only.
    let l = db.lessons_list(Some("claude-code:Bash"), None, 5).unwrap();
    assert_eq!(l.len(), 1);
    let src = db.lesson_sources(&l[0].signature).unwrap();
    assert_eq!(src.len(), 1);
    assert!(src[0].len() == 64 && src[0].bytes().all(|b| b.is_ascii_hexdigit()));
    // Unchanged on re-import; grown session: passages replaced, only the new failure recorded.
    let r = db
        .transcripts_import(Source::ClaudeCode, Some(&root), true, T0 + 1)
        .unwrap();
    assert_eq!(r.sessions_unchanged, 1);
    write(&root.join("p/s.jsonl"), &{
        let mut g = claude_rows("sess-1", true);
        g[0] = rows[0].clone();
        g
    });
    let r = db
        .transcripts_import(Source::ClaudeCode, Some(&root), true, T0 + 2)
        .unwrap();
    assert_eq!((r.sessions_imported, r.lessons_failures), (1, 1));
    assert_eq!(
        db.lessons_list(Some("claude-code:Bash"), None, 5).unwrap()[0].occurrences,
        1
    );
    assert!(db.transcripts_forget(Source::ClaudeCode).unwrap() >= 1);
    drop(db);
    let raw = String::from_utf8_lossy(&std::fs::read(&dbp).unwrap()).to_string();
    assert!(!raw.contains(token), "planted token reached the file");
    assert!(
        !raw.contains("sess-outside") && !raw.contains("sess-1"),
        "session ids or linked file stored"
    );
    assert!(!raw.contains("/home/zed"), "home path stored");
}
