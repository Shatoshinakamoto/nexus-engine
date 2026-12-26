//! File: claude-rust/core/src/catdb_bridge.rs (a child module of crate::bridge)
//!
//! Purpose: NTI-75 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), "Teach a file" on the Category database view.
//! Bridge method `catdb.teachFile {db, category?, name, document, chunk_chars?}`: the page reads a file the person
//! picked (an office file, PDF, e-book, HTML or JSON), sends it base64-encoded, and this module forwards it to the
//! local runtime's `POST /v1/nexus/catdb/op` as a `teach` with `document` + `name` (NTI-71). The runtime converts it
//! in the isolated `nexus-docconv` helper and teaches one passage per section, each citing the file name.
//!
//! Why a method of its own and not `runtime.call catdbOp`: `runtime.call` bodies are capped at 256 KiB (a frozen
//! limit shared with the Electron shell), which is too small for most documents; this method has its own cap sized
//! to the runtime route's 4 MiB text limit.
//!
//! Inputs: window payloads (untrusted). Outputs: the runtime's teach answer (`{ok, taught, category, ...}`) or a
//! `WorkspaceFail`-shaped refusal.
//!
//! Security controls:
//! - CWE-400: the encoded size is checked before decoding (MAX_TEACH_FILE_BYTES decoded); IPC cap in
//!   crate::limits; the runtime checks again (route body limit, helper input cap).
//! - CWE-20 / CWE-22: the database name uses the runtime's name rule; the file name must be a bare name (no path
//!   separators, no `..`, no control characters, at most 255 characters) with an allow-listed extension; it is
//!   only used as a label and citation, never as a path.
//! - CWE-918: the request goes only to the runtime on 127.0.0.1 (crate::http).
//! - NIST AU-2 / CWE-532: each teach is recorded in Activity with the database and file name only, never content.
//! - The document is never parsed here; parsing happens only in the runtime's imprisoned helper (UNX-SR-07).
//!
//! Dependencies: crate::http, base64 (already in the crate).

use super::*;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::Map;

/// Largest file the window may teach (decoded). Base64 makes it 4/3 larger, and the runtime's catdb route accepts
/// 4 MiB of JSON, so 2.5 MiB leaves room for the other fields.
pub const MAX_TEACH_FILE_BYTES: usize = 2560 * 1024;

/// File extensions the runtime can convert (helper labels of crate nexus-runtime doc_convert, plus its native
/// HTML/JSON labels and plain text/Markdown). Anything else is refused here before any upload.
pub const TEACH_FILE_EXTENSIONS: [&str; 26] = [
    "doc", "docx", "docm", "odt", "pdf", "ppt", "pps", "pot", "pptx", "pptm", "ppsx", "ppsm",
    "odp", "xls", "xlsx", "xlsm", "xlsb", "ods", "rtf", "epub", "csv", "html", "htm", "xhtml",
    "json", "md",
];

/// Plain words for the runtime's catdb teach refusal codes (PC check NTI-PC-7, 2026-12-13: the person saw raw
/// codes such as `docconv_unavailable` and `unsupported_format`). Unknown codes return None and are shown cleaned.
///
/// Security: fixed texts only; nothing from the document or the reply is echoed (CWE-209).
pub fn teach_error_text(code: &str) -> Option<&'static str> {
    Some(match code {
        "docconv_unavailable" => {
            "office files, PDFs and e-books need the NEXUS document converter, which is not available on this \
             computer: the NEXUS installers do not include it yet. You can teach Markdown, HTML and JSON files, or \
             save the document as Markdown or HTML first."
        }
        "unsupported_format" => "NEXUS cannot read that kind of file. Use an office file, PDF, e-book, HTML, JSON or Markdown.",
        "document_needs_ocr" => "the document has no text layer (a scan). Run text recognition on it first.",
        "document_too_large" => "the file is too large (at most 32 MiB, and 16 MiB of text).",
        "bad_document" => "the file could not be read. Pick it again.",
        "empty_text" => "the file has no text to learn.",
        "document_not_converted" => "the document could not be converted. It may be damaged or protected by a password.",
        "catdb_disabled" => "the category database is switched off. Switch it on in its settings first.",
        "not_found" => "that database does not exist any more. Pick another one.",
        _ => return None,
    })
}

/// Checks a picked file's name: a bare file name with an allow-listed extension. Returns the problem, if any.
///
/// # Security
/// Path separators, `..`, control characters and over-long names are refused (CWE-22, CWE-20); the name is only a
/// label for the citation.
pub fn teach_file_name_problem(name: &str) -> Option<&'static str> {
    if name.is_empty() || name.chars().count() > 255 {
        return Some("The file name is empty or too long.");
    }
    if name.contains(['/', '\\'])
        || name == "."
        || name == ".."
        || name.chars().any(char::is_control)
    {
        return Some("Pick a file, not a path.");
    }
    let ext = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => ext.to_ascii_lowercase(),
        _ => return Some("The file needs an extension such as .docx or .pdf."),
    };
    if !TEACH_FILE_EXTENSIONS.contains(&ext.as_str()) {
        return Some("That kind of file cannot be taught. Use an office file, PDF, e-book, HTML, JSON or Markdown.");
    }
    None
}

/// Checks a catdb database name with the runtime's rule (`[a-z0-9_-]`, 1..=48 characters; nexus-catdb lib.rs).
fn db_name_ok(db: &str) -> bool {
    let b = db.as_bytes();
    (1..=48).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

impl Bridge {
    /// `catdb.teachFile {db, category, name, document, chunk_chars?}`.
    pub(super) async fn catdb_teach_file(&self, p: &Value) -> Result<Value, BridgeError> {
        let bad = |m: &str| json!({ "ok": false, "error": m, "code": "E_BAD_REQUEST" });
        let Some(db) = field(p, "db")
            .and_then(Value::as_str)
            .filter(|d| db_name_ok(d))
        else {
            return Ok(bad("Pick a category database first."));
        };
        let Some(name) = field(p, "name").and_then(Value::as_str) else {
            return Ok(bad("No file was picked."));
        };
        if let Some(problem) = teach_file_name_problem(name) {
            return Ok(bad(problem));
        }
        let Some(b64) = field(p, "document").and_then(Value::as_str) else {
            return Ok(bad("No file was picked."));
        };
        // SECURITY: the encoded size is checked before decoding (CWE-400).
        if b64.len() > MAX_TEACH_FILE_BYTES.div_ceil(3) * 4 {
            return Ok(bad(
                "The file is larger than 2.5 MiB. Teach it with `nexus-catdb teach FILE` instead.",
            ));
        }
        // Decoding checks that it really is base64; the runtime decodes it again on its side.
        if B64.decode(b64).map(|d| d.is_empty()).unwrap_or(true) {
            return Ok(bad("The file could not be read."));
        }
        let mut body = Map::new();
        body.insert("op".into(), json!("teach"));
        body.insert("db".into(), json!(db));
        body.insert("name".into(), json!(name));
        body.insert("document".into(), json!(b64));
        // The runtime checks the category path rule again; here only shape and size (CWE-20).
        match field(p, "category").and_then(Value::as_str) {
            Some(c) if !c.is_empty() && c.len() <= 512 && !c.chars().any(char::is_control) => {
                body.insert("category".into(), json!(c));
            }
            _ => return Ok(bad("Choose a category for the file first.")),
        }
        if let Some(n) = field(p, "chunk_chars") {
            // Same range the runtime accepts (500..=64000).
            match n.as_u64() {
                Some(v) if (500..=64_000).contains(&v) => {
                    body.insert("chunk_chars".into(), json!(v));
                }
                _ => return Ok(bad("Passage size must be 500 to 64000 characters.")),
            }
        }
        let svc = self.service(ServiceId::Runtime);
        if !svc.state.is_up() {
            return Ok(
                json!({ "ok": false, "error": "The NEXUS runtime is not running. Start it on Home to teach files.", "code": "E_UNAVAILABLE" }),
            );
        }
        let mut req = crate::http::HttpRequest::new(
            svc.port,
            "POST",
            "/v1/nexus/catdb/op",
            Some(Value::Object(body)),
        );
        req.body_max_bytes = 4 * 1024 * 1024;
        // Conversion runs in the helper with its own timeout; a large PDF can take a while.
        req.timeout = Duration::from_secs(180);
        req.max_bytes = 256 * 1024;
        let reply = match self.deps.http.request(req).await {
            Ok(r) => r,
            Err(e) => return Ok(failure(&e)),
        };
        let answer: Value = serde_json::from_str(&reply.text).unwrap_or(Value::Null);
        let ok = (200..300).contains(&reply.status) && answer.is_object();
        let out = if ok {
            let mut m = answer.as_object().cloned().unwrap_or_default();
            m.insert("ok".into(), json!(true));
            Value::Object(m)
        } else {
            let why = answer
                .get("error")
                .and_then(|e| {
                    e.as_str()
                        .map(str::to_string)
                        .or_else(|| e.get("message")?.as_str().map(str::to_string))
                })
                .map(|s| {
                    teach_error_text(&s)
                        .map(str::to_string)
                        .unwrap_or_else(|| clean_text(&s, 300))
                })
                .unwrap_or_else(|| format!("HTTP {}", reply.status));
            json!({ "ok": false, "error": format!("The file was not taught: {why}"), "code": "E_UPSTREAM" })
        };
        // NIST AU-2: database and file name only; never the document or its text (CWE-532).
        self.audit(NewAuditEntry {
            action: "catdb.teachFile".into(),
            target: format!("{db}: {}", clean_text(name, 120)),
            decision: "allowed".into(),
            detail: if ok { "Taught".into() } else { "Failed".into() },
            digest: NO_DIGEST.into(),
        })
        .await;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_refusal_codes_become_plain_words() {
        // The converter also has a Windows path, so the text names what is missing, not an operating system.
        let converter = teach_error_text("docconv_unavailable").unwrap();
        assert!(converter.contains("installers do not include it yet"), "{converter}");
        assert!(!converter.contains("Linux"), "{converter}");
        assert!(teach_error_text("unsupported_format")
            .unwrap()
            .contains("Markdown"));
        assert_eq!(teach_error_text("something_new"), None);
    }

    #[test]
    fn file_names_are_bare_and_allow_listed() {
        for ok in [
            "report.docx",
            "Budget 2026.PDF",
            "notes.md",
            "page.html",
            "a.b.epub",
        ] {
            assert_eq!(teach_file_name_problem(ok), None, "{ok}");
        }
        for bad in [
            "",
            "../x.pdf",
            "dir/x.pdf",
            "c:\\x.pdf",
            "x.exe",
            "x",
            ".pdf",
            "..",
            "a\u{0}.pdf",
            "a\n.pdf",
            &"a".repeat(300),
        ] {
            assert!(teach_file_name_problem(bad).is_some(), "{bad:?}");
        }
    }

    #[test]
    fn database_names_follow_the_runtime_rule() {
        assert!(db_name_ok("notes") && db_name_ok("a1_b-c") && db_name_ok("9") && db_name_ok("_x"));
        assert!(!db_name_ok("") && !db_name_ok("Notes") && !db_name_ok("a/b") && !db_name_ok(".."));
        assert!(!db_name_ok(&"a".repeat(49)));
    }

    #[test]
    fn size_cap_fits_the_runtime_route() {
        // Base64 of the largest file plus a generous envelope stays under the 4 MiB route limit.
        assert!(MAX_TEACH_FILE_BYTES.div_ceil(3) * 4 + 4096 < 4 * 1024 * 1024);
        // And under this method's IPC cap.
        assert!(
            MAX_TEACH_FILE_BYTES.div_ceil(3) * 4 + 4096
                < crate::limits::method_payload_bytes("catdb.teachFile")
        );
    }
}
