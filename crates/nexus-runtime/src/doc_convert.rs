// =============================================================================
// Security references in this file: CWE-400, CWE-250, NIST SC-39, CWE-636, CWE-78, CWE-88, CWE-214, CWE-200 (cited in the comments below).
//
// File: crates/nexus-runtime/src/doc_convert.rs
// Purpose: NTI-45 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), the converter behind NTI-1 / NTI-2: office
//          documents, PDFs and e-books (DOCX, PPTX, XLSX, ODT/ODS/ODP, legacy DOC/PPT/XLS, RTF, EPUB, CSV, PDF
//          text layer) become Markdown that the document index, `nexus-catdb teach` and site learning can use.
//          Before this file every one of these formats was refused as `helper-required:<ext>`.
//
// Design (UNX-SR-07, docs/specs/unx-backend-protocol-and-isolation.md): the parser never runs in the runtime
// process. Conversion happens in the `nexus-docconv` helper binary, which
//   1. reads exactly one document from stdin (capped before any parsing),
//   2. imprisons itself with the CPU-parser seccomp profile (`isolation::self_imprison`: an allow-list that leaves
//      it memory, threads, clocks and the pipes it already has; no other file, no exec, no network, no other
//      process) BEFORE touching a byte of the document,
//   3. checks that a file open now really fails (observed, not assumed) and reports it,
//   4. runs the `anydoc` converter (MIT) under `catch_unwind`, and
//   5. answers one JSON object on stdout.
// The parent side ([`convert_isolated`]) spawns the helper with a fixed argv (protocol flag + an allow-listed
// format label), an empty environment, `PR_SET_NO_NEW_PRIVS`, die-with-parent and the CPU-parser rlimits
// (2 GiB address space, 600 s CPU, no file writes, 64 handles), a filter that already refuses the network and
// every file change while the helper is being loaded, a wall-clock timeout, and a capped read of the answer. An
// answer from a helper that could still open files is refused.
//
// Inputs:  document bytes from a person or a crawl (UNTRUSTED), a format label (validated against an allow-list).
// Outputs: Markdown text plus the converter id and the input's SHA-256, or a short display-safe refusal code.
// Trust boundary: the helper process parses attacker-controlled bytes; this process only writes bytes to a pipe
//          and reads a size-capped JSON answer back.
// Security controls:
//   - CWE-400: input cap (32 MiB) checked on both sides before parsing; output cap (16 MiB); answer read cap;
//     wall-clock timeout with kill; anydoc's own zip/XML limits (512 MiB total inflate, 100k entries, XML depth
//     256, 2M nodes) and the RLIMIT_AS / RLIMIT_CPU of the profile as the backstop.
//   - CWE-250 / NIST SC-39 / SC-7: the parser runs imprisoned (no files, network or exec); spawn refused where
//     the platform cannot enforce the profile (`require_spawn_hardening`, fail closed, CWE-636).
//   - CWE-78 / CWE-88: argv is a vector of two fixed-shape tokens; the label is allow-listed; no shell.
//   - CWE-214 / CWE-200: `env_clear()`; no paths cross the boundary; refusals carry codes, never document text.
//   - CWE-611 (XXE): anydoc parses XML with quick-xml, which never fetches external entities; macros (VBA) are
//     never run - anydoc only reads text parts.
//   - CWE-150 / CWE-117: C0/C1 control characters (except tab and newline) are removed from the Markdown, so the
//     output cannot carry terminal escape sequences or forge log lines.
//   - CWE-426 / CWE-427: the helper is the absolute path in `NEXUS_DOCCONV_BIN` or the sibling of the running
//     executable; PATH is never searched.
// Dependencies: `anydoc` =0.2.5 (MIT, crates.io; feature `docconv`, helper side only), serde/serde_json (already
//          used everywhere), sha2 (already a dependency). Chosen because anydoc is a pure-Rust converter with
//          documented resource limits (second-pass inventory, docs/research/nti-items/00-inventory.md).
// =============================================================================

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The protocol flag the parent passes as argv[1]; anything else is refused by the helper.
pub const HELPER_FLAG: &str = "--docconv-helper-v1";
/// Version number carried in every answer; the parent refuses any other.
pub const PROTOCOL_VERSION: u32 = 1;
/// Converter id recorded next to every converted document (so a later re-convert with a newer converter is
/// detectable, plan section 8). `-nexus-1` = NEXUS's own PDF table repair on top of anydoc (NTI-72,
/// [`crate::pdf_table_repair`]), so PDFs converted before the repair can be found and re-converted.
pub const CONVERTER_ID: &str = "anydoc-0.2.5-nexus-1";
/// Largest input document either side accepts (`CWE-400`).
pub const MAX_INPUT_BYTES: usize = 32 * 1024 * 1024;
/// Largest Markdown the helper returns; bigger results are refused by name, never truncated silently.
pub const MAX_MARKDOWN_BYTES: usize = 16 * 1024 * 1024;
/// Largest answer the parent reads: JSON escaping at most doubles the (control-free) Markdown, plus headroom.
pub const MAX_ANSWER_BYTES: usize =
    2 * MAX_MARKDOWN_BYTES + crate::doc_ocr::MAX_IMAGES_TOTAL / 3 * 4 + 64 * 1024; // NTI-104: page images ride along as base64
/// Most OCR page numbers an answer may list.
pub const MAX_OCR_PAGES: usize = 4096;
/// Default wall-clock limit for one conversion.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
/// Environment variable naming the helper binary (absolute path to an existing file; anything else is ignored).
pub const BIN_ENV: &str = "NEXUS_DOCCONV_BIN";

/// Exit code: converted.
pub const EXIT_OK: i32 = 0;
/// Exit code: the document was refused (the JSON answer names why).
pub const EXIT_REFUSED: i32 = 2;
/// Exit code: stdin/stdout failed.
pub const EXIT_IO: i32 = 3;
/// Exit code: wrong argv (nothing was read).
pub const EXIT_USAGE: i32 = 64;

/// Every format label the helper accepts (lower-case file extensions). Allow-list, not a deny-list (CWE-20):
/// an extension that is not here is never handed to a parser.
pub const LABELS: &[&str] = &[
    "doc", "docx", "docm", "odt", "pdf", "ppt", "pps", "pot", "pptx", "pptm", "ppsx", "ppsm",
    "rtf", "epub", "xlsx", "xlsm", "xlsb", "xls", "ods", "odp", "csv",
];

/// NTI-1: text formats converted natively in THIS process by [`crate::html_markdown`] (std-only, memory-safe, one
/// bounded forward pass), on every platform and without the helper. They are text, not structured binary formats,
/// so `UNX-SR-07` (binary parsers only in the isolated helper) does not apply; see [`convert_native`].
pub const NATIVE_LABELS: &[&str] = &["html", "htm", "xhtml", "json"];
/// Converter id recorded next to HTML converted natively (bump when the output changes, plan section 8).
pub const HTML_CONVERTER_ID: &str = "nexus-html-1";
/// Converter id recorded next to JSON converted natively.
pub const JSON_CONVERTER_ID: &str = "nexus-json-1";
/// Plain-text formats that are already Markdown or text and need no conversion at all (NTI-PC-7, 2026-12-13: the
/// desktop "Teach a file" offered `.md`, but the catdb teach route refused it as `unsupported_format`).
pub const PLAIN_LABELS: &[&str] = &["md", "markdown", "txt"];
/// Converter id recorded next to plain text and Markdown taken as they are.
pub const PLAIN_CONVERTER_ID: &str = "nexus-text-1";

/// Finds `label` in `list`, compared case-insensitively. Labels longer than 8 bytes or with non-ASCII bytes are
/// refused before any comparison (CWE-20).
fn pick_label(list: &'static [&'static str], label: &str) -> Option<&'static str> {
    if label.is_empty() || label.len() > 8 || !label.is_ascii() {
        return None;
    }
    let lower = label.to_ascii_lowercase();
    list.iter().copied().find(|l| *l == lower)
}

/// Returns the canonical (static) label for `label` when it is on the helper's allow-list, compared
/// case-insensitively. Labels longer than 8 bytes or with non-ASCII bytes are refused before any comparison.
pub fn canonical_label(label: &str) -> Option<&'static str> {
    pick_label(LABELS, label)
}

/// The label a file name implies (its extension), if the helper accepts it.
pub fn label_for_name(name: &str) -> Option<&'static str> {
    let (_, ext) = name.rsplit_once('.')?;
    canonical_label(ext)
}

/// NTI-1: the canonical label for `label` when it is a natively converted text format ([`NATIVE_LABELS`]).
pub fn native_label(label: &str) -> Option<&'static str> {
    pick_label(NATIVE_LABELS, label)
}

/// NTI-1: the native label a file name implies (its extension), if any.
pub fn native_label_for_name(name: &str) -> Option<&'static str> {
    let (_, ext) = name.rsplit_once('.')?;
    native_label(ext)
}

/// NTI-PC-7: the plain-text label a file name implies (`md`, `markdown`, `txt`), if any.
pub fn plain_label_for_name(name: &str) -> Option<&'static str> {
    let (_, ext) = name.rsplit_once('.')?;
    pick_label(PLAIN_LABELS, ext)
}

/// NTI-PC-7: takes a Markdown or plain-text document as it is (UTF-8, invalid sequences replaced, a leading
/// byte-order mark dropped), with the same size, emptiness and control-character rules as [`convert_native`].
///
/// # Returns
/// The text with provenance [`PLAIN_CONVERTER_ID`], or a `docconv-` refusal code.
///
/// # Security
/// No parser runs at all; input is capped before decoding (CWE-400), control characters (terminal escapes, CR
/// for forged log lines) are stripped (CWE-150, CWE-117) and an over-size result is refused, never cut.
pub fn convert_plain(bytes: &[u8], label: &str) -> Result<Converted, String> {
    let label =
        pick_label(PLAIN_LABELS, label).ok_or_else(|| "docconv-unsupported-format".to_string())?;
    if bytes.is_empty() {
        return Err("docconv-empty-input".into());
    }
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "docconv-too-large:{}>{}",
            bytes.len(),
            MAX_INPUT_BYTES
        ));
    }
    let input_sha256 = sha256_hex(bytes);
    let body = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let clean = strip_controls(&String::from_utf8_lossy(body));
    if clean.trim().is_empty() {
        return Err("docconv-empty".into());
    }
    if clean.len() > MAX_MARKDOWN_BYTES {
        return Err("docconv-output-too-large".into());
    }
    Ok(Converted {
        markdown: clean,
        label,
        converter: PLAIN_CONVERTER_ID,
        input_sha256,
    })
}

/// NTI-1: converts an HTML or JSON document to Markdown in this process (no helper, every platform).
///
/// # Parameters
/// - `bytes`: the untrusted document, at most [`MAX_INPUT_BYTES`] (UTF-8; invalid sequences are replaced, a
///   leading byte-order mark is dropped).
/// - `label`: one of [`NATIVE_LABELS`] (case-insensitive).
///
/// # Returns
/// The Markdown with its provenance ([`HTML_CONVERTER_ID`] or [`JSON_CONVERTER_ID`]), or a display-safe refusal
/// code starting with `docconv-` (the same codes the helper path uses).
///
/// # Security
/// Why in-process is acceptable here (`UNX-SR-07` reviewed): the converter is our own std-only Rust code with no
/// `unsafe`, no recursion, no regex and no allocation that is not bounded by the input (html_markdown.rs header);
/// JSON goes through serde_json, which the runtime already runs on every request body. Input is capped before any
/// parse (CWE-400); a panic becomes `docconv-parser-panic`, never a crashed request (CWE-248); control characters
/// are stripped (CWE-150/CWE-117); an over-size result is refused by name, never cut. Hidden page text never reaches
/// the Markdown (indirect prompt injection, OWASP LLM01).
pub fn convert_native(bytes: &[u8], label: &str) -> Result<Converted, String> {
    let label = native_label(label).ok_or_else(|| "docconv-unsupported-format".to_string())?;
    // SECURITY: size checks before any parse (CWE-400).
    if bytes.is_empty() {
        return Err("docconv-empty-input".into());
    }
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "docconv-too-large:{}>{}",
            bytes.len(),
            MAX_INPUT_BYTES
        ));
    }
    let input_sha256 = sha256_hex(bytes);
    // A UTF-8 byte-order mark is not content (and serde_json refuses it).
    let body = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    // SECURITY: a converter panic must become a refusal, not a crashed request (CWE-248).
    let result = std::panic::catch_unwind(|| {
        if label == "json" {
            crate::html_markdown::json_to_markdown(body).map(|md| (md, JSON_CONVERTER_ID))
        } else {
            let text = String::from_utf8_lossy(body);
            crate::html_markdown::html_to_markdown(&text).map(|md| (md, HTML_CONVERTER_ID))
        }
    });
    let (md, converter) = match result {
        Err(_) => return Err("docconv-parser-panic".into()),
        // The converter's codes are fixed words (`malformed`), never document text (CWE-209).
        Ok(Err(code)) => return Err(format!("docconv-{}", safe_code(code))),
        Ok(Ok(v)) => v,
    };
    // SECURITY: no terminal escapes or forged log lines in what is stored and shown (CWE-150, CWE-117).
    let clean = strip_controls(&md);
    if clean.trim().is_empty() {
        return Err("docconv-empty".into());
    }
    if clean.len() > MAX_MARKDOWN_BYTES {
        // Nothing silently disappears: an over-size result is refused by name, not cut.
        return Err("docconv-output-too-large".into());
    }
    Ok(Converted {
        markdown: clean,
        label,
        converter,
        input_sha256,
    })
}

/// The helper's file name on this platform.
pub fn helper_name() -> &'static str {
    if cfg!(windows) {
        "nexus-docconv.exe"
    } else {
        "nexus-docconv"
    }
}

/// Finds the helper: `env_bin` (the value of [`BIN_ENV`]) when it is an absolute path to an existing file, else the
/// sibling of `exe` (the running executable). PATH is never searched (CWE-426, CWE-427).
///
/// # Parameters
/// - `env_bin`: the raw environment value, if any.
/// - `exe`: `std::env::current_exe()`, if known.
///
/// # Returns
/// The helper path, or `None` when no candidate exists.
pub fn locate_helper(env_bin: Option<&OsStr>, exe: Option<&Path>) -> Option<PathBuf> {
    if let Some(v) = env_bin {
        let p = PathBuf::from(v);
        // SECURITY: a relative value would resolve against the caller's working folder (CWE-426); ignored.
        if p.is_absolute() && p.is_file() {
            return Some(p);
        }
    }
    let sibling = exe?.parent()?.join(helper_name());
    sibling.is_file().then_some(sibling)
}

/// [`locate_helper`] with the live environment and executable path.
pub fn locate_helper_from_env() -> Option<PathBuf> {
    let env = std::env::var_os(BIN_ENV);
    let exe = std::env::current_exe().ok();
    locate_helper(env.as_deref(), exe.as_deref())
}

/// The one JSON object the helper writes on stdout.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperAnswer {
    /// Always [`PROTOCOL_VERSION`].
    pub v: u32,
    /// True when the helper observed that a file open fails after imprisonment.
    pub imprisoned: bool,
    /// The canonical label that was converted.
    pub label: String,
    /// The converter id ([`CONVERTER_ID`]).
    pub converter: String,
    /// The Markdown, when converted.
    #[serde(default)]
    pub markdown: Option<String>,
    /// The refusal code, when refused (`unsupported`, `needs-ocr`, `encrypted`, `malformed`, ...).
    #[serde(default)]
    pub refused: Option<String>,
    /// 1-based pages that need OCR (only with `needs-ocr`).
    #[serde(default)]
    pub ocr_pages: Vec<u32>,
    /// Pages in the document (only with `needs-ocr`).
    #[serde(default)]
    pub page_count: Option<u32>,
    /// NTI-104: text-layer Markdown of every page (only with `needs-ocr` and the page-images option).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub page_texts: Vec<crate::doc_ocr::PageText>,
    /// NTI-104: the image of each page that needs OCR (same condition).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ocr_images: Vec<crate::doc_ocr::OcrImage>,
    /// NTI-104: pages that need OCR but have no usable image, with a fixed reason.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ocr_skipped: Vec<crate::doc_ocr::OcrSkip>,
}

/// Helper argv option (third argument) asking for page texts and page images when a PDF needs OCR (NTI-104).
pub const PAGE_IMAGES_FLAG: &str = "--with-page-images";

/// A successful conversion.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Converted {
    /// The Markdown (control characters removed, at most [`MAX_MARKDOWN_BYTES`]).
    pub markdown: String,
    /// The canonical format label.
    pub label: &'static str,
    /// The converter id ([`CONVERTER_ID`] for the helper; [`HTML_CONVERTER_ID`] / [`JSON_CONVERTER_ID`] native).
    pub converter: &'static str,
    /// SHA-256 (hex) of the input document.
    pub input_sha256: String,
}

/// Removes C0/C1 control characters except tab and newline (CWE-150: no terminal escapes; CWE-117: no forged
/// log lines). Carriage returns are dropped too, so output line endings are always `\n`.
pub fn strip_controls(s: &str) -> String {
    s.chars()
        .filter(|c| {
            let u = *c as u32;
            *c == '\n' || *c == '\t' || !(u < 0x20 || u == 0x7f || (0x80..=0x9f).contains(&u))
        })
        .collect()
}

/// Keeps only `[a-z0-9_-]` (at most 48 chars) of a converter-supplied limit name, so a refusal code is always
/// display-safe (CWE-117, CWE-209).
fn safe_code(s: &str) -> String {
    s.chars()
        .map(|c| c.to_ascii_lowercase())
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_' || *c == '-')
        .take(48)
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

// =============================================================================
// Helper (child) side - compiled only with the `docconv` feature
// =============================================================================

/// Converts already-read bytes in THIS process and returns the answer. Used by the helper after imprisonment;
/// public so the fuzz/recall tests can drive the converter directly. Never call it in the runtime server.
///
/// # Security
/// Panics in the converter are caught and reported as `parser-panic`; errors are reduced to fixed codes, never
/// the converter's message (which can quote document content, CWE-209).
#[cfg(feature = "docconv")]
pub fn convert_in_process(bytes: &[u8], label: &'static str, imprisoned: bool) -> HelperAnswer {
    convert_in_process_opts(bytes, label, imprisoned, false)
}

/// [`convert_in_process`] with the NTI-104 option: when a PDF needs OCR and `page_images` is set, the answer also
/// carries every page's text layer and the image of each page that needs OCR (see `doc_ocr::collect_pages`).
#[cfg(feature = "docconv")]
pub fn convert_in_process_opts(
    bytes: &[u8],
    label: &'static str,
    imprisoned: bool,
    page_images: bool,
) -> HelperAnswer {
    let mut answer = HelperAnswer {
        v: PROTOCOL_VERSION,
        imprisoned,
        label: label.to_string(),
        converter: CONVERTER_ID.to_string(),
        markdown: None,
        refused: None,
        ocr_pages: Vec::new(),
        page_count: None,
        page_texts: Vec::new(),
        ocr_images: Vec::new(),
        ocr_skipped: Vec::new(),
    };
    let Some(format) = anydoc::Format::from_extension(label) else {
        answer.refused = Some("unsupported".into());
        return answer;
    };
    // SECURITY: a converter panic must become a refusal, not a crash with a message on a shared stream.
    let result = std::panic::catch_unwind(|| anydoc::to_markdown_bytes(bytes, format));
    match result {
        Err(_) => answer.refused = Some("parser-panic".into()),
        Ok(Err(e)) => {
            let code = match e {
                anydoc::ConvertError::Unsupported(_) => "unsupported".to_string(),
                anydoc::ConvertError::NeedsOcr { pages, page_count } => {
                    answer.ocr_pages = pages.into_iter().take(MAX_OCR_PAGES).collect();
                    answer.page_count = Some(page_count);
                    if page_images && label == "pdf" {
                        // NTI-104: still inside the imprisoned helper; a panic here is a refusal like any other.
                        let pages = answer.ocr_pages.clone();
                        // Without page data (error or panic) the answer stays a plain `needs-ocr` refusal.
                        if let Ok(Ok((texts, images, skipped))) = std::panic::catch_unwind(|| {
                            crate::doc_ocr::collect_pages(bytes, &pages)
                        }) {
                            answer.page_texts = texts
                                .into_iter()
                                .map(|mut t| {
                                    t.markdown = strip_controls(&t.markdown);
                                    t
                                })
                                .collect();
                            answer.ocr_images = images;
                            answer.ocr_skipped = skipped;
                        }
                    }
                    "needs-ocr".to_string()
                }
                anydoc::ConvertError::Malformed { .. } => "malformed".to_string(),
                anydoc::ConvertError::Encrypted => "encrypted".to_string(),
                anydoc::ConvertError::ResourceLimit { limit, .. } => {
                    format!("resource-limit:{}", safe_code(limit))
                }
                anydoc::ConvertError::MissingPart { .. } => "missing-part".to_string(),
                anydoc::ConvertError::Io(_) => "io".to_string(),
                _ => "failed".to_string(),
            };
            answer.refused = Some(code);
        }
        Ok(Ok(md)) => {
            let mut clean = strip_controls(&md);
            if label == "pdf" {
                // NTI-72: move a list/paragraph the PDF layout heuristic pulled into a table back out below it.
                // Runs here, inside the imprisoned helper, on text only; the output cap is checked below.
                clean = crate::pdf_table_repair::repair(&clean).0;
            }
            if clean.trim().is_empty() {
                answer.refused = Some("empty".into());
            } else if clean.len() > MAX_MARKDOWN_BYTES {
                // Nothing silently disappears: an over-size result is refused by name, not cut.
                answer.refused = Some("output-too-large".into());
            } else {
                answer.markdown = Some(clean);
            }
        }
    }
    answer
}

/// Entry point of the helper process (`nexus-docconv --docconv-helper-v1 LABEL`). Returns the exit code.
///
/// Order matters: stdin is read (capped) BEFORE the seccomp filter goes on, then the filter is installed
/// (Linux x86_64; on Windows the process must already run in an AppContainer instead; other builds abort, and the
/// parent never spawns there), then a file open is tried to observe the imprisonment, and only then are the untrusted
/// bytes parsed.
#[cfg(feature = "docconv")]
pub fn run_helper_main(label: &str) -> i32 {
    run_helper_main_opts(label, false)
}

/// [`run_helper_main`] with the NTI-104 page-images option (argv `--with-page-images` after the label).
#[cfg(feature = "docconv")]
pub fn run_helper_main_opts(label: &str, page_images: bool) -> i32 {
    let Some(label) = canonical_label(label) else {
        eprintln!("refused: unknown format label");
        return EXIT_USAGE;
    };
    let mut buf = Vec::new();
    // SECURITY: one byte over the cap means refuse (CWE-400).
    if std::io::stdin()
        .lock()
        .take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        return EXIT_IO;
    }
    let too_large = buf.len() > MAX_INPUT_BYTES;
    // SECURITY: from here on only memory, threads, clocks and the open pipes work on Linux x86_64; on Windows
    // the parent must launch the helper inside a zero-capability AppContainer (NTI-70, CWE-250, NIST SC-39).
    // Every failure aborts or fails closed so no byte is parsed unimprisoned.
    #[cfg(not(windows))]
    crate::isolation::self_imprison(crate::isolation::IsolationTarget::CpuParser);
    // Observed, not assumed: the parent refuses an answer from a helper that could still open files / leave jail.
    #[cfg(not(windows))]
    let imprisoned = std::fs::File::open("/proc/self/status").is_err();
    #[cfg(windows)]
    let imprisoned = crate::sandbox_windows::is_in_app_container();
    let answer = if cfg!(windows) && !imprisoned {
        // SECURITY: on Windows, refuse to parse untrusted bytes outside an AppContainer (NTI-70, CWE-250, CWE-636).
        HelperAnswer {
            v: PROTOCOL_VERSION,
            imprisoned: false,
            label: label.to_string(),
            converter: CONVERTER_ID.to_string(),
            markdown: None,
            refused: Some("not-imprisoned".into()),
            ocr_pages: Vec::new(),
            page_count: None,
            page_texts: Vec::new(),
            ocr_images: Vec::new(),
            ocr_skipped: Vec::new(),
        }
    } else if too_large || buf.is_empty() {
        HelperAnswer {
            v: PROTOCOL_VERSION,
            imprisoned,
            label: label.to_string(),
            converter: CONVERTER_ID.to_string(),
            markdown: None,
            refused: Some(
                if too_large {
                    "too-large"
                } else {
                    "empty-input"
                }
                .into(),
            ),
            ocr_pages: Vec::new(),
            page_count: None,
            page_texts: Vec::new(),
            ocr_images: Vec::new(),
            ocr_skipped: Vec::new(),
        }
    } else {
        convert_in_process_opts(&buf, label, imprisoned, page_images)
    };
    drop(buf);
    let out = match serde_json::to_vec(&answer) {
        Ok(v) => v,
        Err(_) => return EXIT_IO,
    };
    let mut so = std::io::stdout().lock();
    if so.write_all(&out).and_then(|_| so.flush()).is_err() {
        return EXIT_IO;
    }
    if answer.markdown.is_some() {
        EXIT_OK
    } else {
        EXIT_REFUSED
    }
}

// =============================================================================
// Parent side - always compiled; never parses a document byte
// =============================================================================

/// Converts `bytes` (a document in format `label`) in the isolated helper at `helper`.
///
/// # Parameters
/// - `helper`: path from [`locate_helper`] (trusted: shipped next to the runtime or named by the operator).
/// - `bytes`: the untrusted document, at most [`MAX_INPUT_BYTES`].
/// - `label`: a format label; must pass [`canonical_label`].
/// - `timeout`: wall-clock limit; the helper is killed when it is exceeded.
///
/// # Returns
/// The Markdown and its provenance, or a display-safe refusal code starting with `docconv-`.
///
/// # Security
/// Fails closed where the CPU-parser profile cannot be enforced (`docconv-unavailable:platform`); refuses an
/// answer that is malformed, from another protocol version, for another label, inconsistent with the exit code,
/// or from a helper that was not imprisoned. The helper's stderr is discarded (it may echo document content).
pub fn convert_isolated(
    helper: &Path,
    bytes: &[u8],
    label: &str,
    timeout: Duration,
) -> Result<Converted, String> {
    convert_isolated_with(
        helper,
        bytes,
        label,
        timeout,
        crate::doc_ocr::OcrTool::from_env().as_ref(),
    )
}

/// [`convert_isolated`] with an explicit OCR fallback (NTI-104): with `ocr` set, a PDF whose pages lack a text
/// layer is read page by page by the jailed OCR tool instead of being refused with `docconv-needs-ocr`; `None`
/// keeps the old behaviour exactly. Text-layer PDFs never take the OCR path, so their Markdown is unchanged.
pub fn convert_isolated_with(
    helper: &Path,
    bytes: &[u8],
    label: &str,
    timeout: Duration,
    ocr: Option<&crate::doc_ocr::OcrTool>,
) -> Result<Converted, String> {
    let label = canonical_label(label).ok_or_else(|| "docconv-unsupported-format".to_string())?;
    if bytes.is_empty() {
        return Err("docconv-empty-input".into());
    }
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "docconv-too-large:{}>{}",
            bytes.len(),
            MAX_INPUT_BYTES
        ));
    }
    let want_pages = ocr.is_some() && label == "pdf";
    let input_sha256 = sha256_hex(bytes);
    let start = Instant::now();
    #[cfg(windows)]
    let (code, out) = {
        let mut raw_args: Vec<&std::ffi::OsStr> = vec![
            std::ffi::OsStr::new(HELPER_FLAG),
            std::ffi::OsStr::new(label),
        ];
        if want_pages {
            raw_args.push(std::ffi::OsStr::new(PAGE_IMAGES_FLAG));
        }
        // SECURITY: zero-capability AppContainer + Job Object (NTI-70, CWE-250, NIST SC-39, CWE-400).
        const MAX_HELPER_MEM: u64 = 512 * 1024 * 1024;
        let cpu_secs = timeout.as_secs().max(1).saturating_add(5);
        let mut child =
            crate::sandbox_windows::spawn_docconv(helper, &raw_args, MAX_HELPER_MEM, cpu_secs)
                .map_err(|_| "docconv-unavailable:spawn".to_string())?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "docconv-unavailable:stdin".to_string())?;
        let body = bytes.to_vec();
        let writer = std::thread::spawn(move || {
            // A helper that refuses early closes its stdin; the broken pipe is expected and ignored.
            let _ = stdin.write_all(&body);
        });
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "docconv-unavailable:stdout".to_string())?;
        let reader = std::thread::spawn(move || {
            let mut out = Vec::new();
            // SECURITY: bounded read of the answer (CWE-400).
            let _ = (&mut stdout)
                .take(MAX_ANSWER_BYTES as u64 + 1)
                .read_to_end(&mut out);
            out
        });
        let code = loop {
            match child.try_wait() {
                Ok(Some(c)) => break c,
                Ok(None) if start.elapsed() > timeout => {
                    // SECURITY: a hung parser is killed, never waited on forever (CWE-400).
                    child.kill();
                    let _ = writer.join();
                    let _ = reader.join();
                    return Err("docconv-timeout".into());
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => return Err("docconv-unavailable:wait".into()),
            }
        };
        let _ = writer.join();
        let out = reader
            .join()
            .map_err(|_| "docconv-bad-answer".to_string())?;
        (code, out)
    };
    #[cfg(not(windows))]
    let (code, out) = {
        // SECURITY: fail closed where the profile cannot be enforced (CWE-636, NIST SC-39).
        crate::isolation::require_spawn_hardening(Some(
            crate::isolation::IsolationTarget::CpuParser,
        ))
        .map_err(|_| "docconv-unavailable:platform".to_string())?;
        let mut cmd = std::process::Command::new(helper);
        // SECURITY: fixed argv, empty environment, stderr discarded (CWE-78, CWE-214, CWE-209).
        cmd.arg(HELPER_FLAG).arg(label);
        if want_pages {
            cmd.arg(PAGE_IMAGES_FLAG);
        }
        cmd.env_clear()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let plan =
                crate::isolation::pre_exec_plan(crate::isolation::IsolationTarget::CpuParser);
            // SAFETY: the closure only makes async-signal-safe syscalls on data built before fork.
            unsafe {
                cmd.pre_exec(move || crate::isolation::pre_exec_hardening(&plan));
            }
        }
        let mut child = cmd
            .spawn()
            .map_err(|_| "docconv-unavailable:spawn".to_string())?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "docconv-unavailable:stdin".to_string())?;
        let body = bytes.to_vec();
        let writer = std::thread::spawn(move || {
            // A helper that refuses early closes its stdin; the broken pipe is expected and ignored.
            let _ = stdin.write_all(&body);
        });
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "docconv-unavailable:stdout".to_string())?;
        let reader = std::thread::spawn(move || {
            let mut out = Vec::new();
            // SECURITY: bounded read of the answer (CWE-400).
            let _ = (&mut stdout)
                .take(MAX_ANSWER_BYTES as u64 + 1)
                .read_to_end(&mut out);
            out
        });
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) if start.elapsed() > timeout => {
                    // SECURITY: a hung parser is killed, never waited on forever (CWE-400).
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = writer.join();
                    let _ = reader.join();
                    return Err("docconv-timeout".into());
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => return Err("docconv-unavailable:wait".into()),
            }
        };
        let _ = writer.join();
        let out = reader
            .join()
            .map_err(|_| "docconv-bad-answer".to_string())?;
        let code = match status.code() {
            Some(c) => c,
            // Killed by a signal: a crash (contained by the sandbox) or a CPU/memory rlimit.
            None => return Err("docconv-helper-crashed".into()),
        };
        (code, out)
    };
    if out.len() > MAX_ANSWER_BYTES {
        return Err("docconv-output-too-large".into());
    }
    if let (Some(tool), true) = (ocr, want_pages && code == EXIT_REFUSED) {
        if let Some(done) = ocr_fallback(&out, label, &input_sha256, tool, start, timeout) {
            return done;
        }
    }
    parse_answer(&out, code, label, input_sha256)
}

/// NTI-104: turns a validated `needs-ocr` answer that carries page images into Markdown by running the jailed OCR
/// tool on each image. `None` when the answer is not such an answer (the caller then reports it as before).
///
/// # Security
/// The answer is re-validated exactly like [`parse_answer`] (version, label, converter, imprisonment); image bytes
/// are base64-decoded with size checks and handed to the jailed tool only; the overall `timeout` still bounds the
/// whole conversion.
fn ocr_fallback(
    out: &[u8],
    label: &'static str,
    input_sha256: &str,
    tool: &crate::doc_ocr::OcrTool,
    start: Instant,
    timeout: Duration,
) -> Option<Result<Converted, String>> {
    use base64::Engine as _;
    let a: HelperAnswer = serde_json::from_slice(out).ok()?;
    if a.v != PROTOCOL_VERSION
        || a.label != label
        || a.converter != CONVERTER_ID
        || a.markdown.is_some()
    {
        return None;
    }
    if !a.imprisoned {
        return Some(Err("docconv-not-imprisoned".into()));
    }
    if a.refused.as_deref() != Some("needs-ocr")
        || (a.ocr_images.is_empty() && a.ocr_skipped.is_empty())
    {
        return None;
    }
    let mut read = Vec::new();
    for img in a.ocr_images.iter().take(crate::doc_ocr::MAX_OCR_IMAGES) {
        if start.elapsed() > timeout {
            read.push((img.page, Err("ocr-timeout".to_string())));
            continue;
        }
        let r = match base64::engine::general_purpose::STANDARD.decode(img.data.as_bytes()) {
            Ok(b)
                if b.len() <= crate::doc_ocr::MAX_IMAGE_BYTES
                    && matches!(img.format.as_str(), "png" | "jpeg" | "tiff") =>
            {
                tool.read_page(&b)
            }
            _ => Err("ocr-bad-image".to_string()),
        };
        read.push((img.page, r));
    }
    let md = crate::doc_ocr::stitch(&a.page_texts, &read, &a.ocr_skipped)?;
    if md.len() > MAX_MARKDOWN_BYTES {
        return Some(Err("docconv-output-too-large".into()));
    }
    Some(Ok(Converted {
        markdown: strip_controls(&md),
        label,
        converter: crate::doc_ocr::CONVERTER_ID_OCR,
        input_sha256: input_sha256.to_string(),
    }))
}

/// Validates a helper answer (split out so it is unit-tested without a process).
pub fn parse_answer(
    out: &[u8],
    exit_code: i32,
    label: &'static str,
    input_sha256: String,
) -> Result<Converted, String> {
    if exit_code == EXIT_USAGE {
        return Err("docconv-unsupported-format".into());
    }
    if exit_code != EXIT_OK && exit_code != EXIT_REFUSED {
        return Err("docconv-helper-failed".into());
    }
    let a: HelperAnswer =
        serde_json::from_slice(out).map_err(|_| "docconv-bad-answer".to_string())?;
    if a.v != PROTOCOL_VERSION || a.label != label || a.converter != CONVERTER_ID {
        return Err("docconv-bad-answer".into());
    }
    // SECURITY: an answer from a helper that could still open files is refused (CWE-250).
    if !a.imprisoned {
        return Err("docconv-not-imprisoned".into());
    }
    match (exit_code, a.markdown, a.refused) {
        (EXIT_OK, Some(md), None) => {
            if md.len() > MAX_MARKDOWN_BYTES || md.trim().is_empty() {
                return Err("docconv-bad-answer".into());
            }
            // Defence in depth: the helper already stripped controls; a second pass costs little.
            Ok(Converted {
                markdown: strip_controls(&md),
                label,
                converter: CONVERTER_ID,
                input_sha256,
            })
        }
        (EXIT_REFUSED, None, Some(code)) => {
            let code = safe_code_keep_colon(&code);
            if code == "needs-ocr" {
                let pages: Vec<String> =
                    a.ocr_pages.iter().take(32).map(|p| p.to_string()).collect();
                let more = if a.ocr_pages.len() > 32 { ",..." } else { "" };
                Err(format!("docconv-needs-ocr:pages={}{more}", pages.join(",")))
            } else {
                Err(format!("docconv-{code}"))
            }
        }
        _ => Err("docconv-bad-answer".into()),
    }
}

/// Like [`safe_code`] but keeps one `:` separator (`resource-limit:max_total_bytes`).
fn safe_code_keep_colon(s: &str) -> String {
    match s.split_once(':') {
        Some((a, b)) => format!("{}:{}", safe_code(a), safe_code(b)),
        None => safe_code(s),
    }
}

/// NTI-71: the converter hook the runtime hands to `nexus-catdb` callers (site learning) that sit BELOW the runtime
/// and so cannot call [`convert_isolated`] themselves.
///
/// # Returns
/// `Some(hook)` when the helper is found (see [`locate_helper_from_env`]), else `None` (documents stay skipped,
/// exactly as before NTI-71). The hook takes `(bytes, label)` and returns the Markdown or a display-safe
/// `docconv-` refusal code.
///
/// # Security
/// Every call runs the isolated, imprisoned helper process (UNX-SR-07): the document parser never runs inside the
/// runtime. The helper path is resolved once, here, from an absolute env value or the runtime's own folder (never
/// PATH, CWE-426). Errors carry only the helper's fixed codes (CWE-209).
pub fn catdb_hook() -> Option<nexus_catdb::docs::DocConverter> {
    let helper = locate_helper_from_env()?;
    Some(std::sync::Arc::new(move |bytes: &[u8], label: &str| {
        convert_isolated(&helper, bytes, label, DEFAULT_TIMEOUT).map(|c| c.markdown)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_allow_listed_and_case_insensitive() {
        assert_eq!(canonical_label("DOCX"), Some("docx"));
        assert_eq!(canonical_label("pdf"), Some("pdf"));
        assert_eq!(canonical_label("exe"), None);
        assert_eq!(canonical_label(""), None);
        assert_eq!(canonical_label("docx\u{0}"), None);
        assert_eq!(canonical_label("pdfpdfpdf"), None);
        assert_eq!(canonical_label("p\u{e9}f"), None);
        assert_eq!(label_for_name("Report.Final.PPTX"), Some("pptx"));
        assert_eq!(label_for_name("notes.md"), None);
        assert_eq!(label_for_name("noext"), None);
    }

    #[test]
    fn native_labels_are_separate_from_helper_labels() {
        // NTI-1: HTML/JSON are native only; the helper never receives them (it would refuse them anyway).
        assert_eq!(native_label("HTML"), Some("html"));
        assert_eq!(native_label_for_name("page.XHTML"), Some("xhtml"));
        assert_eq!(native_label_for_name("data.json"), Some("json"));
        assert_eq!(native_label("docx"), None);
        assert_eq!(native_label("html\u{0}"), None);
        for l in NATIVE_LABELS {
            assert_eq!(canonical_label(l), None, "{l} must not reach the helper");
        }
    }

    #[test]
    fn native_conversion_is_bounded_and_refuses_by_code() {
        let c = convert_native(
            b"\xEF\xBB\xBF<h2>Seeds</h2><p>Plant in <b>May</b>.\x1b[31m</p>",
            "html",
        )
        .unwrap();
        assert_eq!(c.markdown, "## Seeds\n\nPlant in **May**.[31m");
        assert_eq!((c.label, c.converter), ("html", HTML_CONVERTER_ID));
        assert_eq!(c.input_sha256.len(), 64);
        let j = convert_native(b"{\"a\":[1,2]}", "JSON").unwrap();
        assert_eq!(
            j.markdown,
            "```json\n{\n  \"a\": [\n    1,\n    2\n  ]\n}\n```"
        );
        assert_eq!(j.converter, JSON_CONVERTER_ID);
        // SECURITY: fixed refusal codes, never document text (CWE-209).
        assert_eq!(
            convert_native(b"{\"a\":", "json").unwrap_err(),
            "docconv-malformed"
        );
        assert_eq!(
            convert_native(b"", "html").unwrap_err(),
            "docconv-empty-input"
        );
        assert_eq!(
            convert_native(b"<script>only()</script><div hidden>x</div>", "html").unwrap_err(),
            "docconv-empty"
        );
        assert_eq!(
            convert_native(b"<p>x</p>", "pdf").unwrap_err(),
            "docconv-unsupported-format"
        );
        let big = vec![b'a'; MAX_INPUT_BYTES + 1];
        assert!(convert_native(&big, "html")
            .unwrap_err()
            .starts_with("docconv-too-large:"));
        // Invalid UTF-8 is replaced, not refused.
        let lossy = convert_native(b"<p>caf\xe9</p>", "htm").unwrap();
        assert_eq!(lossy.markdown, "caf\u{fffd}");
    }

    #[test]
    fn locate_ignores_relative_env_and_never_searches_path() {
        let dir = std::env::temp_dir().join(format!("nti45-locate-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let helper = dir.join(helper_name());
        std::fs::write(&helper, b"x").unwrap();
        let exe = dir.join("nexus-runtime");
        // Relative env value: ignored, falls back to the sibling.
        assert_eq!(
            locate_helper(Some(OsStr::new("nexus-docconv")), Some(&exe)),
            Some(helper.clone())
        );
        // Absolute env value to an existing file: used.
        assert_eq!(
            locate_helper(Some(helper.as_os_str()), None),
            Some(helper.clone())
        );
        // Absolute env value to a missing file and no sibling next to the executable: nothing.
        let empty = dir.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let missing = empty.join("missing-bin");
        assert_eq!(
            locate_helper(
                Some(missing.as_os_str()),
                Some(&empty.join("nexus-runtime"))
            ),
            None
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plain_text_and_markdown_are_taken_as_they_are() {
        assert_eq!(plain_label_for_name("Notes.MD"), Some("md"));
        assert_eq!(plain_label_for_name("a.txt"), Some("txt"));
        assert_eq!(plain_label_for_name("a.docx"), None);
        let c = convert_plain(b"\xEF\xBB\xBF# Title\r\n\x1b[31mred\n", "md").unwrap();
        assert_eq!(c.markdown, "# Title\n[31mred\n");
        assert_eq!((c.label, c.converter), ("md", PLAIN_CONVERTER_ID));
        assert_eq!(convert_plain(b"", "md").unwrap_err(), "docconv-empty-input");
        assert_eq!(
            convert_plain(b" \n\x07", "txt").unwrap_err(),
            "docconv-empty"
        );
        assert_eq!(
            convert_plain(b"x", "docx").unwrap_err(),
            "docconv-unsupported-format"
        );
    }

    #[test]
    fn strip_controls_removes_escapes_but_keeps_text() {
        let s = "a\u{1b}[31mred\u{7}\r\nb\tc\u{85}d\u{9b}e\u{7f}";
        assert_eq!(strip_controls(s), "a[31mred\nb\tcde");
        assert_eq!(strip_controls("Ünïcödé ✓ 日本"), "Ünïcödé ✓ 日本");
    }

    fn answer(markdown: Option<&str>, refused: Option<&str>, imprisoned: bool) -> Vec<u8> {
        serde_json::to_vec(&HelperAnswer {
            v: PROTOCOL_VERSION,
            imprisoned,
            label: "docx".into(),
            converter: CONVERTER_ID.into(),
            markdown: markdown.map(String::from),
            refused: refused.map(String::from),
            ocr_pages: vec![2, 3],
            page_count: Some(3),
            page_texts: Vec::new(),
            ocr_images: Vec::new(),
            ocr_skipped: Vec::new(),
        })
        .unwrap()
    }

    #[test]
    fn ocr_fallback_revalidates_the_answer() {
        let mk = |imprisoned: bool, converter: &str| {
            serde_json::to_vec(&HelperAnswer {
                v: PROTOCOL_VERSION,
                imprisoned,
                label: "pdf".into(),
                converter: converter.into(),
                markdown: None,
                refused: Some("needs-ocr".into()),
                ocr_pages: vec![1],
                page_count: Some(1),
                page_texts: Vec::new(),
                ocr_images: vec![crate::doc_ocr::OcrImage {
                    page: 1,
                    format: "png".into(),
                    data: "AAAA".into(),
                }],
                ocr_skipped: Vec::new(),
            })
            .unwrap()
        };
        // A tool that must never run in this test: every case is decided before any image is read.
        let tool = crate::doc_ocr::OcrTool {
            bin: "/nonexistent/tesseract".into(),
            lang: "eng".into(),
        };
        let t0 = Instant::now();
        let long = Duration::from_secs(60);
        assert_eq!(
            ocr_fallback(&mk(false, CONVERTER_ID), "pdf", "x", &tool, t0, long),
            Some(Err("docconv-not-imprisoned".into()))
        );
        assert_eq!(
            ocr_fallback(&mk(true, "other"), "pdf", "x", &tool, t0, long),
            None
        );
        assert_eq!(ocr_fallback(b"not json", "pdf", "x", &tool, t0, long), None);
        // Imprisoned and valid, but the tool cannot run: no page has text, so the caller reports needs-ocr.
        assert_eq!(
            ocr_fallback(&mk(true, CONVERTER_ID), "pdf", "x", &tool, t0, long),
            None
        );
    }

    #[test]
    fn answers_are_checked_strictly() {
        let ok = parse_answer(
            &answer(Some("# T\n"), None, true),
            EXIT_OK,
            "docx",
            "h".into(),
        )
        .unwrap();
        assert_eq!(ok.markdown, "# T\n");
        assert_eq!(ok.converter, CONVERTER_ID);
        // Not imprisoned: refused even though the text looks fine.
        assert_eq!(
            parse_answer(
                &answer(Some("# T\n"), None, false),
                EXIT_OK,
                "docx",
                "h".into()
            )
            .unwrap_err(),
            "docconv-not-imprisoned"
        );
        // Wrong label, exit/answer mismatch, garbage, unknown fields.
        assert!(parse_answer(&answer(Some("x"), None, true), EXIT_OK, "pdf", "h".into()).is_err());
        assert!(parse_answer(
            &answer(Some("x"), None, true),
            EXIT_REFUSED,
            "docx",
            "h".into()
        )
        .is_err());
        assert!(parse_answer(b"not json", EXIT_OK, "docx", "h".into()).is_err());
        let extra = br#"{"v":1,"imprisoned":true,"label":"docx","converter":"anydoc-0.2.5-nexus-1","markdown":"x","cmd":"rm"}"#;
        assert!(parse_answer(extra, EXIT_OK, "docx", "h".into()).is_err());
        // Refusals become display-safe codes.
        assert_eq!(
            parse_answer(
                &answer(None, Some("encrypted"), true),
                EXIT_REFUSED,
                "docx",
                "h".into()
            )
            .unwrap_err(),
            "docconv-encrypted"
        );
        assert_eq!(
            parse_answer(
                &answer(None, Some("needs-ocr"), true),
                EXIT_REFUSED,
                "docx",
                "h".into()
            )
            .unwrap_err(),
            "docconv-needs-ocr:pages=2,3"
        );
        assert_eq!(
            parse_answer(
                &answer(None, Some("resource-limit:Max Total\u{1b}"), true),
                EXIT_REFUSED,
                "docx",
                "h".into()
            )
            .unwrap_err(),
            "docconv-resource-limit:maxtotal"
        );
        assert_eq!(
            parse_answer(b"", EXIT_USAGE, "docx", "h".into()).unwrap_err(),
            "docconv-unsupported-format"
        );
        assert_eq!(
            parse_answer(b"", 101, "docx", "h".into()).unwrap_err(),
            "docconv-helper-failed"
        );
    }

    #[test]
    fn parent_refuses_before_spawning() {
        let p = Path::new("/nonexistent/nexus-docconv");
        assert_eq!(
            convert_isolated(p, b"x", "exe", DEFAULT_TIMEOUT).unwrap_err(),
            "docconv-unsupported-format"
        );
        assert_eq!(
            convert_isolated(p, b"", "docx", DEFAULT_TIMEOUT).unwrap_err(),
            "docconv-empty-input"
        );
        let big = vec![0u8; MAX_INPUT_BYTES + 1];
        assert!(convert_isolated(p, &big, "docx", DEFAULT_TIMEOUT)
            .unwrap_err()
            .starts_with("docconv-too-large:"));
    }
}
