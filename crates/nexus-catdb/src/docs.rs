//! File: crates/nexus-catdb/src/docs.rs
//!
//! Purpose: NTI-71 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). Lets catdb learn office files, PDFs and e-books:
//! a document is converted to Markdown by a **converter hook** and the Markdown is taught as heading-aware passages
//! (`crate::chunk`), each with the file name (and part number) as its source, so routed context can cite it.
//! catdb sits below `nexus-runtime`, so it never parses documents itself: the caller supplies the hook. Two exist:
//! - the runtime's in-process call of the isolated helper (`nexus_runtime::doc_convert::convert_isolated`), used by
//!   `POST /v1/nexus/catdb/op` `teach` with a `document` field and by site learning;
//! - [`ExternalConverter`] here, which runs the `nexus-docconv` program (person mode, `-` on standard input) for
//!   command-line tools that have no runtime (`nexus-catdb teach --file report.docx`, `nexus-sitelearn`).
//!   `nexus-docconv` then runs its own isolated helper (seccomp CPU-parser profile, rlimits, no network).
//!
//! Inputs and trust boundaries: document bytes and names are untrusted. The converter program path comes from the
//! operator (`NEXUS_DOCCONV_BIN`, absolute) or sits next to the running program; PATH is never searched.
//! Outputs: Markdown (from the hook) and the passages taught.
//!
//! Security controls:
//! - CWE-78: the converter runs with a fixed argument vector (`-`, `--format LABEL`, `--timeout S`), no shell.
//! - CWE-426/CWE-427: the program is an absolute operator-set path or this program's sibling; never PATH.
//! - CWE-400: input at most [`MAX_DOC_INPUT_BYTES`], Markdown at most [`MAX_DOC_MARKDOWN_BYTES`], error text at most
//!   4 KiB, a wall-clock limit with kill, at most `chunk::MAX_DOC_CHUNKS` passages per document.
//! - CWE-209/CWE-532: only a sanitised refusal code (`docconv-...`, `[a-z0-9:=,>_-]`) leaves a failed conversion;
//!   the converter's other output (which may echo document text) is dropped. The environment is cleared so no
//!   secret in this process's environment reaches the converter (CWE-214).
//! - CWE-377/CWE-459: on Windows the converter gets a new, owner-only temporary folder for the call (`TEMP`, `TMP`),
//!   which is removed after it. Without these two names a program there falls back to the Windows folder, where a
//!   normal user cannot write, so its sandbox could not be prepared and no document was read.
//! - CWE-20: format labels are an allow-list ([`LABELS`]), the same list as the helper's.
//!
//! Dependencies: std, this crate's `db` and `chunk`; on Windows also `ring` (random folder name) and `winacl`.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::db::{CatDb, MAX_TEXT_BYTES};
use crate::CatDbError;

/// Formats a converter accepts (same list as `nexus_runtime::doc_convert::LABELS`).
pub const LABELS: &[&str] = &[
    "doc", "docx", "docm", "odt", "pdf", "ppt", "pps", "pot", "pptx", "pptm", "ppsx", "ppsm",
    "rtf", "epub", "xlsx", "xlsm", "xlsb", "xls", "ods", "odp", "csv",
];

/// Largest document handed to a converter (the helper's own input cap).
pub const MAX_DOC_INPUT_BYTES: usize = 32 * 1024 * 1024;
/// Largest Markdown accepted back (the helper's own output cap).
pub const MAX_DOC_MARKDOWN_BYTES: usize = 16 * 1024 * 1024;
/// Environment variable naming the `nexus-docconv` program (absolute path).
pub const BIN_ENV: &str = "NEXUS_DOCCONV_BIN";
/// Default wall-clock limit for one conversion.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
/// Default passage size for converted documents, in characters.
pub const DEFAULT_CHUNK_CHARS: usize = 4000;

/// A converter hook: `(document bytes, format label) -> Markdown`, or a display-safe refusal code.
///
/// Implementations must isolate the parser (the document is untrusted) and return codes, never document text,
/// in errors.
pub type DocConverter = Arc<dyn Fn(&[u8], &str) -> Result<String, String> + Send + Sync>;

/// The canonical label for a format name (`DOCX` -> `docx`), or `None` when it is not on the list.
pub fn canonical_label(label: &str) -> Option<&'static str> {
    if label.is_empty() || label.len() > 8 || !label.is_ascii() {
        return None;
    }
    let lower = label.to_ascii_lowercase();
    LABELS.iter().copied().find(|l| *l == lower)
}

/// The label for a file name by its extension (`Report.PDF` -> `pdf`).
pub fn label_for_name(name: &str) -> Option<&'static str> {
    let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let (_, ext) = file.rsplit_once('.')?;
    canonical_label(ext)
}

/// Keeps a refusal code display-safe: `[a-z0-9:=,>_-]`, at most 96 characters; anything else becomes
/// `docconv-failed` (CWE-209, CWE-117).
pub fn safe_code(code: &str) -> String {
    let c = code.trim();
    if c.is_empty()
        || c.len() > 96
        || !c.starts_with("docconv-")
        || !c
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b":=,>_-".contains(&b))
    {
        return "docconv-failed".into();
    }
    c.to_string()
}

/// A new, empty folder for the temporary files of one conversion. Dropping it removes the folder.
/// Compiled for tests on every system, so the rules below are checked there too; only Windows uses it.
#[cfg(any(windows, test))]
struct CallTemp(PathBuf);

#[cfg(any(windows, test))]
impl CallTemp {
    /// Makes the folder in this user's temporary folder.
    ///
    /// # Errors
    /// No random bytes, or the folder cannot be made or closed to others. The caller then starts nothing.
    fn create() -> std::io::Result<Self> {
        use ring::rand::SecureRandom;
        let mut random = [0u8; 16];
        ring::rand::SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| std::io::Error::other("no random bytes"))?;
        let dir = std::env::temp_dir().join(format!("nexus-docconv-call-{}", hex::encode(random)));
        // SECURITY: a random name, and creating fails when the name exists, so a folder or link that somebody
        // planted is never used (CWE-377, CWE-59); only this user may open it (CWE-732).
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir(&dir)?;
        let made = Self(dir);
        #[cfg(windows)]
        crate::winacl::restrict_dir_to_owner(&made.0)?;
        Ok(made)
    }
}

#[cfg(any(windows, test))]
impl Drop for CallTemp {
    fn drop(&mut self) {
        // A program that was just ended can hold a file for a moment on Windows, so this tries a few times.
        for _ in 0..5 {
            if std::fs::remove_dir_all(&self.0).is_ok() || !self.0.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Runs the `nexus-docconv` program as a converter (for tools without a runtime).
#[derive(Clone, Debug)]
pub struct ExternalConverter {
    bin: PathBuf,
    timeout: Duration,
}

impl ExternalConverter {
    /// Finds the program: `env` (the value of [`BIN_ENV`]) when it is an absolute path to a file, else
    /// `nexus-docconv` (`.exe` on Windows) next to `exe`. Never searches PATH (CWE-426).
    pub fn locate(env: Option<&OsStr>, exe: Option<&Path>) -> Option<PathBuf> {
        if let Some(v) = env.filter(|v| !v.is_empty()) {
            let p = PathBuf::from(v);
            // SECURITY: only an absolute path the operator set; a relative value is ignored, not resolved.
            return (p.is_absolute() && p.is_file()).then_some(p);
        }
        let name = if cfg!(windows) {
            "nexus-docconv.exe"
        } else {
            "nexus-docconv"
        };
        let sib = exe?.parent()?.join(name);
        sib.is_file().then_some(sib)
    }

    /// [`Self::locate`] with this process's environment and program path.
    pub fn from_env() -> Option<Self> {
        let env = std::env::var_os(BIN_ENV);
        let exe = std::env::current_exe().ok();
        Self::locate(env.as_deref(), exe.as_deref()).map(|bin| Self::new(bin, DEFAULT_TIMEOUT))
    }

    /// A converter for program `bin` with a wall-clock limit (clamped to 1..=600 s).
    pub fn new(bin: PathBuf, timeout: Duration) -> Self {
        let secs = timeout.as_secs().clamp(1, 600);
        Self {
            bin,
            timeout: Duration::from_secs(secs),
        }
    }

    /// Converts `bytes` of format `label` to Markdown.
    ///
    /// # Errors
    /// A display-safe code: `docconv-unsupported-format`, `docconv-empty-input`, `docconv-too-large`,
    /// `docconv-unavailable` (cannot start), `docconv-timeout`, `docconv-bad-output`, or the converter's own
    /// refusal code (for example `docconv-needs-ocr:pages=1-3` or `docconv-unavailable:platform`).
    ///
    /// # Security
    /// Fixed argv, cleared environment, capped streams, killed on timeout, on Windows a temporary folder of its own;
    /// only a sanitised code leaves a failure (see the module header).
    pub fn convert(&self, bytes: &[u8], label: &str) -> Result<String, String> {
        let label =
            canonical_label(label).ok_or_else(|| "docconv-unsupported-format".to_string())?;
        if bytes.is_empty() {
            return Err("docconv-empty-input".into());
        }
        if bytes.len() > MAX_DOC_INPUT_BYTES {
            return Err("docconv-too-large".into());
        }
        // Removed when this function returns, after the converter has ended.
        #[cfg(windows)]
        let temp = CallTemp::create().map_err(|_| "docconv-unavailable".to_string())?;
        let mut cmd = Command::new(&self.bin);
        // SECURITY: fixed argument vector, no shell (CWE-78); the converter's own timeout is the same limit.
        cmd.args([
            "-",
            "--format",
            label,
            "--timeout",
            &self.timeout.as_secs().to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // SECURITY: nothing from this process's environment (keys, tokens) reaches the converter (CWE-214).
        .env_clear();
        #[cfg(windows)]
        {
            if let Some(root) = std::env::var_os("SystemRoot") {
                // Windows programs need SystemRoot to start; it carries no secret.
                cmd.env("SystemRoot", root);
            }
            // SECURITY: the folder of this call only, never the person's own TEMP (CWE-377). The converter prepares
            // its sandbox in it.
            cmd.env("TEMP", &temp.0).env("TMP", &temp.0);
        }
        let mut child = cmd.spawn().map_err(|_| "docconv-unavailable".to_string())?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "docconv-unavailable".to_string())?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "docconv-unavailable".to_string())?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| "docconv-unavailable".to_string())?;
        let input = bytes.to_vec();
        // Writer and readers run on their own threads so a full pipe can never dead-lock the conversion.
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
            // Dropping stdin closes it: the converter sees end of input.
        });
        let out_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            // SECURITY: capped read (CWE-400); one byte over the cap marks the answer as too large.
            let _ = (&mut stdout)
                .take(MAX_DOC_MARKDOWN_BYTES as u64 + 1)
                .read_to_end(&mut buf);
            buf
        });
        let err_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = (&mut stderr).take(4096).read_to_end(&mut buf);
            // Drain the rest so the converter never blocks on a full stderr pipe.
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
            buf
        });
        // The converter enforces the same limit itself; the grace period covers its start-up and clean-up.
        let deadline = Instant::now() + self.timeout + Duration::from_secs(10);
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        let _ = writer.join();
        let out = out_reader.join().unwrap_or_default();
        let err = err_reader.join().unwrap_or_default();
        let Some(status) = status else {
            return Err("docconv-timeout".into());
        };
        if status.success() {
            if out.len() > MAX_DOC_MARKDOWN_BYTES {
                return Err("docconv-bad-output".into());
            }
            return String::from_utf8(out).map_err(|_| "docconv-bad-output".to_string());
        }
        // The converter writes `nexus-docconv: refused: CODE` on a refusal; anything else is a generic failure.
        let text = String::from_utf8_lossy(&err);
        let code = text
            .lines()
            .find_map(|l| l.strip_prefix("nexus-docconv: refused: "))
            .map(|c| c.split_whitespace().next().unwrap_or(""))
            .unwrap_or("");
        Err(safe_code(code))
    }

    /// This converter as a [`DocConverter`] hook.
    pub fn into_hook(self) -> DocConverter {
        Arc::new(move |bytes: &[u8], label: &str| self.convert(bytes, label))
    }
}

/// What teaching one converted document did.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct TaughtDocument {
    /// Category the passages went into.
    pub category: String,
    /// Source label of the first passage (the file name); later passages add `#part-N`.
    pub source: String,
    /// Passage ids, in document order (new and already-known ones).
    pub passage_ids: Vec<i64>,
    /// Passages that were new (the rest were already in the database with the same text).
    pub new: usize,
    /// True when the document was longer than `chunk::MAX_DOC_CHUNKS` passages and the rest was dropped.
    pub truncated: bool,
}

/// Teaches converted Markdown as heading-aware passages.
///
/// * `name`: the document's name (file name or link), used as the passages' source and title (control characters
///   removed, at most 512 characters).
/// * `chunk_chars`: passage size in characters (500..=64,000).
///
/// # Errors
/// catdb errors from [`CatDb::teach`] (bad category, database full); `empty_text` when nothing teachable came out.
///
/// # Security
/// The text is inert data. Each passage is capped at catdb's `MAX_TEXT_BYTES`; the passage count per document is
/// capped (CWE-400). Passages carry the source so routed context can cite where an answer came from.
pub fn teach_markdown(
    db: &mut CatDb,
    category: &str,
    name: &str,
    markdown: &str,
    chunk_chars: usize,
) -> Result<TaughtDocument, CatDbError> {
    let name: String = name.chars().filter(|c| !c.is_control()).take(512).collect();
    let name = if name.trim().is_empty() {
        "document".to_string()
    } else {
        name.trim().to_string()
    };
    let chunks = crate::chunk::chunk_capped(
        &name,
        &name,
        markdown,
        chunk_chars,
        crate::chunk::MAX_DOC_CHUNKS,
    );
    let truncated = chunks.len() >= crate::chunk::MAX_DOC_CHUNKS;
    let mut out = TaughtDocument {
        category: String::new(),
        source: name.clone(),
        passage_ids: Vec::new(),
        new: 0,
        truncated,
    };
    for (i, c) in chunks.iter().enumerate() {
        let text = truncate_bytes(c, MAX_TEXT_BYTES);
        let source = if i == 0 {
            name.clone()
        } else {
            format!("{name}#part-{}", i + 1)
        };
        match db.teach(category, &text, &source) {
            Ok(t) => {
                out.category = t.category;
                out.passage_ids.push(t.passage_id);
                out.new += usize::from(t.new);
            }
            Err(e) if e.0 == "no_tokens" || e.0 == "empty_text" => {}
            Err(e) => return Err(e),
        }
    }
    if out.passage_ids.is_empty() {
        return Err(CatDbError("empty_text"));
    }
    Ok(out)
}

/// Cuts `s` to at most `max` bytes at a character boundary.
fn truncate_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_db() -> (PathBuf, CatDb) {
        let d = std::env::temp_dir().join(format!("nti71-catdb-{}", rand_suffix()));
        std::fs::create_dir_all(&d).unwrap();
        let db = CatDb::open(d.join("t.catdb")).unwrap();
        (d, db)
    }

    fn rand_suffix() -> u64 {
        use std::hash::{BuildHasher, Hasher};
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(std::process::id() as u64);
        h.finish()
    }

    #[test]
    fn labels_are_an_allow_list() {
        assert_eq!(label_for_name("dir/Report.DOCX"), Some("docx"));
        assert_eq!(label_for_name("C:\\x\\a.pdf"), Some("pdf"));
        assert_eq!(label_for_name("notes.md"), None);
        assert_eq!(label_for_name("noext"), None);
        assert_eq!(canonical_label("p\u{0}df"), None);
        assert_eq!(canonical_label("verylonglabel"), None);
    }

    #[test]
    fn refusal_codes_are_sanitised() {
        assert_eq!(
            safe_code("docconv-needs-ocr:pages=1-3"),
            "docconv-needs-ocr:pages=1-3"
        );
        assert_eq!(
            safe_code("docconv-too-large:40>32"),
            "docconv-too-large:40>32"
        );
        assert_eq!(safe_code("SECRET contents of the file"), "docconv-failed");
        assert_eq!(safe_code("docconv-x\u{1b}[31m"), "docconv-failed");
        assert_eq!(safe_code(""), "docconv-failed");
    }

    #[test]
    fn locate_never_uses_relative_env_or_path() {
        let d = std::env::temp_dir().join(format!("nti71-loc-{}", rand_suffix()));
        std::fs::create_dir_all(d.join("bin")).unwrap();
        let name = if cfg!(windows) {
            "nexus-docconv.exe"
        } else {
            "nexus-docconv"
        };
        std::fs::write(d.join("bin").join(name), b"x").unwrap();
        let exe = d.join("bin").join("nexus-catdb");
        // Sibling found.
        assert_eq!(
            ExternalConverter::locate(None, Some(&exe)),
            Some(d.join("bin").join(name))
        );
        // A relative env value is ignored (not resolved against the current folder), and so is the sibling then.
        assert_eq!(
            ExternalConverter::locate(Some(OsStr::new("nexus-docconv")), Some(&exe)),
            None
        );
        // An absolute env value that is a file wins.
        let abs = d.join("bin").join(name);
        assert_eq!(
            ExternalConverter::locate(Some(abs.as_os_str()), None),
            Some(abs)
        );
        // No sibling, no env: nothing (PATH is never searched).
        assert_eq!(
            ExternalConverter::locate(None, Some(&d.join("other").join("x"))),
            None
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_missing_program_fails_closed_with_a_code() {
        let c = ExternalConverter::new(
            PathBuf::from("/nonexistent/nexus-docconv"),
            Duration::from_secs(5),
        );
        assert_eq!(
            c.convert(b"%PDF-1.4", "pdf"),
            Err("docconv-unavailable".into())
        );
        assert_eq!(c.convert(b"", "pdf"), Err("docconv-empty-input".into()));
        assert_eq!(
            c.convert(b"x", "exe"),
            Err("docconv-unsupported-format".into())
        );
    }

    /// Every call gets another folder, nobody else can open it, and it goes away with its content.
    #[test]
    fn the_temporary_folder_of_a_call_is_new_and_removed() {
        let (a, b) = (CallTemp::create().unwrap(), CallTemp::create().unwrap());
        assert_ne!(a.0, b.0);
        let dir = a.0.clone();
        assert!(dir.starts_with(std::env::temp_dir()));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        std::fs::create_dir(dir.join("run")).unwrap();
        std::fs::write(dir.join("run").join("left.txt"), "x").unwrap();
        drop(a);
        assert!(!dir.exists());
        assert!(b.0.is_dir(), "the folder of another call stays");
    }

    /// What a converter sees on Windows: its own folder in `TEMP` and `TMP`, nothing of the person's environment,
    /// and the folder is gone after the call. The stand-in prints only folder names, so the user's name in the path
    /// cannot get into a message. On Linux and macOS the converter gets no such variables; there `/tmp` works.
    #[cfg(windows)]
    #[test]
    fn a_converter_gets_a_temporary_folder_of_its_own() {
        let d = std::env::temp_dir().join(format!("nexus-docconv-env-{}", rand_suffix()));
        std::fs::create_dir_all(&d).unwrap();
        let fake = d.join("fake-docconv.cmd");
        std::fs::write(
            &fake,
            "@echo off\r\n\
             if not defined TEMP exit /b 3\r\n\
             echo x> \"%TEMP%\\left.txt\"\r\n\
             if exist \"%TMP%\\left.txt\" echo WRITABLE\r\n\
             if defined USERPROFILE echo LEAKED\r\n\
             for %%I in (\"%TEMP%\") do echo NAME %%~nxI\r\n",
        )
        .unwrap();
        let c = ExternalConverter::new(fake, Duration::from_secs(20));
        let names: Vec<String> = (0..2)
            .map(|_| {
                let out = c.convert(b"%PDF-1.4", "pdf").expect("the stand-in ran");
                assert!(out.contains("WRITABLE") && !out.contains("LEAKED"), "{out}");
                let name = out
                    .lines()
                    .find_map(|l| l.trim().strip_prefix("NAME "))
                    .expect("a folder name");
                name.to_string()
            })
            .collect();
        assert_ne!(names[0], names[1], "each call has its own folder");
        for n in &names {
            assert!(n.starts_with("nexus-docconv-call-"), "{n}");
            assert!(!std::env::temp_dir().join(n).exists(), "{n} was left");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn converted_markdown_is_taught_with_citable_sources() {
        let (d, mut db) = tmp_db();
        let section = "The quarterly budget for travel is 4200 euros. ".repeat(40);
        let md = format!("# Budget report\n\n## Travel\n\n{section}\n\n## Hardware\n\nNew laptops arrive in March.\n");
        let t = teach_markdown(&mut db, "docs/finance", "report.docx", &md, 1000).unwrap();
        assert_eq!(t.category, "docs/finance");
        assert!(t.passage_ids.len() >= 2, "{t:?}");
        assert_eq!(t.new, t.passage_ids.len());
        assert!(!t.truncated);
        // Teaching the same document again adds nothing (catdb de-duplicates identical passages).
        let again = teach_markdown(&mut db, "docs/finance", "report.docx", &md, 1000).unwrap();
        assert_eq!(again.new, 0);
        assert_eq!(again.passage_ids, t.passage_ids);
        // Routed context for a question finds the passage and names the file it came from (the citation).
        let ctx = serde_json::to_value(
            db.context("When do the new laptops arrive?", 3, 4000, 3)
                .unwrap(),
        )
        .unwrap();
        let s = ctx.to_string();
        assert!(s.contains("New laptops arrive in March"), "{s}");
        assert!(s.contains("report.docx"), "{s}");
        // Nothing teachable: refused.
        assert!(teach_markdown(&mut db, "docs/finance", "empty.pdf", "  \n\n", 1000).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
