//! File: claude-rust/core/src/setup.rs
//!
//! Purpose: the pure rules of the first-run wizard (plan section 5.5). Port of claude-ui `src/shared/setup.ts`:
//! where the NEXUS programs are looked for and in which order, which PATH entries are searched, how a folder typed
//! by the person is checked, how a `--version` answer is read, how Ollama's model list is read, and the one model
//! the wizard suggests with its download size. The same inputs give the same answers and messages as the
//! TypeScript code; `tests/parity.rs` checks that with fixtures written by Node.js. The file checks and the
//! program runs are in `setup_host.rs`.
//! Inputs: a PATH value, a folder name typed by the person, a program's `--version` output and Ollama's
//! `/api/tags` reply (all untrusted).
//! Outputs: ordered candidate paths, cleaned folders, parsed versions and bounded model lists.
//! Security:
//!  - Only absolute PATH entries are searched; relative entries, ".", empty entries and, on Windows, network
//!    (UNC) paths are skipped, so a program planted in the folder the app was started from, or on a
//!    `\\server\share` path, is never offered (CWE-427 uncontrolled search path element, CWE-426 untrusted search
//!    path). A network folder behind a drive letter or a mount point looks like a local folder and cannot be told
//!    apart here.
//!  - A candidate is only a path to show: the shell runs `--version` only after the person confirms that exact
//!    path in a native dialog, and only for a file named exactly like the NEXUS program (CWE-78, CWE-829). A
//!    program path may have at most 200 characters, which is what the dialog and the Activity log show without
//!    cutting (CWE-451).
//!  - A `--version` answer must name the expected program, so a different program at that path is reported
//!    instead of being saved as the proxy (CWE-345 insufficient verification of data authenticity).
//!  - Folders typed by the person must be absolute and free of `..`, control, bidirectional and zero-width
//!    characters, so a path cannot climb out of what is shown or display differently from what is used (CWE-22,
//!    CWE-117, CWE-451). The characters are tested by code point, so this file contains none of them.
//!  - Every list is bounded (64 PATH entries, 500 models, 1,024-character folders, 200-character program paths)
//!    against oversized input (CWE-400).
//!
//! Dependencies: regex, serde_json, crate::js (JavaScript string rules).

use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::LazyLock;

use crate::js::{
    js_round, js_trim, json_f64, number_to_string, utf16_len, utf16_prefix, JS_WS_CLASS,
};

/// The two NEXUS programs the wizard looks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SetupService {
    Proxy,
    Runtime,
}

impl SetupService {
    /// The wizard's order: the proxy first, then the runtime.
    pub const ALL: [SetupService; 2] = [SetupService::Proxy, SetupService::Runtime];

    pub fn as_str(self) -> &'static str {
        match self {
            SetupService::Proxy => "proxy",
            SetupService::Runtime => "runtime",
        }
    }

    /// Allow-list parse of a service name from the window.
    pub fn parse(s: &str) -> Option<SetupService> {
        SetupService::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// The program's name, as it prints it in `--version` (`#[command(name = ...)]` in its `main.rs`).
    pub fn program_name(self) -> &'static str {
        match self {
            SetupService::Proxy => "nexus-proxy",
            SetupService::Runtime => "nexus-runtime",
        }
    }
}

/// Where a candidate was found, in the wizard's search order (plan section 5.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateSource {
    Bundled,
    Checkout,
    Path,
}

impl CandidateSource {
    pub fn as_str(self) -> &'static str {
        match self {
            CandidateSource::Bundled => "bundled",
            CandidateSource::Checkout => "checkout",
            CandidateSource::Path => "path",
        }
    }
}

/// One place to look at for a NEXUS program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidatePath {
    pub service: SetupService,
    /// Absolute path of the file to look at.
    pub path: String,
    pub source: CandidateSource,
}

impl CandidatePath {
    /// `{service, path, source}`, the TypeScript `CandidatePath` / bridge `ProgramCandidate`.
    pub fn to_value(&self) -> Value {
        json!({ "service": self.service.as_str(), "path": self.path, "source": self.source.as_str() })
    }
}

/// Longest folder or file path accepted (characters, UTF-16 code units as in JavaScript).
pub const MAX_FOLDER_CHARS: usize = 1024;
/// Longest path of a program the wizard runs to read its version (UTF-16 code units, as in JavaScript). The
/// confirmation shows a path of this length whole on one line and the Activity log records it whole (both cut
/// longer text), so the person always sees and keeps the exact path that ran (CWE-451).
pub const MAX_PROGRAM_PATH_CHARS: usize = 200;
/// At most this many PATH entries are searched; the rest are counted as skipped.
pub const MAX_PATH_ENTRIES: usize = 64;
/// At most this many installed models are listed from Ollama's reply.
pub const MAX_OLLAMA_MODELS: usize = 500;
/// Longest `--version` output read (UTF-16 code units of text).
pub const MAX_VERSION_OUTPUT: usize = 4096;

/// The model the wizard suggests to download: small, quick and able to call tools.
pub const SUGGESTED_MODEL: &str = "llama3.2:1b";

/// Download sizes in bytes of the models the app suggests or opens chats with, summed from the layers of their
/// manifests on registry.ollama.ai (checked 2026-11-23). Shown as "about" because a tag can be published again.
pub const MODEL_DOWNLOAD_BYTES: [(&str, u64); 2] =
    [("llama3.2:1b", 1_321_098_329), ("llama3.2", 2_019_393_189)];

/// Model names accepted from Ollama's list (the same characters as `chat.defaultModel`).
static MODEL_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._:/@-]{1,256}$").expect("static pattern"));

/// `<name> <version>`: the first line clap prints for `--version`, for example `nexus-proxy 0.1.0`. JavaScript's
/// `\d` is ASCII digits and its `\s` is JS_WS_CLASS, so both are spelled out (Rust's are Unicode-wide).
static VERSION_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"^([a-z][a-z0-9-]{{0,63}})[{ws}]+v?([0-9]{{1,6}}\.[0-9]{{1,6}}\.[0-9]{{1,6}}(?:-[0-9A-Za-z.]{{1,64}})?)(?:[{ws}]|$)",
        ws = JS_WS_CLASS
    ))
    .expect("static pattern")
});

static OLLAMA_VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9A-Za-z.+-]{1,32}$").expect("static pattern"));

/// True for characters that must not appear in a path shown to the person: C0 and C1 controls, DEL, zero-width
/// and bidirectional formatting characters, line and paragraph separators, word joiners and the byte order mark.
pub fn is_hidden_or_control(cp: u32) -> bool {
    cp < 0x20
        || (0x7f..=0x9f).contains(&cp)
        || (0x200b..=0x200f).contains(&cp)
        || (0x2028..=0x202e).contains(&cp)
        || (0x2060..=0x2069).contains(&cp)
        || cp == 0xfeff
}

/// True when `text` holds any character [`is_hidden_or_control`] refuses.
pub fn has_hidden_or_control(text: &str) -> bool {
    text.chars().any(|c| is_hidden_or_control(c as u32))
}

/// File name of a NEXUS program on this platform: `nexus-proxy.exe` on Windows, `nexus-proxy` elsewhere.
pub fn program_file_name(service: SetupService, windows: bool) -> String {
    format!(
        "{}{}",
        service.program_name(),
        if windows { ".exe" } else { "" }
    )
}

/// True for `C:` (a drive letter and a colon, nothing else).
fn is_bare_drive(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// True for `C:\...` or `C:/...` (an absolute drive-letter path).
fn is_drive_absolute(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

fn is_separator(c: char, windows: bool) -> bool {
    c == '/' || (windows && c == '\\')
}

/// Removes trailing separators, keeping a root (`/`, `C:\`) intact.
fn trim_separators(path: &str, windows: bool) -> String {
    if windows {
        let out = path.trim_end_matches(['\\', '/']);
        if is_bare_drive(out) {
            format!("{out}\\")
        } else {
            out.to_string()
        }
    } else {
        let out = path.trim_end_matches('/');
        if out.is_empty() {
            "/".to_string()
        } else {
            out.to_string()
        }
    }
}

/// The plain-English reasons one kind of path is refused for (a folder, or a program's file).
struct PathMessages {
    empty: String,
    too_long: String,
    hidden: String,
    network: String,
    relative: String,
    dot_dot: String,
}

fn folder_messages(windows: bool) -> PathMessages {
    PathMessages {
        empty: "Enter a folder.".into(),
        too_long: format!("Folder names can be at most {MAX_FOLDER_CHARS} characters."),
        hidden: "The folder name contains control or invisible characters.".into(),
        network: "Network folders are not searched. Use a folder on this computer.".into(),
        relative: if windows {
            "Enter the full folder path, starting with a drive letter (C:\\…).".into()
        } else {
            "Enter the full folder path, starting with /.".into()
        },
        dot_dot: "The folder name must not contain \"..\".".into(),
    }
}

fn program_messages(file: &str, windows: bool) -> PathMessages {
    PathMessages {
        empty: format!("Enter the full path of {file}."),
        too_long: format!("Paths can be at most {MAX_FOLDER_CHARS} characters."),
        hidden: "The path contains control or invisible characters.".into(),
        network:
            "Programs on network folders are not run. Copy the program to this computer first."
                .into(),
        relative: if windows {
            format!("Enter the full path of {file}, starting with a drive letter (C:\\…).")
        } else {
            format!("Enter the full path of {file}, starting with /.")
        },
        dot_dot: "The path must not contain \"..\".".into(),
    }
}

/// The checks every path from the window or a PATH entry passes: trimmed, at most 1,024 characters, no hidden
/// characters, not a network (UNC) path on Windows, absolute, no `..` segment. On Windows `/` becomes `\`.
/// SECURITY: CWE-22, CWE-427, CWE-451 (see the module header).
fn check_absolute_path(raw: &str, windows: bool, m: PathMessages) -> Result<String, String> {
    let value = js_trim(raw);
    if value.is_empty() {
        return Err(m.empty);
    }
    if utf16_len(value) > MAX_FOLDER_CHARS {
        return Err(m.too_long);
    }
    if has_hidden_or_control(value) {
        return Err(m.hidden);
    }
    // SECURITY: a network (UNC) path could hold a program planted by someone else (CWE-427). A share behind a
    // drive letter is not recognized here.
    if windows && (value.starts_with("\\\\") || value.starts_with("//")) {
        return Err(m.network);
    }
    let absolute = if windows {
        is_drive_absolute(value)
    } else {
        value.starts_with('/')
    };
    if !absolute {
        return Err(m.relative);
    }
    // SECURITY: no `..` segment, so the path cannot climb out of what is shown (CWE-22).
    if value
        .split(|c| is_separator(c, windows))
        .any(|part| part == "..")
    {
        return Err(m.dot_dot);
    }
    // Windows accepts either slash; the cleaned path uses backslashes so it reads the way Explorer shows it.
    Ok(if windows {
        value.replace('/', "\\")
    } else {
        value.to_string()
    })
}

/// Checks a folder name typed by the person (or a PATH entry).
/// `windows`: drive-letter paths, either slash, and no network (UNC) folders.
/// Returns the folder without trailing separators, or a plain-English reason.
/// SECURITY: absolute paths only, no `..` segment, no control, bidirectional or zero-width characters, at most
/// 1,024 characters (CWE-22, CWE-427, CWE-451).
pub fn check_folder(raw: &str, windows: bool) -> Result<String, String> {
    check_absolute_path(raw, windows, folder_messages(windows))
        .map(|p| trim_separators(&p, windows))
}

/// Checks the path of a program the window asks the shell to run with `--version` (`setup.checkProgram`):
/// the same checks as [`check_folder`], the last part must be exactly the NEXUS program's file name, and the path
/// has at most [`MAX_PROGRAM_PATH_CHARS`] characters. Anything but text is refused like an empty path, as in
/// TypeScript.
/// SECURITY: the window cannot have any other program run (CWE-78, CWE-427, CWE-829), and the confirmation never
/// shows only part of the path (CWE-451).
pub fn check_program_path(
    raw: &Value,
    service: SetupService,
    windows: bool,
) -> Result<String, String> {
    let file = program_file_name(service, windows);
    let m = program_messages(&file, windows);
    let path = match raw {
        Value::String(s) => check_absolute_path(s, windows, m)?,
        _ => return Err(m.empty),
    };
    if !is_program_path(&path, service, windows) {
        return Err(format!("Only a program named {file} can be checked here."));
    }
    // SECURITY: a longer path would be cut in the confirmation dialog, and the person would allow a program whose
    // folder they could not read in full (CWE-451 user interface misrepresentation of critical information).
    if utf16_len(&path) > MAX_PROGRAM_PATH_CHARS {
        return Err(format!(
            "Only paths of up to {MAX_PROGRAM_PATH_CHARS} characters can be checked here, so that the confirmation shows the whole path. Move {file} to a shorter path."
        ));
    }
    Ok(path)
}

/// [`check_folder`] for a JSON value: anything but text is "Enter a folder.", as in TypeScript.
pub fn check_folder_value(raw: &Value, windows: bool) -> Result<String, String> {
    match raw {
        Value::String(s) => check_folder(s, windows),
        _ => Err("Enter a folder.".into()),
    }
}

/// `dir` + separator + `name`, with the platform's separator.
pub fn join_path(dir: &str, name: &str, windows: bool) -> String {
    let sep = if windows { '\\' } else { '/' };
    let base = trim_separators(dir, windows);
    if base.ends_with(sep) || (!windows && base == "/") {
        format!("{base}{name}")
    } else {
        format!("{base}{sep}{name}")
    }
}

/// The key two paths are compared by: without case on Windows (as Explorer compares them).
fn path_key(path: &str, windows: bool) -> String {
    if windows {
        path.to_lowercase()
    } else {
        path.to_string()
    }
}

/// The PATH folders that may be searched, in order, and how many entries were skipped.
/// `windows`: `;` separated, entries may be quoted, names compared without case.
/// SECURITY: relative entries, ".", empty entries (both mean the current folder), network (UNC) paths on
/// Windows and entries with hidden characters are skipped (CWE-427); at most MAX_PATH_ENTRIES folders (CWE-400).
pub fn search_path_entries(path_value: &str, windows: bool) -> (Vec<String>, usize) {
    let mut dirs: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut skipped = 0usize;
    for raw in path_value.split(if windows { ';' } else { ':' }) {
        let mut entry = js_trim(raw);
        if windows && entry.len() >= 2 && entry.starts_with('"') && entry.ends_with('"') {
            entry = js_trim(&entry[1..entry.len() - 1]);
        }
        let Ok(path) = check_folder(entry, windows) else {
            skipped += 1;
            continue;
        };
        let key = path_key(&path, windows);
        if seen.contains(&key) || dirs.len() >= MAX_PATH_ENTRIES {
            skipped += 1;
            continue;
        }
        seen.insert(key);
        dirs.push(path);
    }
    (dirs, skipped)
}

/// Every place the wizard looks for the two programs, in order: the copy bundled with the app, `target/release`
/// of the checkout the person named, then each PATH folder (plan section 5.5).
/// `bundled_dir`: the app's own `bin` folder, or None in a development build. `checkout`: a folder that already
/// passed [`check_folder`], or None. Returns the paths (proxy first, then runtime) and the skipped PATH entries.
pub fn candidate_paths(
    bundled_dir: Option<&str>,
    checkout: Option<&str>,
    path_value: &str,
    windows: bool,
) -> (Vec<CandidatePath>, usize) {
    let (dirs, skipped) = search_path_entries(path_value, windows);
    let mut paths: Vec<CandidatePath> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    // A folder can appear twice (the checkout's target/release also on PATH): the first, more specific source wins.
    let mut add = |service: SetupService, path: String, source: CandidateSource| {
        if seen.insert(path_key(&path, windows)) {
            paths.push(CandidatePath {
                service,
                path,
                source,
            });
        }
    };
    let bundled_dir = bundled_dir.filter(|d| !d.is_empty());
    let checkout = checkout.filter(|d| !d.is_empty());
    for service in SetupService::ALL {
        let file = program_file_name(service, windows);
        if let Some(dir) = bundled_dir {
            add(
                service,
                join_path(dir, &file, windows),
                CandidateSource::Bundled,
            );
        }
        if let Some(dir) = checkout {
            let release = join_path(&join_path(dir, "target", windows), "release", windows);
            add(
                service,
                join_path(&release, &file, windows),
                CandidateSource::Checkout,
            );
        }
        for dir in &dirs {
            add(
                service,
                join_path(dir, &file, windows),
                CandidateSource::Path,
            );
        }
    }
    (paths, skipped)
}

/// True when `path` ends in exactly the NEXUS program's file name for `service` (either separator on Windows).
pub fn is_program_path(path: &str, service: SetupService, windows: bool) -> bool {
    let name = program_file_name(service, windows);
    let last = path
        .rsplit(|c| is_separator(c, windows))
        .next()
        .unwrap_or("");
    if windows {
        last.to_lowercase() == name
    } else {
        last == name
    }
}

/// Reads a NEXUS program's `--version` answer (only the first 4,096 characters are read).
/// Returns the version, or a plain-English reason when the answer is missing or names another program.
pub fn parse_version_output(stdout: &str, service: SetupService) -> Result<String, String> {
    let head = utf16_prefix(stdout, MAX_VERSION_OUTPUT);
    // JavaScript splits on /\r?\n/ and trims each line; trimming also removes the "\r", so splitting on "\n"
    // alone gives the same lines.
    let line = head.split('\n').map(js_trim).find(|l| !l.is_empty());
    let caps = line.and_then(|l| {
        VERSION_LINE.captures(&utf16_prefix(l, 200)).map(|c| {
            (
                c.get(1).map_or(String::new(), |m| m.as_str().to_string()),
                c.get(2).map_or(String::new(), |m| m.as_str().to_string()),
            )
        })
    });
    let Some((name, version)) = caps else {
        return Err(
            "That program did not answer with a version, so it is probably not a NEXUS program."
                .into(),
        );
    };
    let expected = service.program_name();
    if name != expected {
        return Err(format!("That program says it is {name}, not {expected}."));
    }
    Ok(version)
}

/// Ollama's version from its `/api/version` reply, or None when it is missing or not a plain version string.
pub fn parse_ollama_version(body: &Value) -> Option<String> {
    body.as_object()
        .and_then(|o| o.get("version"))
        .and_then(Value::as_str)
        .filter(|v| OLLAMA_VERSION.is_match(v))
        .map(str::to_string)
}

/// One installed model in Ollama's list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OllamaModel {
    pub name: String,
    /// Bytes on disk, or None when the reply's size is not a whole, non-negative byte count.
    pub size_bytes: Option<u64>,
}

impl OllamaModel {
    pub fn to_value(&self) -> Value {
        json!({ "name": self.name, "sizeBytes": self.size_bytes })
    }
}

/// Largest whole number a JavaScript number holds exactly (`Number.MAX_SAFE_INTEGER`).
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// The installed models in Ollama's `/api/tags` reply: at most 500 with valid names; sizes that are not whole,
/// non-negative byte counts become None.
/// SECURITY: names are allow-listed and the list is bounded before the window sees it (CWE-20, CWE-400).
pub fn parse_ollama_tags(body: &Value) -> Vec<OllamaModel> {
    let mut out: Vec<OllamaModel> = Vec::new();
    let Some(models) = body
        .as_object()
        .and_then(|o| o.get("models"))
        .and_then(Value::as_array)
    else {
        return out;
    };
    for m in models {
        if out.len() >= MAX_OLLAMA_MODELS {
            break;
        }
        let Some(o) = m.as_object() else {
            continue;
        };
        let Some(name) = o
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| MODEL_NAME.is_match(n))
        else {
            continue;
        };
        // `Number.isSafeInteger(size) && size >= 0`, on the double JSON.parse would make of the number.
        let size_bytes = match o.get("size") {
            Some(Value::Number(n)) => {
                let f = json_f64(n);
                // A NaN fails the range test, so `is_finite` is implied.
                ((0.0..=MAX_SAFE_INTEGER).contains(&f) && f.fract() == 0.0).then_some(f as u64)
            }
            _ => None,
        };
        out.push(OllamaModel {
            name: name.to_string(),
            size_bytes,
        });
    }
    out
}

/// The known download size of a model, or None; `name:latest` counts as `name`.
pub fn download_bytes(model: &str) -> Option<u64> {
    let key = model.strip_suffix(":latest").unwrap_or(model);
    MODEL_DOWNLOAD_BYTES
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, bytes)| *bytes)
}

/// A byte count as "1.3 GB" or "398 MB" (decimal units, as Ollama shows them).
pub fn approx_size(bytes: f64) -> String {
    if bytes >= 1e9 {
        // `(Math.round(bytes / 1e8) / 10).toFixed(1)`: the value is the double nearest to k/10, so one decimal
        // shows k/10 exactly in both languages.
        format!("{:.1} GB", js_round(bytes / 1e8) / 10.0)
    } else if bytes >= 1e6 {
        format!("{} MB", number_to_string(js_round(bytes / 1e6)))
    } else {
        format!(
            "{} kB",
            number_to_string(f64::max(1.0, js_round(bytes / 1e3)))
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_are_checked_like_typescript() {
        assert_eq!(
            check_folder("  /opt/nexus/  ", false),
            Ok("/opt/nexus".into())
        );
        assert_eq!(check_folder("/", false), Ok("/".into()));
        assert_eq!(check_folder("C:/Tools/", true), Ok("C:\\Tools".into()));
        assert_eq!(check_folder("C:\\", true), Ok("C:\\".into()));
        assert_eq!(check_folder("", false), Err("Enter a folder.".into()));
        assert_eq!(
            check_folder("\\\\server\\share", true),
            Err("Network folders are not searched. Use a folder on this computer.".into())
        );
        assert_eq!(
            check_folder("bin", true),
            Err("Enter the full folder path, starting with a drive letter (C:\\…).".into())
        );
        assert_eq!(
            check_folder("/a/../b", false),
            Err("The folder name must not contain \"..\".".into())
        );
        let zwsp = char::from_u32(0x200b).unwrap();
        assert_eq!(
            check_folder(&format!("/a{zwsp}b"), false),
            Err("The folder name contains control or invisible characters.".into())
        );
        assert_eq!(
            check_folder_value(&json!(7), false),
            Err("Enter a folder.".into())
        );
    }

    #[test]
    fn candidates_keep_the_search_order() {
        let (paths, skipped) = candidate_paths(
            Some("/app/bin"),
            Some("/src/nexus"),
            "/usr/bin::.:relative:/src/nexus/target/release:/usr/bin",
            false,
        );
        let shown: Vec<(String, &str)> = paths
            .iter()
            .map(|p| (p.path.clone(), p.source.as_str()))
            .collect();
        assert_eq!(
            shown,
            vec![
                ("/app/bin/nexus-proxy".to_string(), "bundled"),
                (
                    "/src/nexus/target/release/nexus-proxy".to_string(),
                    "checkout"
                ),
                ("/usr/bin/nexus-proxy".to_string(), "path"),
                ("/app/bin/nexus-runtime".to_string(), "bundled"),
                (
                    "/src/nexus/target/release/nexus-runtime".to_string(),
                    "checkout"
                ),
                ("/usr/bin/nexus-runtime".to_string(), "path"),
            ]
        );
        // "", ".", "relative" and the second /usr/bin.
        assert_eq!(skipped, 4);
        let (win, _) = candidate_paths(None, None, "\"C:\\Tools\";c:\\tools\\", true);
        assert_eq!(win.len(), 2);
        assert_eq!(win[0].path, "C:\\Tools\\nexus-proxy.exe");
    }

    #[test]
    fn versions_and_program_names() {
        assert_eq!(
            parse_version_output("\n  nexus-proxy 0.1.0\n", SetupService::Proxy),
            Ok("0.1.0".into())
        );
        assert_eq!(
            parse_version_output("nexus-runtime 0.1.0", SetupService::Proxy),
            Err("That program says it is nexus-runtime, not nexus-proxy.".into())
        );
        assert!(parse_version_output("", SetupService::Runtime).is_err());
        assert!(is_program_path(
            "C:\\x\\NEXUS-PROXY.EXE",
            SetupService::Proxy,
            true
        ));
        assert!(!is_program_path(
            "/x/nexus-proxy.sh",
            SetupService::Proxy,
            false
        ));
    }

    #[test]
    fn ollama_replies_and_sizes() {
        let tags = parse_ollama_tags(&json!({"models": [
            {"name": "llama3.2:1b", "size": 1321098329},
            {"name": "bad name", "size": 1},
            {"name": "x", "size": -1},
            {"name": "y", "size": 1.5},
            "not an object"
        ]}));
        assert_eq!(
            tags,
            vec![
                OllamaModel {
                    name: "llama3.2:1b".into(),
                    size_bytes: Some(1_321_098_329)
                },
                OllamaModel {
                    name: "x".into(),
                    size_bytes: None
                },
                OllamaModel {
                    name: "y".into(),
                    size_bytes: None
                },
            ]
        );
        assert_eq!(
            parse_ollama_version(&json!({"version": "0.12.3"})),
            Some("0.12.3".into())
        );
        assert_eq!(parse_ollama_version(&json!({"version": "1 2"})), None);
        assert_eq!(download_bytes("llama3.2:latest"), Some(2_019_393_189));
        assert_eq!(download_bytes("constructor"), None);
        assert_eq!(approx_size(1_321_098_329.0), "1.3 GB");
        assert_eq!(approx_size(398_000_000.0), "398 MB");
        assert_eq!(approx_size(10.0), "1 kB");
    }
}
