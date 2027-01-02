//! File: claude-rust/core/src/setup_host.rs
//!
//! Purpose: the disk and network side of the first-run wizard (plan section 5.5) and of the NEXUS Studio import
//! (plan section 5.6): finding the two NEXUS programs, checking the engine state file a person keeps from Studio,
//! reading the settings files the wizard can import, and asking Ollama on its loopback port what it has. The rules
//! themselves (search order, path checks, parsing, mapping) are the parity-tested pure functions in crate::setup
//! and crate::studio_import; this module adds only what needs the disk or a socket. Port of claude-electron
//! `src/main/setup.ts`, with the same messages.
//! Inputs: a folder path typed by the person (untrusted), PATH, the Studio and other-variant settings files
//! (untrusted content), Ollama's replies (bounded).
//! Outputs: JSON values in the bridge contract's shapes (`SetupFindResult`, `ImportPreview`, `OllamaInfo`) and
//! plain-English reasons. Nothing here saves settings or starts a service.
//! Security:
//!  - Only absolute PATH folders are searched, and on Windows no network (UNC) path
//!    (crate::setup::search_path_entries, CWE-427). A file counts as a program only when it is a regular file, executable on POSIX, and named exactly
//!    like the program; running it is the bridge's job, after a native confirmation (crate::bridge,
//!    crate::describe).
//!  - Settings files are read once, size-checked before and after opening, without following a symbolic link,
//!    and mapped by allow-list (crate::fsutil::read_text_capped, crate::studio_import; CWE-59, CWE-400, CWE-915).
//!  - The engine state file is accepted only when it is a regular SQLite file (header check) that belongs to the
//!    person and that no other user can change. On POSIX its path must be its real path (no symbolic link on the
//!    way), and every folder from its own up to / must belong to the person or to root and be unchangeable by other
//!    users (sticky folders aside), so no other account can swap a folder between the check and the proxy's own
//!    open (the rule OpenSSH's StrictModes applies to authorized_keys). On Windows it must lie inside the person's
//!    own user folder, with junctions and links resolved. The header is read from the file that passed the checks
//!    (same identity), and the proxy start repeats the checks (CWE-73, CWE-59, CWE-732, CWE-367; NIST AC-3).
//!  - Ollama is reached only on 127.0.0.1 at the configured port, with time limits and reply caps (crate::http;
//!    CWE-918, CWE-400). Its answers go through the shared bounded parsers.
//!
//! Dependencies: serde_json; crate::setup, crate::studio_import, crate::config, crate::fsutil, crate::spawn
//! (executable check, `--version` runs), crate::bridge (the HTTP port), libc on POSIX (the app's user id).

use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Map, Value};

use crate::approvals::BoxFuture;
use crate::bridge::HttpPort;
use crate::config::{check_engine_state_path, parse_config_json, DesktopConfig, MAX_CONFIG_BYTES};
use crate::errors::ErrorCode;
use crate::fsutil::{open_no_follow, read_text_capped};
use crate::http::{reply_data, HttpRequest};
use crate::setup::{
    candidate_paths, check_folder, check_folder_value, parse_ollama_tags, parse_ollama_version,
};
use crate::studio_import::{
    map_other_variant, map_studio_settings, parse_studio_json, studio_paths, Imported, StudioFacts,
    MAX_STUDIO_SETTINGS_BYTES,
};

/// The 16-byte header every SQLite 3 database file starts with: "SQLite format 3" and a NUL byte.
const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";
/// Largest `/api/version` reply read (it is a few dozen bytes).
const MAX_OLLAMA_VERSION_BYTES: usize = 64 * 1024;
/// Largest `/api/tags` reply read (500 models with their details fit well within this).
const MAX_OLLAMA_TAGS_BYTES: usize = 2 * 1024 * 1024;
/// Time limits for the two Ollama questions; the wizard waits for both.
const OLLAMA_VERSION_TIMEOUT: Duration = Duration::from_millis(3_000);
const OLLAMA_TAGS_TIMEOUT: Duration = Duration::from_millis(5_000);
/// The reason given for an engine state path that is not even shaped like one.
const NOT_A_STATE_PATH: &str = "Not an absolute path to a .db, .sqlite or .sqlite3 file.";

/// Facts about this computer that the wizard's checks depend on; built once by crate::app, faked in tests.
#[derive(Clone, Debug)]
pub struct SetupEnv {
    /// True on Windows: `;`-separated PATH, `.exe` names, drive-letter paths, the user-folder rule for engine state.
    pub windows: bool,
    /// The app's PATH (untrusted: entries are filtered by crate::setup::search_path_entries).
    pub path_value: String,
    /// The `bin` folder bundled with a release build, or None in a development build.
    pub bundled_dir: Option<String>,
    /// PRC-77: same-repository `nexus-engine` checkout discovered around the running binary,
    /// offered strictly as a `checkout` suggestion requiring native confirmation before execution.
    pub same_repo_checkout: Option<String>,
    /// The person's home folder; on Windows the engine state file must lie inside it.
    pub home: String,
    /// NEXUS Studio's settings file (`~/.nexus-studio/studio-settings.json`).
    pub studio_settings: String,
    /// The other NEXUS Desktop variant's settings file.
    pub other_path: String,
    /// How the wizard names the other variant.
    pub other_app: String,
    /// The app's own user id on POSIX, None on Windows.
    pub uid: Option<u32>,
    /// The app's own program file, to find the NEXUS checkout it was built in (PRC-77). None when unknown.
    pub app_file: Option<String>,
}

/// How many folders above the app's own program are looked at (`claude-rust/target/release/claude-rust` needs four).
const MAX_CHECKOUT_LEVELS: usize = 6;

/// The NEXUS checkout that this app was built in, when an engine built there exists (PRC-77): a folder above the app's
/// own program that holds the engine's sources and at least one of the two programs in `target/release`.
/// The answer is a suggestion for the person, who has to press a button before that folder is searched.
///
/// Security: nothing is started here. A folder that somebody else could have filled may lie above a downloaded app, so
/// the folder is never searched by itself, and a program from it runs only after the native confirmation names its exact
/// path (CWE-426, CWE-427). An app from a release has its own copies, so nothing is suggested there. At most
/// 6 x 5 file checks (CWE-400).
fn suggested_checkout(env: &SetupEnv) -> Option<String> {
    if env.bundled_dir.is_some() {
        return None;
    }
    let app = Path::new(env.app_file.as_deref()?);
    app.ancestors()
        .skip(1)
        .take(MAX_CHECKOUT_LEVELS)
        .find(|dir| {
            let sources = [
                "Cargo.toml",
                "crates/nexus-proxy/Cargo.toml",
                "crates/nexus-runtime/Cargo.toml",
            ];
            let built = |name: &str| {
                let file = format!("{name}{}", if env.windows { ".exe" } else { "" });
                crate::spawn::is_executable_file(&dir.join("target").join("release").join(file))
            };
            sources
                .iter()
                .all(|f| is_regular_file(&dir.join(f).to_string_lossy()))
                && (built("nexus-proxy") || built("nexus-runtime"))
        })
        // The same rule as for a folder that the person types: absolute, no hidden characters, no network folder.
        .and_then(|dir| crate::setup::check_folder(dir.to_str()?, env.windows).ok())
}

/// Runs `<path> --version` (crate::spawn::version_output in the app, a script in tests).
pub trait VersionRunner: Send + Sync {
    fn run(&self, program: String) -> BoxFuture<Result<String, String>>;
}

/// [`VersionRunner`] over crate::spawn::version_output.
pub struct OsVersionRunner;

impl VersionRunner for OsVersionRunner {
    fn run(&self, program: String) -> BoxFuture<Result<String, String>> {
        Box::pin(async move { crate::spawn::version_output(Path::new(&program)).await })
    }
}

/// The wizard's helpers as the bridge uses them.
pub struct SetupHost {
    pub env: SetupEnv,
    runner: Arc<dyn VersionRunner>,
}

impl SetupHost {
    pub fn new(env: SetupEnv, runner: Arc<dyn VersionRunner>) -> Self {
        SetupHost { env, runner }
    }

    /// Bridge `setup.find`; see [`find_setup`]. Blocking (file checks): call it off the async threads.
    pub fn find(&self, checkout: Option<&Value>) -> Value {
        find_setup(&self.env, checkout)
    }

    /// True when `path` is a regular file the app may run.
    pub fn is_program_file(&self, path: &str) -> bool {
        crate::spawn::is_executable_file(Path::new(path))
    }

    /// Runs `<path> --version` (3 s, 4 KiB, no shell).
    pub async fn run_version(&self, path: String) -> Result<String, String> {
        self.runner.run(path).await
    }

    /// Bridge `setup.importPreview`; see [`import_preview`]. Blocking (file reads).
    pub fn import_preview(&self, source: Option<&Value>, base: &DesktopConfig) -> Value {
        import_preview(&self.env, source, base)
    }

    /// See [`engine_state_problem`]. Blocking (file checks).
    pub fn engine_state_problem(&self, path: &str) -> Option<String> {
        engine_state_problem(path, self.env.windows, &self.env.home, self.env.uid)
    }
}

/// The app's own user id on POSIX (for the engine state owner check), None on Windows.
pub fn current_uid() -> Option<u32> {
    #[cfg(unix)]
    {
        // SAFETY: getuid(2) takes no arguments, cannot fail and has no side effects.
        Some(unsafe { libc::getuid() })
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// True when `path` exists and is a folder (links followed: a linked checkout folder is fine to search).
fn is_folder(path: &str) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_dir())
}

/// True when `path` is a regular file itself, not a link to one (the reader refuses links too).
fn is_regular_file(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
}

fn bad_request(error: &str) -> Value {
    json!({ "ok": false, "error": error, "code": ErrorCode::BadRequest.as_str() })
}

/// Looks for the two programs and for settings to import (bridge `setup.find`).
/// @param env facts about this computer.
/// @param checkout_raw the nexus-engine checkout folder the person typed (untrusted); None, null or "" for none.
/// @returns `{ok: true, programs, skippedPathEntries, checkout, suggestedCheckout, imports}` with only the programs and import files
///          that exist, in the wizard's order; or `{ok: false, error, code}` when the folder is refused.
/// Security: the folder passes crate::setup::check_folder (absolute, no "..", no hidden characters, no network
/// folder on Windows); only fixed file names inside it are looked at (CWE-22, CWE-427).
pub fn find_setup(env: &SetupEnv, checkout_raw: Option<&Value>) -> Value {
    let (checkout, suggested_checkout) = match checkout_raw {
        None | Some(Value::Null) => {
            let suggested = env
                .same_repo_checkout
                .as_deref()
                .and_then(|s| check_folder(s, env.windows).ok())
                .filter(|s| is_folder(s));
            let is_suggested = suggested.is_some();
            (suggested, is_suggested)
        }
        Some(Value::String(s)) if s.is_empty() => {
            let suggested = env
                .same_repo_checkout
                .as_deref()
                .and_then(|s| check_folder(s, env.windows).ok())
                .filter(|s| is_folder(s));
            let is_suggested = suggested.is_some();
            (suggested, is_suggested)
        }
        Some(v) => match check_folder_value(v, env.windows) {
            Ok(path) => (Some(path), false),
            Err(e) => return bad_request(&e),
        },
    };
    let checkout_exists = checkout.as_deref().is_some_and(is_folder);
    let (paths, skipped) = candidate_paths(
        env.bundled_dir.as_deref(),
        checkout.as_deref().filter(|_| checkout_exists),
        &env.path_value,
        env.windows,
    );
    // At most 2 x (1 + 1 + 64) file checks; each is one stat.
    let programs: Vec<Value> = paths
        .iter()
        .filter(|c| crate::spawn::is_executable_file(Path::new(&c.path)))
        .map(|c| c.to_value())
        .collect();
    let studio = is_regular_file(&env.studio_settings).then(|| env.studio_settings.clone());
    let other = is_regular_file(&env.other_path)
        .then(|| json!({ "path": env.other_path, "app": env.other_app }));
    json!({
        "ok": true,
        "programs": programs,
        "skippedPathEntries": skipped,
        // Offered only while no folder is named.
        "suggestedCheckout": checkout.is_none().then(|| suggested_checkout(env)).flatten(),
        "checkout": checkout.map(|path| json!({ "path": path, "exists": checkout_exists })),
        "suggestedCheckout": suggested_checkout,
        "imports": { "studio": studio, "other": other },
    })
}

/// Lower-case Windows path with backslashes and no trailing separator, for the inside-the-user-folder test.
/// The reason given on Windows for a path that is not a full drive-letter path.
const NOT_A_DRIVE_PATH: &str = "Enter the full path, starting with a drive letter (C:\\…).";

/// The reason given on Windows when the path is not the file's real path (a junction, link or substituted drive).
const WINDOWS_LINK_ON_THE_WAY: &str =
    "The path goes through a junction or link, or is not the file's real path. Use the file's real path.";

/// True for a full Windows path on a drive: a letter, a colon and a separator (not a network, device or
/// drive-relative path). Same rule as `WINDOWS_DRIVE_PATH` in the Electron shell.
fn is_windows_drive_path(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

/// `canonicalize` on Windows answers in the verbatim form `\\?\C:\...`; the drive form is what a person types and
/// what the comparison needs. A verbatim network path (`\\?\UNC\...`) keeps its prefix, so it never matches.
fn strip_verbatim(path: &str) -> &str {
    match path.strip_prefix(r"\\?\") {
        Some(rest) if is_windows_drive_path(rest) => rest,
        _ => path,
    }
}

fn windows_key(path: &str) -> String {
    path.replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

/// True when two metadata records describe the same file (device and inode on POSIX; creation time and size on
/// Windows, where the file index is not available on stable Rust).
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        a.creation_time() == b.creation_time() && a.file_size() == b.file_size()
    }
    #[cfg(not(any(unix, windows)))]
    {
        a.len() == b.len()
    }
}

/// Checks a file the proxy would use as its engine state (`--db-path`): Studio's `dbPath`, a saved setting, and
/// the setting again before every proxy start.
/// @param path the file (untrusted text from a settings file or the window).
/// @param windows the Windows rule (inside the user folder) instead of the POSIX owner and permission rules.
/// @param home the person's home folder. @param uid the app's user id (POSIX), None to skip the owner check.
/// @returns None when the file can be used; otherwise a plain-English sentence saying why not.
/// Security: refuses links (the file itself, and on POSIX any folder on the way), files of other users, files
/// others can write to, any folder up to / that belongs to another user or that others can write to (unless it is
/// sticky), files outside the person's own folder on Windows, and anything that is not a SQLite database. The
/// header is read from the file that passed the checks, so a swap between check and read is noticed (CWE-73,
/// CWE-59, CWE-732, CWE-367).
pub fn engine_state_problem(
    path: &str,
    windows: bool,
    home: &str,
    uid: Option<u32>,
) -> Option<String> {
    match check_engine_state_path(Some(&Value::String(path.to_string()))) {
        Ok(Some(_)) => {}
        _ => return Some(NOT_A_STATE_PATH.into()),
    }
    // SECURITY: the shape check accepts both `/...` and `C:\...` on every system (settings files move between
    // them). On POSIX a drive-letter path is relative to the current folder, so the file checked here and the file
    // the proxy opens could differ; only `/...` is absolute there (CWE-73).
    // On Windows the matching rule: only a drive-letter path (C:\... or C:/...) is a full local path; a path that
    // starts with \\ or / is a network share, a device path or relative to the current drive, so the file checked
    // here and the file the proxy opens could differ (CWE-73).
    if !windows && !path.starts_with('/') {
        return Some(NOT_A_STATE_PATH.into());
    }
    if windows && !is_windows_drive_path(path) {
        return Some(NOT_A_DRIVE_PATH.into());
    }
    let file = Path::new(path);
    // SECURITY: lstat, so a symbolic link is seen as a link and never followed to another file (CWE-59).
    let meta = match fs::symlink_metadata(file) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Some("The file was not found.".into())
        }
        Err(_) => return Some("The file could not be read.".into()),
    };
    if meta.file_type().is_symlink() {
        return Some("The file is a symbolic link. Choose the file it points to instead.".into());
    }
    if !meta.is_file() {
        return Some("That is not a file.".into());
    }
    if windows {
        // SECURITY: Windows permissions are lists this check cannot judge; the person's own user folder is private
        // by default, so the file must lie inside it, after resolving junctions and links above it.
        let (Ok(real), Ok(home)) = (fs::canonicalize(file), fs::canonicalize(home)) else {
            return Some("The file could not be read.".into());
        };
        let real = windows_key(strip_verbatim(&real.to_string_lossy()));
        let home = windows_key(strip_verbatim(&home.to_string_lossy()));
        // SECURITY: the path must already be the file's real path. A junction, a symbolic link or a substituted
        // drive on the way could be re-pointed by whoever controls it between this check and the proxy's own open,
        // so it is refused rather than resolved (CWE-59, CWE-367), like the POSIX rule.
        if real != windows_key(path) {
            return Some(WINDOWS_LINK_ON_THE_WAY.into());
        }
        if !real.starts_with(&format!("{home}\\")) {
            return Some(
                "The file is outside your user folder. Move it into your user folder first.".into(),
            );
        }
    } else if let Some(problem) = posix_owner_problem(file, &meta, uid) {
        return Some(problem);
    }
    // SECURITY: no link is followed when the file is opened (CWE-59), and it must be the file checked above.
    let Ok(mut handle) = open_no_follow(file) else {
        return Some("The file could not be opened.".into());
    };
    let Ok(now) = handle.metadata() else {
        return Some("The file could not be read.".into());
    };
    if !now.is_file() || !same_file(&meta, &now) {
        return Some("The file changed while it was being checked. Try again.".into());
    }
    let mut head = [0u8; 16];
    match read_full(&mut handle, &mut head) {
        Ok(n) if n == head.len() && &head == SQLITE_HEADER => None,
        Ok(_) => Some("The file is not a SQLite database.".into()),
        Err(_) => Some("The file could not be read.".into()),
    }
}

/// Reads until `buf` is full or the file ends; returns how many bytes were read.
fn read_full(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// The reason given when a link on the way to the engine state file is found (POSIX).
#[cfg(unix)]
const LINK_ON_THE_WAY: &str =
    "The path goes through a symbolic link. Use the file's real path, without links.";

/// The POSIX owner and permission rules for an engine state file and every folder above it.
#[cfg(unix)]
fn posix_owner_problem(file: &Path, meta: &Metadata, uid: Option<u32>) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    // SECURITY: another user who owns the file, or can write to it or replace it in its folder, could change
    // what the proxy remembers and which tools it offers (CWE-732, NIST AC-3).
    if uid.is_some_and(|u| meta.uid() != u) {
        return Some("The file belongs to another user.".into());
    }
    if meta.mode() & 0o022 != 0 {
        return Some(
            "Other users can change the file. Remove their write access first (chmod go-w).".into(),
        );
    }
    posix_folder_problem(file, uid)
}

/// The POSIX folder rules for an engine state file: the path is the file's real path, and every folder from the
/// file's own up to / belongs to the person (or root) and cannot be changed by other users unless it is sticky.
/// Port of `posixFolderProblem` in claude-electron `src/main/setup.ts`, with the same messages.
/// @param file the file's absolute path (already checked: a regular file of the person's, not a link).
/// @param uid the app's user id, or None to skip the owner checks.
/// @returns None when every folder passes; otherwise a plain-English sentence naming the folder at fault.
/// SECURITY: a folder that another user can write to (and that is not sticky) lets that user rename the folders
/// below it and put a file of their own where the proxy will look, between this check and the proxy's own open; a
/// link on the way could be pointed elsewhere the same way. So every folder is checked, on the real path, as
/// OpenSSH's StrictModes does for authorized_keys (CWE-367, CWE-59, CWE-732; NIST AC-3).
#[cfg(unix)]
fn posix_folder_problem(file: &Path, uid: Option<u32>) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let Ok(real) = fs::canonicalize(file) else {
        return Some("The file could not be read.".into());
    };
    // SECURITY: the proxy opens the path as written, so it must not pass through a link that someone could point
    // elsewhere later; "//" and "/./" are not links, so the comparison is made on the normalized path (CWE-59).
    let normalized: PathBuf = file.components().collect();
    if real != normalized {
        return Some(LINK_ON_THE_WAY.into());
    }
    let mut first = true;
    let mut next = real.parent();
    while let Some(dir) = next {
        let Ok(st) = fs::symlink_metadata(dir) else {
            return Some("The file's folder could not be read.".into());
        };
        // On the real path every folder is a folder; anything else means it changed since canonicalize.
        if st.file_type().is_symlink() || !st.is_dir() {
            return Some("The file changed while it was being checked. Try again.".into());
        }
        if uid.is_some_and(|u| st.uid() != u && st.uid() != 0) {
            return Some(if first {
                "The file's folder belongs to another user.".into()
            } else {
                format!(
                    "The folder {} above the file belongs to another user.",
                    dir.display()
                )
            });
        }
        let sticky = st.mode() & 0o1000 != 0;
        if st.mode() & 0o022 != 0 && !sticky {
            return Some(if first {
                "Other users can change the file's folder. Remove their write access first (chmod go-w)."
                    .into()
            } else {
                format!(
                    "Other users can change the folder {} above the file. Remove their write access first (chmod go-w).",
                    dir.display()
                )
            });
        }
        first = false;
        next = dir.parent();
    }
    None
}

/// On a system that is neither POSIX nor Windows there are no permission bits to check.
#[cfg(not(unix))]
fn posix_owner_problem(_file: &Path, _meta: &Metadata, _uid: Option<u32>) -> Option<String> {
    None
}

/// Reads one settings file to import, with messages the wizard can show.
/// @param path a fixed path built by the app (never from the window). @param max_bytes the cap for this file.
/// @param name how the message names the file ("NEXUS Studio's settings").
fn read_settings_file(path: &str, max_bytes: usize, name: &str) -> Result<String, Value> {
    let fail = |error: String, code: ErrorCode| json!({ "ok": false, "error": error, "code": code.as_str() });
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(fail(
                format!("{name} were not found."),
                ErrorCode::Unavailable,
            ))
        }
        Err(_) => {
            return Err(fail(
                format!("{name} could not be read."),
                ErrorCode::Unavailable,
            ))
        }
    };
    // SECURITY: a link is not followed (CWE-59); the size is checked before reading (CWE-400).
    if meta.file_type().is_symlink() {
        return Err(fail(
            format!("{name} file is a symbolic link, so it was not read."),
            ErrorCode::NotAllowed,
        ));
    }
    if !meta.is_file() {
        return Err(fail(
            format!("{name} file is not a regular file."),
            ErrorCode::BadRequest,
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(fail(
            format!(
                "{name} file is larger than {} KiB.",
                (max_bytes as f64 / 1024.0).round() as u64
            ),
            ErrorCode::TooLarge,
        ));
    }
    // read_text_capped opens without following links and checks the size again on the opened file (CWE-367).
    match read_text_capped(Path::new(path), max_bytes) {
        Ok(Some(text)) => Ok(text),
        Ok(None) => Err(fail(
            format!("{name} were not found."),
            ErrorCode::Unavailable,
        )),
        Err(_) => Err(fail(
            format!("{name} could not be read."),
            ErrorCode::Unavailable,
        )),
    }
}

fn preview(source: &str, path: &str, imported: Imported) -> Value {
    json!({
        "ok": true,
        "source": source,
        "path": path,
        "config": imported.config.to_value(),
        "items": imported.items.iter().map(|i| i.to_value()).collect::<Vec<_>>(),
        "engineState": imported.engine_state,
    })
}

/// Shows what importing Studio's or the other variant's settings would change (bridge `setup.importPreview`).
/// Nothing is saved here: the wizard's last step saves through `config.set` and its confirmation.
/// @param env facts about this computer (the two file paths come from here, never from the window).
/// @param source "studio" or "other" (untrusted). @param base the settings the import is applied to.
pub fn import_preview(env: &SetupEnv, source: Option<&Value>, base: &DesktopConfig) -> Value {
    match source.and_then(Value::as_str) {
        Some("studio") => {
            let text = match read_settings_file(
                &env.studio_settings,
                MAX_STUDIO_SETTINGS_BYTES,
                "NEXUS Studio's settings",
            ) {
                Ok(t) => t,
                Err(v) => return v,
            };
            let raw: Map<String, Value> = match parse_studio_json(&text) {
                Ok(raw) => raw,
                Err(e) => return bad_request(&e),
            };
            // The two paths in the file are checked on disk before the mapping decides what to offer.
            let paths = studio_paths(&raw, env.windows);
            let facts = StudioFacts {
                models_dir_is_folder: paths.models_dir.as_deref().is_some_and(is_folder),
                db_path_problem: paths
                    .db_path
                    .as_deref()
                    .and_then(|p| engine_state_problem(p, env.windows, &env.home, env.uid)),
            };
            match map_studio_settings(&raw, base, &facts, env.windows) {
                Ok(imported) => preview("studio", &env.studio_settings, imported),
                Err(e) => bad_request(&e),
            }
        }
        Some("other") => {
            let text = match read_settings_file(
                &env.other_path,
                MAX_CONFIG_BYTES,
                "The other app's settings",
            ) {
                Ok(t) => t,
                Err(v) => return v,
            };
            // The other app's engine state file gets the same disk checks before it is carried over.
            let problem = parse_config_json(&text)
                .ok()
                .and_then(|c| c.engine_state_path)
                .and_then(|p| engine_state_problem(&p, env.windows, &env.home, env.uid));
            match map_other_variant(&text, base, problem.as_deref()) {
                Ok(imported) => preview("other", &env.other_path, imported),
                Err(e) => bad_request(&e),
            }
        }
        _ => bad_request("Choose NEXUS Studio or the other NEXUS Desktop app to import from."),
    }
}

/// Asks Ollama on its loopback port for its version and models (bridge `setup.ollama`).
/// @param port Ollama's port from the validated settings. @param http the loopback HTTP client.
/// @returns `{running, version, port, models, error}`; `error` says in plain English what to do when Ollama is
///          missing or answers oddly.
/// Security: 127.0.0.1 only (crate::http), 3 s and 5 s limits, 64 KiB and 2 MiB reply caps; both answers go
/// through the shared bounded parsers (CWE-918, CWE-400, CWE-20).
pub async fn ollama_info(port: u16, http: &dyn HttpPort) -> Value {
    let info = |running: bool,
                version: Option<String>,
                models: Vec<Value>,
                error: Option<String>| {
        json!({ "running": running, "version": version, "port": port, "models": models, "error": error })
    };
    let mut req = HttpRequest::new(port, "GET", "/api/version", None);
    req.timeout = OLLAMA_VERSION_TIMEOUT;
    req.max_bytes = MAX_OLLAMA_VERSION_BYTES;
    let reply = match http.request(req).await {
        Ok(reply) => reply,
        Err(e) => {
            let error = if e.code == ErrorCode::Timeout {
                format!("Something on port {port} did not answer in time. Check the Ollama port in Settings › Services.")
            } else {
                format!("Ollama is not running on port {port}. Install it from ollama.com or start it, then check again.")
            };
            return info(false, None, Vec::new(), Some(error));
        }
    };
    let version = if (200..300).contains(&reply.status) {
        reply_data(&reply)
            .ok()
            .and_then(|body| parse_ollama_version(&body))
    } else {
        None
    };
    let Some(version) = version else {
        return info(
            false,
            None,
            Vec::new(),
            Some(format!("Something answers on port {port}, but not as Ollama. Check the Ollama port in Settings › Services.")),
        );
    };
    let mut req = HttpRequest::new(port, "GET", "/api/tags", None);
    req.timeout = OLLAMA_TAGS_TIMEOUT;
    req.max_bytes = MAX_OLLAMA_TAGS_BYTES;
    let models = match http.request(req).await {
        Ok(tags) if (200..300).contains(&tags.status) => reply_data(&tags).ok(),
        _ => None,
    };
    match models {
        Some(body) => info(
            true,
            Some(version),
            parse_ollama_tags(&body)
                .iter()
                .map(|m| m.to_value())
                .collect(),
            None,
        ),
        None => info(
            true,
            Some(version),
            Vec::new(),
            Some("Ollama is running, but its list of models could not be read.".into()),
        ),
    }
}

/// Where NEXUS Studio and the Electron variant keep their settings.
/// @param platform Node.js's platform name ("linux", "darwin", "win32"; crate::app::node_platform).
/// @param home the person's home folder. @param env reads an environment variable (XDG_CONFIG_HOME, APPDATA).
/// @param other_bundle_id the Electron variant's bundle id (its data folder name).
/// @returns (Studio's file, the Electron variant's file). Studio: `<home>/.nexus-studio/studio-settings.json`
///          (deprecated/nexus-desktop/src/server.ts resolveDesktopConfig). Electron: its `appData` folder, which is
///          `$XDG_CONFIG_HOME` (when absolute) or `~/.config` on Linux, `~/Library/Application Support` on macOS
///          and `%APPDATA%` on Windows, plus `<bundle id>/claude-desktop.json`.
/// Security: only fixed names are joined to folders from the environment; a relative XDG_CONFIG_HOME or APPDATA
/// is ignored (CWE-427, CWE-73).
pub fn import_paths(
    platform: &str,
    home: &str,
    env: impl Fn(&str) -> Option<String>,
    other_bundle_id: &str,
) -> (String, String) {
    let windows = platform == "win32";
    let join = |base: &str, parts: &[&str]| -> String {
        let sep = if windows { "\\" } else { "/" };
        let mut out = base.trim_end_matches(['/', '\\']).to_string();
        if out.is_empty() && !windows {
            out.push('/');
        }
        for part in parts {
            if !out.ends_with(sep) {
                out.push_str(sep);
            }
            out.push_str(part);
        }
        out
    };
    let studio = join(home, &[".nexus-studio", "studio-settings.json"]);
    let absolute = |p: &str| {
        if windows {
            let b = p.as_bytes();
            b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b[2] == b'\\' || b[2] == b'/')
        } else {
            p.starts_with('/')
        }
    };
    let app_data = if windows {
        env("APPDATA")
            .filter(|p| absolute(p))
            .unwrap_or_else(|| join(home, &["AppData", "Roaming"]))
    } else if platform == "darwin" {
        join(home, &["Library", "Application Support"])
    } else {
        env("XDG_CONFIG_HOME")
            .filter(|p| absolute(p))
            .unwrap_or_else(|| join(home, &[".config"]))
    };
    (
        studio,
        join(&app_data, &[other_bundle_id, "claude-desktop.json"]),
    )
}

/// The Rust preview's settings file: Tauri's app data folder (`$XDG_DATA_HOME` when absolute or `~/.local/share` on
/// Linux, `~/Library/Application Support` on macOS, `%APPDATA%` on Windows) plus `<bundle id>/claude-desktop.json`.
/// Security: as [`import_paths`], only fixed names are joined to an absolute folder from the environment (CWE-427).
pub fn rust_preview_path(
    platform: &str,
    home: &str,
    env: impl Fn(&str) -> Option<String>,
    bundle_id: &str,
) -> String {
    if platform == "linux" {
        let base = env("XDG_DATA_HOME")
            .filter(|p| p.starts_with('/'))
            .unwrap_or_else(|| format!("{}/.local/share", home.trim_end_matches('/')));
        return format!(
            "{}/{bundle_id}/claude-desktop.json",
            base.trim_end_matches('/')
        );
    }
    // macOS and Windows: the same folder the Electron variant uses for its appData.
    import_paths(platform, home, env, bundle_id).1
}

/// Which earlier app the first-run wizard offers to import from: the Rust preview when its settings file exists
/// (it shares this core, so its settings carry over unchanged), else the Electron variant.
/// @returns (settings path, name shown in the wizard).
pub fn previous_app(
    rust_preview: (String, &str),
    electron: (String, &str),
    exists: impl Fn(&str) -> bool,
) -> (String, String) {
    if exists(&rust_preview.0) {
        (rust_preview.0, rust_preview.1.to_string())
    } else {
        (electron.0, electron.1.to_string())
    }
}

/// PRC-77: walks up to 8 ancestors from `exe_path` to detect if the app runs inside
/// the same `nexus-engine` checkout (regular workspace `Cargo.toml` plus both
/// `crates/nexus-proxy/Cargo.toml` and `crates/nexus-runtime/Cargo.toml`).
///
/// Security: never executes any program from the discovered folder, refuses symlinked
/// ancestors (`CWE-59`), and validates the path via `check_folder` (rejects UNC, `..`,
/// and hidden/control characters; `CWE-22`, `CWE-427`, `CWE-451`).
pub fn detect_same_repo_checkout(exe_path: &Path, windows: bool) -> Option<String> {
    let mut cur = exe_path.parent();
    for _ in 0..8 {
        let dir = cur?;
        let raw = dir.to_string_lossy();
        let cleaned = if windows {
            strip_verbatim(&raw)
        } else {
            raw.as_ref()
        };
        if let Ok(valid) = check_folder(cleaned, windows) {
            let root = Path::new(&valid);
            let is_symlink = fs::symlink_metadata(root).is_ok_and(|m| m.file_type().is_symlink());
            if !is_symlink
                && is_regular_file(&root.join("Cargo.toml").to_string_lossy())
                && is_regular_file(
                    &root
                        .join("crates")
                        .join("nexus-proxy")
                        .join("Cargo.toml")
                        .to_string_lossy(),
                )
                && is_regular_file(
                    &root
                        .join("crates")
                        .join("nexus-runtime")
                        .join("Cargo.toml")
                        .to_string_lossy(),
                )
            {
                return Some(valid);
            }
        }
        cur = dir.parent();
    }
    None
}

/// A [`SetupEnv`] for this computer (used by crate::app).
/// @param home the person's home folder. @param bundled_dir the release build's `bin` folder, if any.
pub fn this_computer(home: &Path, bundled_dir: Option<PathBuf>) -> SetupEnv {
    let home_text = home.to_string_lossy().into_owned();
    let platform = crate::app::node_platform();
    let (studio_settings, electron_path) = import_paths(
        platform,
        &home_text,
        |k| std::env::var(k).ok(),
        crate::paths::OTHER_BUNDLE_ID,
    );
    let rust_path = rust_preview_path(
        platform,
        &home_text,
        |k| std::env::var(k).ok(),
        crate::paths::RUST_PREVIEW_BUNDLE_ID,
    );
    // SECURITY: only "is there a regular file" is asked here; the import itself reads and checks the file later,
    // after the person chose it (CWE-59 checks live in the import path).
    let (other_path, other_app) = previous_app(
        (rust_path, crate::paths::RUST_PREVIEW_APP_NAME),
        (electron_path, crate::paths::OTHER_APP_NAME),
        |p| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file()),
    );
    let windows = cfg!(windows);
    let same_repo_checkout = std::env::current_exe()
        .ok()
        .and_then(|exe| detect_same_repo_checkout(&exe, windows));
    SetupEnv {
        windows,
        path_value: std::env::var("PATH").unwrap_or_default(),
        bundled_dir: bundled_dir.map(|d| d.to_string_lossy().into_owned()),
        same_repo_checkout,
        home: home_text,
        studio_settings,
        other_path,
        other_app,
        uid: current_uid(),
        app_file: std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().into_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::default_config;
    use crate::errors::BridgeError;
    use crate::fsutil::test_dir;
    use crate::http::HttpReply;
    use std::sync::Mutex;

    /// A private temporary folder, removed when the test ends.
    struct Tmp(PathBuf);
    impl Tmp {
        fn new(tag: &str) -> Self {
            Tmp(test_dir(tag))
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_rust_preview_is_found_in_taurus_data_folder_and_preferred_when_present() {
        let none = |_: &str| None;
        assert_eq!(
            rust_preview_path("linux", "/home/me", none, "dev.nexusengine.claude-rust"),
            "/home/me/.local/share/dev.nexusengine.claude-rust/claude-desktop.json"
        );
        let xdg = |k: &str| (k == "XDG_DATA_HOME").then(|| "/data/me".to_string());
        assert_eq!(
            rust_preview_path("linux", "/home/me", xdg, "dev.nexusengine.claude-rust"),
            "/data/me/dev.nexusengine.claude-rust/claude-desktop.json"
        );
        // A relative XDG_DATA_HOME is ignored (CWE-427).
        let relative = |k: &str| (k == "XDG_DATA_HOME").then(|| "data".to_string());
        assert_eq!(
            rust_preview_path("linux", "/home/me", relative, "dev.nexusengine.claude-rust"),
            "/home/me/.local/share/dev.nexusengine.claude-rust/claude-desktop.json"
        );
        assert_eq!(
            rust_preview_path("darwin", "/Users/me", none, "x.y"),
            "/Users/me/Library/Application Support/x.y/claude-desktop.json"
        );
        let rust = ("/r/claude-desktop.json".to_string(), "Rust");
        let electron = ("/e/claude-desktop.json".to_string(), "Electron");
        assert_eq!(
            previous_app(rust.clone(), electron.clone(), |p| p.starts_with("/r/")),
            ("/r/claude-desktop.json".to_string(), "Rust".to_string())
        );
        assert_eq!(
            previous_app(rust, electron, |_| false),
            ("/e/claude-desktop.json".to_string(), "Electron".to_string())
        );
    }

    /// A file that starts like a SQLite 3 database (the 16-byte header, then padding).
    fn sqlite_bytes() -> Vec<u8> {
        let mut b = SQLITE_HEADER.to_vec();
        b.extend_from_slice(&[0u8; 84]);
        b
    }

    fn env_for(dir: &Path) -> SetupEnv {
        let d = dir.to_string_lossy().into_owned();
        SetupEnv {
            windows: false,
            path_value: String::new(),
            bundled_dir: None,
            same_repo_checkout: None,
            home: d.clone(),
            studio_settings: format!("{d}/studio/studio-settings.json"),
            other_path: format!("{d}/other/claude-desktop.json"),
            other_app: "NEXUS Desktop (Electron version)".into(),
            uid: current_uid(),
            app_file: None,
        }
    }

    #[cfg(unix)]
    fn chmod(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(unix)]
    fn program(path: &Path) {
        fs::write(path, "#!/bin/sh\necho nexus\n").unwrap();
        chmod(path, 0o755);
    }

    /// A private folder (0700) with a SQLite file (0600) in it (modes on Unix only).
    fn state_file(dir: &Path) -> String {
        let folder = dir.join("state");
        fs::create_dir_all(&folder).unwrap();
        #[cfg(unix)]
        chmod(&folder, 0o700);
        let path = folder.join("nexus_state.db");
        fs::write(&path, sqlite_bytes()).unwrap();
        #[cfg(unix)]
        chmod(&path, 0o600);
        path.to_string_lossy().into_owned()
    }

    /// Unix only: the search list uses `:` and programs are known by their execute permission. No Windows test covers
    /// this yet.
    #[cfg(unix)]
    #[test]
    fn programs_are_found_only_where_the_wizard_looks() {
        let tmp = Tmp::new("setup-find");
        let dir = tmp.path();
        for d in ["bundled", "checkout/target/release", "bin", "rel"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        program(&dir.join("bundled/nexus-runtime"));
        program(&dir.join("checkout/target/release/nexus-proxy"));
        program(&dir.join("checkout/target/release/nexus-runtime"));
        program(&dir.join("bin/nexus-proxy"));
        fs::write(dir.join("bin/nexus-runtime"), "not executable").unwrap();
        let d = dir.to_string_lossy().into_owned();
        let mut env = env_for(dir);
        env.bundled_dir = Some(format!("{d}/bundled"));
        env.path_value = format!("rel:.::{d}/bin:{d}/bin");
        fs::create_dir_all(dir.join("studio")).unwrap();
        fs::write(&env.studio_settings, "{}").unwrap();
        let r = find_setup(&env, Some(&json!(format!("  {d}/checkout/ "))));
        let found: Vec<(String, String, String)> = r["programs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                (
                    p["service"].as_str().unwrap().to_string(),
                    p["source"].as_str().unwrap().to_string(),
                    p["path"].as_str().unwrap()[d.len()..].to_string(),
                )
            })
            .collect();
        let expect = [
            ("proxy", "checkout", "/checkout/target/release/nexus-proxy"),
            ("proxy", "path", "/bin/nexus-proxy"),
            ("runtime", "bundled", "/bundled/nexus-runtime"),
            (
                "runtime",
                "checkout",
                "/checkout/target/release/nexus-runtime",
            ),
        ]
        .map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string()));
        assert_eq!(
            found, expect,
            "a file without the execute bit is not a program"
        );
        assert_eq!(
            r["skippedPathEntries"], 4,
            "rel, ., the empty entry and the duplicate"
        );
        assert_eq!(
            r["checkout"],
            json!({ "path": format!("{d}/checkout"), "exists": true })
        );
        assert_eq!(
            r["imports"],
            json!({ "studio": env.studio_settings, "other": null })
        );
        // A missing checkout is reported; a bad one is refused.
        let missing = find_setup(&env, Some(&json!(format!("{d}/nope"))));
        assert_eq!(missing["checkout"]["exists"], false);
        assert_eq!(find_setup(&env, None)["checkout"], Value::Null);
        assert_eq!(find_setup(&env, Some(&json!("")))["checkout"], Value::Null);
        for bad in [json!("relative/path"), json!("/a/../b"), json!(42)] {
            let r = find_setup(&env, Some(&bad));
            assert_eq!(r["ok"], false, "{bad}");
            assert_eq!(r["code"], "E_BAD_REQUEST");
        }
    }

    /// PRC-77: the checkout that the app was built in is offered, never searched by itself.
    #[cfg(unix)]
    #[test]
    fn the_checkout_of_a_self_built_app_is_only_suggested() {
        let tmp = Tmp::new("setup-suggest");
        let dir = tmp.path();
        let d = dir.to_string_lossy().into_owned();
        for f in [
            "Cargo.toml",
            "crates/nexus-proxy/Cargo.toml",
            "crates/nexus-runtime/Cargo.toml",
        ] {
            fs::create_dir_all(dir.join(f).parent().unwrap()).unwrap();
            fs::write(dir.join(f), "").unwrap();
        }
        fs::create_dir_all(dir.join("target/release")).unwrap();
        let mut env = env_for(dir);
        env.app_file = Some(format!("{d}/claude-rust/target/release/claude-rust"));
        assert_eq!(
            find_setup(&env, None)["suggestedCheckout"],
            Value::Null,
            "nothing is built there yet"
        );
        program(&dir.join("target/release/nexus-proxy"));
        let r = find_setup(&env, None);
        assert_eq!(r["suggestedCheckout"], json!(d));
        assert_eq!(
            r["programs"],
            json!([]),
            "SECURITY: the folder is not searched before the person says so"
        );
        // Said yes: now it is searched, and not offered again.
        let r = find_setup(&env, Some(&json!(d)));
        assert_eq!(r["programs"].as_array().unwrap().len(), 1);
        assert_eq!(r["suggestedCheckout"], Value::Null);
        // An app from a release has its own copies.
        env.bundled_dir = Some(format!("{d}/bin"));
        assert_eq!(find_setup(&env, None)["suggestedCheckout"], Value::Null);
        env.bundled_dir = None;
        // A folder that only looks a little like the project is not offered.
        fs::remove_file(dir.join("crates/nexus-runtime/Cargo.toml")).unwrap();
        assert_eq!(find_setup(&env, None)["suggestedCheckout"], Value::Null);
    }

    /// Unix only: owner and mode checks. The Windows rule is tested in
    /// `on_windows_the_file_must_lie_inside_the_user_folder_without_junctions`.
    #[cfg(unix)]
    #[test]
    fn engine_state_must_be_the_persons_own_sqlite_file() {
        let tmp = Tmp::new("setup-engine");
        let dir = tmp.path();
        let env = env_for(dir);
        let check = |p: &str| engine_state_problem(p, false, &env.home, env.uid);
        let good = state_file(dir);
        assert_eq!(check(&good), None);
        chmod(Path::new(&good), 0o644);
        assert_eq!(
            check(&good),
            None,
            "readable by others is fine; writable is not"
        );
        chmod(Path::new(&good), 0o664);
        assert_eq!(
            check(&good).as_deref(),
            Some("Other users can change the file. Remove their write access first (chmod go-w).")
        );
        chmod(Path::new(&good), 0o600);
        chmod(&dir.join("state"), 0o777);
        assert_eq!(
            check(&good).as_deref(),
            Some("Other users can change the file's folder. Remove their write access first (chmod go-w).")
        );
        chmod(&dir.join("state"), 0o1777);
        assert_eq!(
            check(&good),
            None,
            "a sticky folder keeps others from replacing the file"
        );
        chmod(&dir.join("state"), 0o700);
        let other_user = env.uid.map(|u| u + 1);
        assert_eq!(
            engine_state_problem(&good, false, &env.home, other_user).as_deref(),
            Some("The file belongs to another user.")
        );
        let link = dir.join("state/link.db");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        assert_eq!(
            check(&link.to_string_lossy()).as_deref(),
            Some("The file is a symbolic link. Choose the file it points to instead.")
        );
        let text = dir.join("state/notes.db");
        fs::write(&text, "these are not the droids").unwrap();
        chmod(&text, 0o600);
        assert_eq!(
            check(&text.to_string_lossy()).as_deref(),
            Some("The file is not a SQLite database.")
        );
        let empty = dir.join("state/empty.sqlite");
        fs::write(&empty, "").unwrap();
        chmod(&empty, 0o600);
        assert_eq!(
            check(&empty.to_string_lossy()).as_deref(),
            Some("The file is not a SQLite database.")
        );
        fs::create_dir(dir.join("state/folder.db")).unwrap();
        assert_eq!(
            check(&dir.join("state/folder.db").to_string_lossy()).as_deref(),
            Some("That is not a file.")
        );
        assert_eq!(
            check(&dir.join("state/missing.db").to_string_lossy()).as_deref(),
            Some("The file was not found.")
        );
        // A drive-letter path is relative on POSIX, so it is refused there even though its shape is accepted.
        for bad in [
            "relative.db",
            "/a/../b.db",
            &format!("{good}.txt"),
            "",
            "C:\\state\\nexus_state.db",
            "C:/state/nexus_state.db",
        ] {
            assert_eq!(check(bad).as_deref(), Some(NOT_A_STATE_PATH), "{bad}");
        }
    }

    /// Unix only: owner and mode checks. The Windows rule is tested in
    /// `on_windows_the_file_must_lie_inside_the_user_folder_without_junctions`.
    #[cfg(unix)]
    #[test]
    fn every_folder_above_the_engine_state_is_checked_and_links_on_the_way_are_refused() {
        let tmp = Tmp::new("setup-engine-folders");
        let dir = tmp.path();
        let env = env_for(dir);
        let check = |p: &str| engine_state_problem(p, false, &env.home, env.uid);
        // <dir>/shared/state/nexus_state.db: the file and its own folder are private; the folder above is changed.
        let shared = dir.join("shared");
        fs::create_dir(&shared).unwrap();
        chmod(&shared, 0o700);
        let good = state_file(&shared);
        assert_eq!(check(&good), None);
        let above = format!(
            "Other users can change the folder {} above the file. Remove their write access first (chmod go-w).",
            shared.display()
        );
        chmod(&shared, 0o777);
        assert_eq!(
            check(&good).as_deref(),
            Some(above.as_str()),
            "someone else could rename state/ and put their own file there"
        );
        chmod(&shared, 0o770);
        assert_eq!(
            check(&good).as_deref(),
            Some(above.as_str()),
            "group write counts too"
        );
        chmod(&shared, 0o1777);
        assert_eq!(
            check(&good),
            None,
            "a sticky folder keeps others from renaming what is in it"
        );
        chmod(&shared, 0o755);
        // A link on the way is refused even when it leads to the right file: it could be pointed elsewhere later.
        std::os::unix::fs::symlink(shared.join("state"), dir.join("alias")).unwrap();
        assert_eq!(
            check(&dir.join("alias/nexus_state.db").to_string_lossy()).as_deref(),
            Some(LINK_ON_THE_WAY)
        );
        // "//" and "/./" are not links.
        assert_eq!(check(&good.replace("/state/", "//state/")), None);
        assert_eq!(check(&good.replace("/state/", "/./state/")), None);
    }

    #[test]
    fn on_windows_only_a_full_drive_letter_path_is_checked() {
        // Path based: refused before the disk is touched, so this runs on every system.
        let home = r"C:\Users\person";
        assert_eq!(
            engine_state_problem("/state/nexus_state.db", true, home, None).as_deref(),
            Some(NOT_A_DRIVE_PATH),
            "a path from the current drive's root"
        );
        for bad in [
            r"\state\nexus_state.db",
            r"\\server\share\nexus_state.db",
            r"\\?\C:\state\nexus_state.db",
            "//server/share/nexus_state.db",
        ] {
            let problem = engine_state_problem(bad, true, home, None);
            assert!(
                problem.as_deref() == Some(NOT_A_DRIVE_PATH)
                    || problem.as_deref() == Some(NOT_A_STATE_PATH),
                "{bad}: {problem:?}"
            );
        }
        assert_eq!(strip_verbatim(r"\\?\C:\a"), r"C:\a");
        assert_eq!(
            strip_verbatim(r"\\?\UNC\server\share"),
            r"\\?\UNC\server\share"
        );
    }

    #[cfg(windows)]
    #[test]
    fn on_windows_the_file_must_lie_inside_the_user_folder_without_junctions() {
        let tmp = Tmp::new("setup-windows-home");
        let outside = Tmp::new("setup-windows-outside");
        let good = state_file(tmp.path());
        let far = state_file(outside.path());
        let home = tmp.path().to_string_lossy().into_owned();
        assert_eq!(engine_state_problem(&good, true, &home, None), None);
        assert_eq!(
            engine_state_problem(&good.replace('\\', "/"), true, &home, None),
            None,
            "forward slashes are the same path"
        );
        assert_eq!(
            engine_state_problem(&far, true, &home, None).as_deref(),
            Some("The file is outside your user folder. Move it into your user folder first.")
        );
        // A junction inside the person's folder is refused wherever it leads (junctions need no extra rights).
        for (name, target) in [
            ("inside", tmp.path().join("state")),
            ("linked", outside.path().join("state")),
        ] {
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(tmp.path().join(name))
                .arg(&target)
                .output()
                .expect("mklink");
            assert!(status.status.success(), "mklink /J {name}");
            let through = tmp.path().join(name).join("nexus_state.db");
            assert_eq!(
                engine_state_problem(&through.to_string_lossy(), true, &home, None).as_deref(),
                Some(WINDOWS_LINK_ON_THE_WAY),
                "{name}"
            );
        }
    }

    /// Unix only: the disk checks are owner and mode checks. No Windows test covers the import yet.
    #[cfg(unix)]
    #[test]
    fn studio_import_offers_engine_state_only_after_the_disk_checks() {
        let tmp = Tmp::new("setup-studio");
        let dir = tmp.path();
        let env = env_for(dir);
        fs::create_dir_all(dir.join("studio")).unwrap();
        fs::create_dir_all(dir.join("models")).unwrap();
        let db = state_file(dir);
        let models = dir.join("models").to_string_lossy().into_owned();
        let studio = json!({ "proxyUrl": "http://127.0.0.1:12435", "modelsDir": models, "dbPath": db, "allowWriteTools": true, "fsRoot": "/", "mockTools": true, "theme": "midnight", "tokenBudget": 4096 });
        fs::write(&env.studio_settings, studio.to_string()).unwrap();
        let r = import_preview(&env, Some(&json!("studio")), &default_config());
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["source"], "studio");
        assert_eq!(r["path"], json!(env.studio_settings));
        assert_eq!(r["engineState"], json!(db));
        assert_eq!(
            r["config"]["engineStatePath"],
            Value::Null,
            "offered, never set"
        );
        assert_eq!(r["config"]["services"]["proxy"]["port"], 12435);
        assert_eq!(r["config"]["modelRoots"][0], json!(models));
        let status = |r: &Value, key: &str| {
            r["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["key"] == key)
                .map(|i| i["status"].as_str().unwrap().to_string())
        };
        assert_eq!(status(&r, "dbPath").as_deref(), Some("offer"));
        for key in ["allowWriteTools", "fsRoot", "mockTools"] {
            assert_eq!(status(&r, key).as_deref(), Some("not-imported"), "{key}");
        }
        chmod(Path::new(&db), 0o666);
        let open = import_preview(&env, Some(&json!("studio")), &default_config());
        assert_eq!(open["engineState"], Value::Null);
        let item = open["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["key"] == "dbPath")
            .cloned();
        assert_eq!(
            item,
            Some(
                json!({ "key": "dbPath", "status": "skipped", "detail": "Other users can change the file. Remove their write access first (chmod go-w)." })
            )
        );
        // A linked settings file is not read (CWE-59).
        fs::remove_file(&env.studio_settings).unwrap();
        fs::write(dir.join("elsewhere.json"), "{}").unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere.json"), &env.studio_settings).unwrap();
        assert_eq!(find_setup(&env, None)["imports"]["studio"], Value::Null);
        assert_eq!(
            import_preview(&env, Some(&json!("studio")), &default_config()),
            json!({ "ok": false, "error": "NEXUS Studio's settings file is a symbolic link, so it was not read.", "code": "E_NOT_ALLOWED" })
        );
    }

    #[test]
    fn import_files_are_capped_and_sources_allow_listed() {
        let tmp = Tmp::new("setup-caps");
        let dir = tmp.path();
        let env = env_for(dir);
        let base = default_config();
        assert_eq!(
            import_preview(&env, Some(&json!("studio")), &base),
            json!({ "ok": false, "error": "NEXUS Studio's settings were not found.", "code": "E_UNAVAILABLE" })
        );
        assert_eq!(
            import_preview(&env, Some(&json!("other")), &base),
            json!({ "ok": false, "error": "The other app's settings were not found.", "code": "E_UNAVAILABLE" })
        );
        for bad in [
            json!("../etc/passwd"),
            json!({ "path": "/etc/passwd" }),
            Value::Null,
        ] {
            assert_eq!(
                import_preview(&env, Some(&bad), &base)["code"],
                "E_BAD_REQUEST"
            );
        }
        fs::create_dir_all(dir.join("studio")).unwrap();
        fs::write(&env.studio_settings, " ".repeat(128 * 1024 + 1)).unwrap();
        assert_eq!(
            import_preview(&env, Some(&json!("studio")), &base),
            json!({ "ok": false, "error": "NEXUS Studio's settings file is larger than 128 KiB.", "code": "E_TOO_LARGE" })
        );
        fs::write(&env.studio_settings, "[1, 2]").unwrap();
        assert_eq!(
            import_preview(&env, Some(&json!("studio")), &base),
            json!({ "ok": false, "error": "NEXUS Studio's settings file does not hold a JSON object.", "code": "E_BAD_REQUEST" })
        );
    }

    /// Unix only: the disk checks are owner and mode checks. No Windows test covers the import yet.
    #[cfg(unix)]
    #[test]
    fn the_other_variants_settings_come_over_with_their_engine_state_checked() {
        let tmp = Tmp::new("setup-other");
        let dir = tmp.path();
        let env = env_for(dir);
        fs::create_dir_all(dir.join("other")).unwrap();
        let db = state_file(dir);
        let mut theirs = default_config();
        theirs.engine_state_path = Some(db.clone());
        theirs.setup_done = true;
        theirs.chat.temperature = 0.2;
        fs::write(&env.other_path, theirs.to_value().to_string()).unwrap();
        let base = default_config();
        let r = import_preview(&env, Some(&json!("other")), &base);
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["config"]["engineStatePath"], json!(db));
        assert_eq!(
            r["config"]["setupDone"], false,
            "this app's own wizard state is kept"
        );
        assert_eq!(r["config"]["chat"]["temperature"], 0.2);
        chmod(Path::new(&db), 0o666);
        let refused = import_preview(&env, Some(&json!("other")), &base);
        assert_eq!(refused["config"]["engineStatePath"], Value::Null);
        assert_eq!(
            refused["items"][0],
            json!({ "key": "engineStatePath", "status": "skipped", "detail": "Other users can change the file. Remove their write access first (chmod go-w)." })
        );
    }

    struct FakeHttp {
        replies: Mutex<Vec<Result<HttpReply, BridgeError>>>,
        sent: Mutex<Vec<(u16, String, u64, usize)>>,
    }

    impl FakeHttp {
        fn new(replies: Vec<Result<HttpReply, BridgeError>>) -> Self {
            FakeHttp {
                replies: Mutex::new(replies.into_iter().rev().collect()),
                sent: Mutex::new(Vec::new()),
            }
        }
    }

    impl HttpPort for FakeHttp {
        fn request(&self, req: HttpRequest) -> BoxFuture<Result<HttpReply, BridgeError>> {
            self.sent.lock().unwrap().push((
                req.port,
                req.path.clone(),
                req.timeout.as_millis() as u64,
                req.max_bytes,
            ));
            let next = self.replies.lock().unwrap().pop().unwrap_or_else(|| {
                Err(BridgeError::new(ErrorCode::Unavailable, "Nothing answers."))
            });
            Box::pin(async move { next })
        }
    }

    fn reply(status: u16, text: &str) -> Result<HttpReply, BridgeError> {
        Ok(HttpReply {
            status,
            headers: Vec::new(),
            content_type: "application/json".into(),
            text: text.into(),
        })
    }

    #[tokio::test]
    async fn ollama_is_asked_on_loopback_with_limits() {
        let tags = r#"{"models":[{"name":"llama3.2:1b","size":1321098329},{"name":"bad name!","size":1},{"name":"qwen2.5:0.5b","size":-1}]}"#;
        let http = FakeHttp::new(vec![
            reply(200, r#"{"version":"0.13.0"}"#),
            reply(200, tags),
        ]);
        let r = ollama_info(21434, &http).await;
        assert_eq!(
            r,
            json!({ "running": true, "version": "0.13.0", "port": 21434, "models": [{ "name": "llama3.2:1b", "sizeBytes": 1321098329u64 }, { "name": "qwen2.5:0.5b", "sizeBytes": null }], "error": null })
        );
        assert_eq!(
            *http.sent.lock().unwrap(),
            vec![
                (21434, "/api/version".to_string(), 3000, 64 * 1024),
                (21434, "/api/tags".to_string(), 5000, 2 * 1024 * 1024)
            ]
        );
    }

    #[tokio::test]
    async fn ollama_problems_are_explained_in_plain_words() {
        let down = ollama_info(11434, &FakeHttp::new(vec![])).await;
        assert_eq!(
            down,
            json!({ "running": false, "version": null, "port": 11434, "models": [], "error": "Ollama is not running on port 11434. Install it from ollama.com or start it, then check again." })
        );
        let slow = ollama_info(
            11434,
            &FakeHttp::new(vec![Err(BridgeError::new(ErrorCode::Timeout, "x"))]),
        )
        .await;
        assert!(slow["error"]
            .as_str()
            .unwrap()
            .contains("did not answer in time"));
        for impostor in [
            reply(200, r#"{"version":"<script>"}"#),
            reply(404, ""),
            reply(200, "not json {"),
        ] {
            let r = ollama_info(11434, &FakeHttp::new(vec![impostor])).await;
            assert_eq!(r["running"], false);
            assert_eq!(r["error"], "Something answers on port 11434, but not as Ollama. Check the Ollama port in Settings › Services.");
        }
        let no_list = ollama_info(
            11434,
            &FakeHttp::new(vec![
                reply(200, r#"{"version":"0.13.0"}"#),
                reply(500, "{}"),
            ]),
        )
        .await;
        assert_eq!(
            no_list,
            json!({ "running": true, "version": "0.13.0", "port": 11434, "models": [], "error": "Ollama is running, but its list of models could not be read." })
        );
    }

    #[test]
    fn import_files_are_where_studio_and_the_electron_variant_keep_them() {
        let id = "dev.nexusengine.claude-electron";
        let none = |_: &str| None;
        assert_eq!(
            import_paths("linux", "/home/me", none, id),
            (
                "/home/me/.nexus-studio/studio-settings.json".to_string(),
                "/home/me/.config/dev.nexusengine.claude-electron/claude-desktop.json".to_string()
            )
        );
        let xdg = |k: &str| (k == "XDG_CONFIG_HOME").then(|| "/cfg/me".to_string());
        assert_eq!(
            import_paths("linux", "/home/me", xdg, id).1,
            "/cfg/me/dev.nexusengine.claude-electron/claude-desktop.json"
        );
        let relative = |k: &str| (k == "XDG_CONFIG_HOME").then(|| "relative/cfg".to_string());
        assert_eq!(
            import_paths("linux", "/home/me", relative, id).1,
            "/home/me/.config/dev.nexusengine.claude-electron/claude-desktop.json",
            "a relative XDG_CONFIG_HOME is ignored"
        );
        assert_eq!(
            import_paths("darwin", "/Users/me", none, id).1,
            "/Users/me/Library/Application Support/dev.nexusengine.claude-electron/claude-desktop.json"
        );
        let appdata =
            |k: &str| (k == "APPDATA").then(|| "C:\\Users\\me\\AppData\\Roaming".to_string());
        assert_eq!(
            import_paths("win32", "C:\\Users\\me", appdata, id),
            (
                "C:\\Users\\me\\.nexus-studio\\studio-settings.json".to_string(),
                "C:\\Users\\me\\AppData\\Roaming\\dev.nexusengine.claude-electron\\claude-desktop.json"
                    .to_string()
            )
        );
        let bad = |k: &str| (k == "APPDATA").then(|| "relative".to_string());
        assert_eq!(
            import_paths("win32", "C:\\Users\\me", bad, id).1,
            "C:\\Users\\me\\AppData\\Roaming\\dev.nexusengine.claude-electron\\claude-desktop.json"
        );
    }

    #[test]
    fn prc77_detects_same_repo_checkout_as_confirmation_required_suggestion() {
        let tmp = Tmp::new("setup-prc77");
        let repo = tmp.path().join("nexus-engine");
        let exe_dir = repo.join("claude-rust/target/release");
        let release_dir = repo.join("target/release");
        fs::create_dir_all(repo.join("crates/nexus-proxy")).unwrap();
        fs::create_dir_all(repo.join("crates/nexus-runtime")).unwrap();
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&release_dir).unwrap();
        fs::write(repo.join("Cargo.toml"), "[workspace]").unwrap();
        fs::write(repo.join("crates/nexus-proxy/Cargo.toml"), "[package]").unwrap();
        fs::write(repo.join("crates/nexus-runtime/Cargo.toml"), "[package]").unwrap();

        let windows = cfg!(windows);
        let exe_name = if windows {
            "nexus-desktop.exe"
        } else {
            "nexus-desktop"
        };
        let proxy_name = if windows {
            "nexus-proxy.exe"
        } else {
            "nexus-proxy"
        };
        let exe_path = exe_dir.join(exe_name);
        fs::write(&exe_path, b"stub").unwrap();
        let proxy_path = release_dir.join(proxy_name);
        fs::write(&proxy_path, b"#!/bin/sh\necho nexus-proxy 0.1.0\n").unwrap();
        #[cfg(unix)]
        chmod(&proxy_path, 0o755);

        let detected = detect_same_repo_checkout(&exe_path, windows).expect("repo detected");
        let repo_norm = check_folder(&repo.to_string_lossy(), windows).unwrap();
        assert_eq!(detected, repo_norm);

        // Unrelated directory is never suggested.
        let other = tmp.path().join("unrelated/bin/app");
        fs::create_dir_all(other.parent().unwrap()).unwrap();
        assert_eq!(detect_same_repo_checkout(&other, windows), None);

        let mut env = env_for(tmp.path());
        env.windows = windows;
        env.same_repo_checkout = Some(detected.clone());
        let found = find_setup(&env, None);
        assert_eq!(found["ok"], true);
        assert_eq!(found["suggestedCheckout"], true);
        assert_eq!(
            found["checkout"],
            json!({ "path": detected, "exists": true })
        );
        // Must be offered as `checkout` (requires native confirmation), never `bundled`.
        let progs = found["programs"].as_array().unwrap();
        assert!(progs
            .iter()
            .any(|p| p["service"] == "proxy" && p["source"] == "checkout"));
        assert!(!progs.iter().any(|p| p["source"] == "bundled"));

        // Explicit user checkout overrides suggestion.
        let custom = tmp.path().join("custom");
        fs::create_dir_all(&custom).unwrap();
        let custom_norm = check_folder(&custom.to_string_lossy(), windows).unwrap();
        let override_found = find_setup(&env, Some(&json!(custom_norm)));
        assert_eq!(override_found["suggestedCheckout"], false);
        assert_eq!(
            override_found["checkout"],
            json!({ "path": custom_norm, "exists": true })
        );
    }
}
