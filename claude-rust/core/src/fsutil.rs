//! File: claude-rust/core/src/fsutil.rs
//!
//! Purpose: small file helpers every store uses: owner-only folders, atomic writes (temporary file, flush,
//! rename), size-capped reads that do not follow symbolic links, and owner-only append handles. Port of
//! claude-electron `src/main/fsutil.ts`.
//! Inputs: paths built by the app itself from the data folder (never taken from the window), data to write.
//! Outputs: files on disk with owner-only permissions.
//! Security:
//!  - Folders are created 0700 and files 0600 on Linux and macOS, and an existing folder that is group or world
//!    readable is tightened, so other local users cannot read settings, the activity log or encrypted data
//!    (CWE-276, CWE-732, NIST AC-3). On Windows the per-user profile folder's ACL already limits access.
//!  - A data folder that is a symbolic link is refused (CWE-59).
//!  - Writes go to a uniquely named temporary file created with O_CREAT|O_EXCL (`create_new`), are flushed with
//!    fsync and renamed over the target, then the folder is synced, so a crash never leaves a half-written file
//!    and a planted file or link with the temporary name is refused (CWE-367 TOCTOU, CWE-59).
//!  - Reads open with O_NOFOLLOW (FILE_FLAG_OPEN_REPARSE_POINT on Windows), refuse anything that is not a
//!    regular file, and refuse files above a caller-given size before reading them (CWE-59, CWE-400).
//!
//! Dependencies: std::fs; libc for O_NOFOLLOW on Unix; crate::rng for temporary names.

use std::borrow::Cow;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;

use crate::rng::random_hex;

/// FILE_FLAG_OPEN_REPARSE_POINT: open a symbolic link or junction itself instead of its target (Windows).
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

fn other(message: String) -> io::Error {
    io::Error::other(message)
}

/// Creates `dir` (and its parents) with owner-only permissions and tightens an existing folder's mode on Unix.
/// @throws io::Error when the folder cannot be created or is a symbolic link.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    // SECURITY: a link could point the data folder anywhere, including a folder other users can read (CWE-59).
    if meta.file_type().is_symlink() {
        return Err(other(format!(
            "Refusing to use a symbolic link as a data folder: {}",
            dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(other(format!("Not a folder: {}", dir.display())));
    }
    #[cfg(unix)]
    if meta.permissions().mode() & 0o077 != 0 {
        // SECURITY: an existing folder created by an older tool may be group/world readable (CWE-276).
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Options for a new owner-only file that must not exist yet and must not be a link.
fn create_new_private() -> OpenOptions {
    let mut opts = OpenOptions::new();
    // SECURITY: `create_new` is O_CREAT|O_EXCL: it fails if anything, including a symbolic link, already exists
    // at the path, so a planted file cannot be written through (CWE-59, CWE-367).
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts
}

/// Writes `data` to `path` atomically with mode 0600.
/// @param path the target file; its folder must already exist.
/// @throws io::Error when the temporary file cannot be created, written, flushed or renamed.
pub fn write_file_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| other(format!("No folder for {}", path.display())))?;
    let name = random_hex(8).map_err(|e| other(e.to_string()))?;
    let tmp = dir.join(format!(".{name}.tmp"));
    let mut file = create_new_private().open(&tmp)?;
    let written = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = written {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    if let Err(error) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    // The rename is durable only once the folder entry is on disk (POSIX); a failure here is not fatal because
    // the data itself is already flushed.
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Opens an existing file for reading without following a symbolic link at its last component (O_NOFOLLOW on
/// POSIX; on Windows the reparse point itself is opened, so a link is never followed).
pub(crate) fn open_no_follow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    // SECURITY: a link planted at a store path is not followed (CWE-59).
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    #[cfg(windows)]
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    opts.open(path)
}

/// Reads a whole file if it exists and is not larger than `max_bytes`.
/// @returns Ok(None) when the file does not exist; invalid UTF-8 is replaced with U+FFFD (as Node.js does).
/// @throws io::Error when the file is too large, is not a regular file (a link counts as not regular) or
///         cannot be read.
pub fn read_bytes_capped(path: &Path, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    let file = match open_no_follow(path) {
        Ok(f) => f,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(other(format!("Not a regular file: {}", path.display())));
    }
    if meta.len() > max_bytes as u64 {
        return Err(other(format!(
            "File is larger than {max_bytes} bytes: {}",
            path.display()
        )));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    // SECURITY: read at most one byte past the cap, so a file that grows while it is read is still refused
    // (CWE-400).
    file.take(max_bytes as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(other(format!(
            "File is larger than {max_bytes} bytes: {}",
            path.display()
        )));
    }
    Ok(Some(buf))
}

/// [`read_bytes_capped`] decoded as UTF-8 text (lossy, like Node.js `readFile(…, "utf8")`).
pub fn read_text_capped(path: &Path, max_bytes: usize) -> io::Result<Option<String>> {
    Ok(
        read_bytes_capped(path, max_bytes)?.map(|b| match String::from_utf8(b) {
            Ok(s) => s,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        }),
    )
}

/// Opens `path` for appending, creating it with mode 0600; refuses a symbolic link at the path.
pub fn open_append_private(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.append(true).create(true);
    // SECURITY: owner-only on create, no link following (CWE-276, CWE-59).
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    #[cfg(windows)]
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    opts.open(path)
}

/// True when something exists at `path` (any type; links are not followed).
pub fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Removes a file; a missing file is not an error (`rm(path, { force: true })`).
pub fn remove_file_force(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Lexical clean-up of an absolute path, like Node.js `path.resolve` for an absolute input: `.` segments and
/// repeated separators are dropped and `..` removes the previous segment (never going above the root). The file
/// system is not consulted, so links are not resolved here.
pub fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::Prefix(_) | Component::RootDir => out.push(c.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                // `pop` refuses to remove the root, matching `resolve("/..") === "/"`.
                if out.file_name().is_some() {
                    out.pop();
                }
            }
            Component::Normal(name) => out.push(name),
        }
    }
    out
}

/// A fresh owner-only folder under the system temp folder for one test (tests only; the caller removes it). The
/// path is the folder's real path (on macOS the temp folder is reached through the /var link), because the engine
/// state checks refuse links on the way.
#[cfg(test)]
pub(crate) fn test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nexus-core-{tag}-{}",
        random_hex(6).expect("random")
    ));
    ensure_private_dir(&dir).expect("test folder");
    let real = std::fs::canonicalize(&dir).expect("test folder path");
    // On Windows `canonicalize` gives the verbatim form `\\?\C:\...`. Tests build paths from this folder by text
    // (with `/` as people type them) and expect the app's own path rules, which read a leading `\\` as a network
    // path; so the plain drive-letter form is returned, the one a person would enter. Unix paths are unchanged.
    plain_path(&real).to_path_buf()
}

/// The plain form of a Windows path that `std::fs::canonicalize` returned: `\\?\C:\x` becomes `C:\x`. Every other
/// path (a network share, a path without a drive letter) and every path on Linux and macOS is returned unchanged.
/// @param path an absolute path of this computer.
/// Why: `cmd.exe`, and with it every npm script and batch file, refuses a verbatim path as its work folder and then
/// works in the Windows folder instead, so a check would look at the wrong folder.
/// Security: only the prefix is taken off, the folder is the same one, so a "stays inside the root" check that was
/// made on the canonical path still holds. Callers must compare canonical paths first and use this form only to
/// start a program (CWE-22).
pub fn plain_path(path: &Path) -> &Path {
    if !cfg!(windows) {
        return path;
    }
    path.to_str().and_then(drive_form).map_or(path, Path::new)
}

/// The text after `\\?\` when a drive letter, a colon and a backslash follow; None for everything else.
fn drive_form(text: &str) -> Option<&str> {
    let rest = text.strip_prefix(r"\\?\")?;
    let b = rest.as_bytes();
    (b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\').then_some(rest)
}

/// Commands and paths for tests that check the same thing on Linux, macOS and Windows (tests only).
/// Why: `true`, `false`, `sh` and paths such as `/srv/notes` do not exist on Windows. A test that uses them fails there
/// (or, worse, passes because nothing ran). `where.exe` and `cmd.exe` are part of every Windows installation.
/// Security: fixed argument lists only; nothing here comes from outside the tests (CWE-78).
#[cfg(test)]
pub(crate) mod test_os {
    use std::process::Command;

    fn words(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| p.to_string()).collect()
    }

    /// A program with one argument that ends with exit code 0 and changes nothing.
    pub fn passing() -> Vec<String> {
        if cfg!(windows) {
            words(&["where", "where.exe"])
        } else {
            words(&["true", "ok"])
        }
    }

    /// A program with one argument that ends with exit code 1 and changes nothing.
    pub fn failing() -> Vec<String> {
        if cfg!(windows) {
            words(&["where", "nexus-no-such-file"])
        } else {
            words(&["false", "x"])
        }
    }

    /// The system's own shell with a fixed command text: `sh -c` or `cmd /d /c` (`/d` skips the AutoRun commands of
    /// the registry). Only for checks that the person writes; the app refuses a shell that a model asks for.
    /// @param unix the text for `sh`; @param windows the same command for `cmd`.
    pub fn shell(unix: &str, windows: &str) -> Vec<String> {
        if cfg!(windows) {
            words(&["cmd", "/d", "/c", windows])
        } else {
            words(&["sh", "-c", unix])
        }
    }

    /// An absolute path of this system from one written the Unix way: `/srv/notes` stays, or is `C:\srv\notes`. The
    /// path need not exist.
    pub fn abs(unix_style: &str) -> String {
        assert!(unix_style.starts_with('/'), "an absolute path: {unix_style}");
        if cfg!(windows) {
            format!("C:{}", unix_style.replace('/', "\\"))
        } else {
            unix_style.to_string()
        }
    }

    /// Gives a program with a cleared environment the variables that Windows programs need to start; nothing elsewhere.
    pub fn windows_basics(cmd: &mut Command) -> &mut Command {
        for key in ["SYSTEMROOT", "TEMP", "TMP"] {
            if let Some(value) = std::env::var_os(key).filter(|_| cfg!(windows)) {
                cmd.env(key, value);
            }
        }
        cmd
    }
}

/// The text with every CRLF turned into LF, for files that are compiled into the program and pinned by a SHA-256.
/// @param raw the text of an `include_str!` file.
/// @returns the same text when it has no CRLF (nothing is copied), else a copy with LF line ends.
/// Why: a checkout with `core.autocrlf=true` (Git for Windows) turns LF into CRLF, `include_str!` keeps it, and the
/// pinned digest no longer matched. The rule in `.gitattributes` prevents that; this is the second protection.
/// Security: the caller must hash AND read the returned text, so the digest covers exactly what is used
/// (CWE-345, NIST SI-7). A line end carries no meaning in the JSON files this is for: a JSON string cannot hold one.
pub fn lf_text(raw: &str) -> Cow<'_, str> {
    if raw.contains("\r\n") {
        Cow::Owned(raw.replace("\r\n", "\n"))
    } else {
        Cow::Borrowed(raw)
    }
}

/// Writes an executable shell script for a test that runs it (tests only, Unix).
/// @param path where the script goes (its folder exists); @param content the whole script, with its `#!` line.
/// Why not `std::fs::write`: tests run on several threads and start programs. A program started by another test
/// at the wrong moment inherits this test's open, writable handle on the script for an instant, and running the
/// script then fails with "Text file busy" (ETXTBSY). So the content is written to a side file and a separate `cp`
/// process creates the script: this process never holds a writable handle on the file that is run.
/// Security: `cp` gets two paths as arguments, no shell (CWE-78); the folder is the test's own owner-only folder.
#[cfg(all(test, unix))]
pub(crate) fn test_script(path: &Path, content: &str) {
    let mut side = path.as_os_str().to_owned();
    side.push(".content");
    let side = PathBuf::from(side);
    fs::write(&side, content).expect("script content");
    // `--` ends the options, so a file name that starts with a dash is still a file name.
    let copied = std::process::Command::new("cp")
        .arg("--")
        .arg(&side)
        .arg(path)
        .status()
        .expect("cp runs");
    assert!(copied.success(), "cp wrote the script");
    fs::remove_file(&side).expect("side file removed");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("script mode");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_and_capped_read() {
        let dir = test_dir("fsutil");
        let file = dir.join("a.json");
        write_file_atomic(&file, b"{\"a\":1}").unwrap();
        assert_eq!(
            read_text_capped(&file, 64).unwrap().as_deref(),
            Some("{\"a\":1}")
        );
        assert!(read_text_capped(&file, 3).is_err(), "over the cap");
        assert_eq!(read_text_capped(&dir.join("missing"), 64).unwrap(), None);
        // No temporary files are left behind.
        let names: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["a.json".to_string()]);
        #[cfg(unix)]
        {
            assert_eq!(
                fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            // A link at a store path is not followed.
            std::os::unix::fs::symlink(&file, dir.join("link.json")).unwrap();
            assert!(read_text_capped(&dir.join("link.json"), 64).is_err());
            // A folder that other users can read is tightened.
            let loose = dir.join("loose");
            fs::create_dir(&loose).unwrap();
            fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).unwrap();
            ensure_private_dir(&loose).unwrap();
            assert_eq!(
                fs::metadata(&loose).unwrap().permissions().mode() & 0o777,
                0o700
            );
            // A data folder that is a link is refused.
            std::os::unix::fs::symlink(&loose, dir.join("linked-dir")).unwrap();
            assert!(ensure_private_dir(&dir.join("linked-dir")).is_err());
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn crlf_becomes_lf_and_nothing_else_changes() {
        assert!(matches!(lf_text("a\nb\n"), Cow::Borrowed("a\nb\n")));
        assert_eq!(lf_text("a\r\nb\r\n"), "a\nb\n");
        // A lone carriage return is not a line end of git, so it stays (and a pinned digest then refuses the text).
        assert_eq!(lf_text("a\rb\r\n"), "a\rb\n");
    }

    #[test]
    fn only_the_verbatim_drive_form_is_made_plain() {
        assert_eq!(drive_form(r"\\?\C:\Users\me"), Some(r"C:\Users\me"));
        assert_eq!(drive_form(r"\\?\d:\"), Some(r"d:\"));
        // A network share, a device path, a drive without a root and ordinary paths stay as they are.
        for other in [r"\\?\UNC\server\share", r"\\?\C:", r"\\?\1:\x", r"\\.\C:\x", r"C:\x", "/srv/x", ""] {
            assert_eq!(drive_form(other), None, "{other}");
        }
        if cfg!(windows) {
            assert_eq!(plain_path(Path::new(r"\\?\C:\x")), Path::new(r"C:\x"));
        } else {
            assert_eq!(plain_path(Path::new(r"\\?\C:\x")), Path::new(r"\\?\C:\x"), "a legal file name on Unix");
        }
    }

    #[test]
    fn the_test_commands_do_what_they_say() {
        // The other tests of this crate rely on these commands; a wrong one would make them prove nothing.
        let code = |argv: Vec<String>| {
            let mut cmd = std::process::Command::new(&argv[0]);
            cmd.args(&argv[1..])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            cmd.status().expect("starts").code()
        };
        assert_eq!(code(test_os::passing()), Some(0));
        assert_eq!(code(test_os::failing()), Some(1));
        assert_eq!(code(test_os::shell("exit 3", "exit 3")), Some(3));
        assert!(Path::new(&test_os::abs("/srv/notes")).is_absolute());
    }

    #[test]
    fn normalises_like_path_resolve() {
        assert_eq!(
            lexical_normalize(Path::new("/a/./b/../c//d/")),
            PathBuf::from("/a/c/d")
        );
        assert_eq!(lexical_normalize(Path::new("/../..")), PathBuf::from("/"));
    }
}
