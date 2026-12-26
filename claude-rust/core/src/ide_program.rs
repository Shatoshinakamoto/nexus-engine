//! File: claude-rust/core/src/ide_program.rs
//!
//! Purpose: checks the program file of an IDE that is installed on this computer, and starts it (plan row FQK-3,
//!          launch rules in section 4.3 of docs/roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md). Used by crate::ide_choice
//!          and crate::ide_bridge. The path rules are also used by crate::external_ide.
//! Inputs:  a path from a fixed list or from the system file dialog, and the file it names (both untrusted).
//! Outputs: a [`Checked`] program (an open file plus its path), its SHA-256, or one fixed [`Problem`]; a started
//!          process.
//! Security controls:
//!  - One absolute local path; no search through `PATH`; network, device and relative paths are refused (CWE-426,
//!    CWE-427, CWE-73).
//!  - No link or junction anywhere in the path: the path must be the file's true location (CWE-59, CWE-22).
//!  - Only the person, root, Administrators or SYSTEM may own or change the file and the folders above it (CWE-732).
//!  - Check, then use: the file is held open from the check to the start. On Windows nobody can replace it in that
//!    time (`FILE_SHARE_READ` only). On Linux only the person and root could, because of the rule above (CWE-367).
//!  - Started without a shell and without arguments (CWE-78, CWE-88), with an environment that holds no NEXUS
//!    settings and no key, token or proxy variables (CWE-526).
//!  - Nothing is started while NEXUS has administrator rights (CWE-250).
//!  - Supports NIST SP 800-53 CM-7 (least functionality), SI-7 (integrity) and AC-6 (least privilege).
//! Dependencies: sha2 (already used here); libc and windows-sys for owner, rights and environment calls.
//! Origin: our own code. The launch rules come from our plan; no code of another IDE was used.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// Longest path that is accepted, in UTF-16 units (it must fit on a dialog and below the classic Windows limit).
pub const MAX_PATH_CHARS: usize = 200;
/// Largest program file that is read for its SHA-256 (CWE-400).
pub const MAX_PROGRAM_BYTES: u64 = 1 << 30;
/// How long NEXUS watches a started IDE for an immediate end.
pub const QUICK_END: Duration = Duration::from_millis(1_500);

/// Why a program is not used. Each value has one fixed sentence, so no path or system text reaches the window
/// through an error (CWE-209).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    NotFound,
    PathShape,
    WrongName,
    NotAProgram,
    Link,
    OutsideProfile,
    OtherOwner,
    OthersCanChange,
    TooLarge,
    Unreadable,
}

impl Problem {
    /// The sentence the person sees.
    pub fn text(self) -> &'static str {
        match self {
            Problem::NotFound => "There is no file at this place.",
            Problem::PathShape => {
                "The path must be a full path on this computer with at most 200 characters. Network places are not \
                 allowed."
            }
            Problem::WrongName => "The file does not have the name of this IDE's program.",
            Problem::NotAProgram => "This is not a program file.",
            Problem::Link => "The path goes through a link. Choose the real place of the program.",
            Problem::OutsideProfile => "The program is not inside your own user folder.",
            Problem::OtherOwner => "The program, or a folder above it, belongs to another account.",
            Problem::OthersCanChange => "Other accounts can change the program or a folder above it.",
            Problem::TooLarge => "The program file is too large to check.",
            Problem::Unreadable => "NEXUS could not read the program file.",
        }
    }
}

/// Checks the text of a path, before anything touches the disk.
/// @param raw the path as text. @param windows which rules apply (a parameter, so both are tested everywhere).
/// Security: refuses relative, network, device and `..` paths, a second `:` (an alternate data stream), and
/// characters that can fake what a dialog shows (CWE-22, CWE-73, CWE-451).
pub fn check_shape(raw: &str, windows: bool) -> Result<(), Problem> {
    let bad_char = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    if raw.is_empty() || raw.encode_utf16().count() > MAX_PATH_CHARS || raw.chars().any(bad_char) {
        return Err(Problem::PathShape);
    }
    let rest = if windows {
        let b = raw.as_bytes();
        // `C:\` first: this alone refuses `\\server\share`, `\\?\`, `\\.\`, `\folder` and `C:folder`.
        if !(b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\') {
            return Err(Problem::PathShape);
        }
        // Characters that Windows does not allow in names; `:` would name a data stream inside a file.
        if raw[3..].contains(['/', ':', '*', '?', '"', '<', '>', '|']) {
            return Err(Problem::PathShape);
        }
        &raw[3..]
    } else {
        raw.strip_prefix('/').ok_or(Problem::PathShape)?
    };
    for part in rest.split(if windows { '\\' } else { '/' }) {
        // Windows drops dots and spaces at the end of a name, so two texts could name one file.
        if part.is_empty() || part == "." || part == ".." || (windows && part.ends_with(['.', ' '])) {
            return Err(Problem::PathShape);
        }
    }
    Ok(())
}

/// A program file that passed every check and is still open.
#[derive(Debug)]
pub struct Checked {
    path: PathBuf,
    file: File,
}

impl Checked {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// SHA-256 of the open file, as 64 lower-case hex digits.
    /// Security: read from the handle that was checked and never from the path again (CWE-367), with a size limit
    /// (CWE-400).
    pub fn sha256(&self) -> Result<String, Problem> {
        let mut from = &self.file;
        from.seek(SeekFrom::Start(0)).map_err(|_| Problem::Unreadable)?;
        let mut hash = Sha256::new();
        let mut total = 0u64;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = from.read(&mut buf).map_err(|_| Problem::Unreadable)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > MAX_PROGRAM_BYTES {
                return Err(Problem::TooLarge);
            }
            hash.update(&buf[..n]);
        }
        Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
    }
}

/// Runs every check of rules 1 to 4 on one program file.
/// @param path the full path. @param name the expected file name (upper and lower case do not matter on Windows).
/// @param profile the person's own folder. On Windows the program must lie inside it.
/// @returns the open file, or the first problem. Starts nothing.
pub fn check(path: &Path, name: &str, profile: &Path) -> Result<Checked, Problem> {
    let text = path.to_str().ok_or(Problem::PathShape)?;
    check_shape(text, cfg!(windows))?;
    let got = path.file_name().and_then(OsStr::to_str).unwrap_or("");
    if got != name && !(cfg!(windows) && got.eq_ignore_ascii_case(name)) {
        return Err(Problem::WrongName);
    }
    let seen = fs::symlink_metadata(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => Problem::NotFound,
        _ => Problem::Unreadable,
    })?;
    if is_link(&seen) {
        return Err(Problem::Link);
    }
    if !seen.is_file() {
        return Err(Problem::NotAProgram);
    }
    let file = open_held(path).map_err(|_| Problem::Unreadable)?;
    let meta = file.metadata().map_err(|_| Problem::Unreadable)?;
    // SECURITY: the opened file must be the plain file that was looked at (CWE-367, CWE-59).
    if !meta.is_file() || is_link(&meta) || !same_file(&seen, &meta) {
        return Err(Problem::NotAProgram);
    }
    if meta.len() > MAX_PROGRAM_BYTES {
        return Err(Problem::TooLarge);
    }
    // SECURITY: the system's own answer for the place must equal the path that was asked for, so no folder in it is
    // a link or a junction (CWE-59).
    let real = fs::canonicalize(path).map_err(|_| Problem::Unreadable)?;
    if !same_place(&real, path) {
        return Err(Problem::Link);
    }
    check_rights(path, &real, &meta, profile)?;
    Ok(Checked { path: path.to_path_buf(), file })
}

/// Compares the system's answer with the asked path. Windows answers `\\?\C:\...` and keeps the stored spelling.
fn same_place(real: &Path, asked: &Path) -> bool {
    if cfg!(windows) {
        let real = real.to_string_lossy();
        let real = real.strip_prefix(r"\\?\").unwrap_or(&real);
        real.to_lowercase() == asked.to_string_lossy().to_lowercase()
    } else {
        real == asked
    }
}

#[cfg(unix)]
pub(crate) fn is_link(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Links, junctions and every other reparse point (also cloud placeholders, which are not on this disk).
#[cfg(windows)]
pub(crate) fn is_link(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_type().is_symlink() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(unix)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

/// The standard library has no stable file id on Windows. Size and times catch a swap before the open; after it the
/// share mode of [`open_held`] keeps the file in place.
#[cfg(windows)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    a.file_size() == b.file_size()
        && a.last_write_time() == b.last_write_time()
        && a.creation_time() == b.creation_time()
}

/// Opens the file for reading without following a link at its end.
#[cfg(unix)]
fn open_held(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    // SECURITY: O_NOFOLLOW refuses a link that was put there after the check (CWE-59); O_NONBLOCK keeps a pipe from
    // blocking the open.
    OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)
}

/// Opens the file so that others may read it, but not write, rename or delete it while it is open.
#[cfg(windows)]
fn open_held(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ};
    // SECURITY: FILE_SHARE_READ only, so the checked file cannot be swapped before the start (CWE-367).
    OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)
}

/// Owner and write access of the file and every folder above it, and the run permission of the file (rule 3).
#[cfg(unix)]
fn check_rights(path: &Path, _real: &Path, file: &fs::Metadata, _profile: &Path) -> Result<(), Problem> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    for part in path.ancestors() {
        let meta = fs::symlink_metadata(part).map_err(|_| Problem::Unreadable)?;
        if meta.uid() != me && meta.uid() != 0 {
            return Err(Problem::OtherOwner);
        }
        // SECURITY: shared folders such as /tmp have the sticky bit: only the owner of a file may replace it there,
        // and that owner was checked in the round before (CWE-732).
        let sticky_folder = meta.is_dir() && meta.mode() & 0o1000 != 0;
        if meta.mode() & 0o022 != 0 && !sticky_folder {
            return Err(Problem::OthersCanChange);
        }
    }
    if file.mode() & 0o111 == 0 {
        return Err(Problem::NotAProgram);
    }
    Ok(())
}

/// A local fixed drive, inside the person's own profile folder, `.exe`, and nobody else may change it (rule 3).
#[cfg(windows)]
fn check_rights(path: &Path, real: &Path, _file: &fs::Metadata, profile: &Path) -> Result<(), Problem> {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    const DRIVE_FIXED: u32 = 3;
    // SECURITY: only real programs. A batch file or script would be run by a shell (CWE-78).
    if !path.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
        return Err(Problem::NotAProgram);
    }
    let letter = path.to_string_lossy().chars().next().unwrap_or('?') as u16;
    let root = [letter, b':' as u16, b'\\' as u16, 0];
    // SAFETY: `root` is a NUL-terminated UTF-16 text such as `C:\`.
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
        return Err(Problem::PathShape);
    }
    let profile = fs::canonicalize(profile).map_err(|_| Problem::Unreadable)?;
    if !real.starts_with(&profile) {
        return Err(Problem::OutsideProfile);
    }
    crate::winacl::only_person_can_change(real, &profile)
}

/// True for a variable that never reaches an IDE (rule 7): NEXUS's own settings, secrets, proxy settings, and names
/// that load code into a program.
/// Security: CWE-526 (secrets in the environment), CWE-427 (code loaded from an unexpected place).
pub fn blocked_name(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    n.is_empty()
        || n.starts_with('=')
        || ["NEXUS_", "KAIROS_", "LD_", "DYLD_"].iter().any(|p| n.starts_with(p))
        || ["_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_PROXY"].iter().any(|s| n.ends_with(s))
        || ["NODE_OPTIONS", "NODE_PATH", "BASH_ENV", "ENV"].contains(&n.as_str())
}

/// Names that a Linux desktop program needs to show a window and to reach the person's keychain. Everything else
/// of NEXUS's environment stays behind.
#[cfg_attr(windows, allow(dead_code))]
const DESKTOP_NAMES: [&str; 12] = [
    "LANG",
    "LC_ALL",
    "USER",
    "LOGNAME",
    "SHELL",
    "XDG_RUNTIME_DIR",
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "DBUS_SESSION_BUS_ADDRESS",
];

/// The exact environment of our own IDE on Linux and macOS: a fixed `PATH`, `HOME`, and the names above when NEXUS
/// has them.
/// @param home the person's folder. @param read looks up one variable (a parameter, so tests change no real one).
#[cfg_attr(windows, allow(dead_code))]
pub fn desktop_env(home: &Path, read: &dyn Fn(&str) -> Option<OsString>) -> Vec<(OsString, OsString)> {
    let mut env: Vec<(OsString, OsString)> =
        vec![("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into()), ("HOME".into(), home.as_os_str().to_os_string())];
    for name in DESKTOP_NAMES {
        if let Some(value) = read(name).filter(|v| !v.is_empty() && v.len() <= 4_096) {
            env.push((name.into(), value));
        }
    }
    env
}

/// Splits a Windows environment block (`NAME=value\0NAME=value\0\0`) and leaves out the blocked names.
/// @param block the UTF-16 text without its last NUL.
#[cfg_attr(not(windows), allow(dead_code))]
fn split_block(block: &[u16]) -> Vec<(String, String)> {
    block
        .split(|&c| c == 0)
        .filter_map(|entry| {
            let entry = String::from_utf16(entry).ok()?;
            // Hidden entries start with `=` (`=C:=C:\folder`); the name of a normal one never holds a `=`.
            let (name, value) = entry.split_once('=')?;
            (!blocked_name(name)).then(|| (name.to_string(), value.to_string()))
        })
        .collect()
}

/// The person's normal Windows environment, as a start from the Start menu gives it, without the blocked names.
/// Security: Windows builds it from the person's own settings (inheriting is off), so nothing that was set for NEXUS
/// alone gets in (CWE-526).
#[cfg(windows)]
fn person_env() -> io::Result<Vec<(OsString, OsString)>> {
    use std::ffi::c_void;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{TOKEN_DUPLICATE, TOKEN_QUERY};
    use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    /// Upper limit of the walk below: 1 Mi characters (CWE-125, CWE-400).
    const MAX_CHARS: usize = 1 << 20;

    let mut token: HANDLE = null_mut();
    // SAFETY: a pseudo-handle and a valid out pointer; the token is closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut block: *mut c_void = null_mut();
    // SAFETY: a valid token and out pointer; 0 = do not inherit NEXUS's own environment.
    let ok = unsafe { CreateEnvironmentBlock(&mut block, token, 0) };
    let failed = io::Error::last_os_error();
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(token) };
    if ok == 0 || block.is_null() {
        return Err(failed);
    }
    let text = block as *const u16;
    let mut len = 0usize;
    // SAFETY: Windows ends the block with two NULs. The walk stops at the first of them, or at the limit.
    unsafe {
        while len < MAX_CHARS && !(*text.add(len) == 0 && *text.add(len + 1) == 0) {
            len += 1;
        }
    }
    // SAFETY: `len` characters were read above, and the block lives until DestroyEnvironmentBlock.
    let env = split_block(unsafe { std::slice::from_raw_parts(text, len) });
    // SAFETY: created above, destroyed once.
    unsafe { DestroyEnvironmentBlock(block) };
    Ok(env.into_iter().map(|(n, v)| (n.into(), v.into())).collect())
}

/// The environment our own IDE is started with on this system.
pub fn start_env(home: &Path) -> io::Result<Vec<(OsString, OsString)>> {
    #[cfg(windows)]
    {
        let _ = home;
        person_env()
    }
    #[cfg(not(windows))]
    Ok(desktop_env(home, &|name| std::env::var_os(name)))
}

/// True when this NEXUS runs with administrator rights (Windows) or as root. The answer is also true when it cannot
/// be read, so an error never allows a start (CWE-250, CWE-636).
pub fn has_admin_rights() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: a pseudo-handle and a valid out pointer; the token is closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return true;
        }
        let mut answer = TOKEN_ELEVATION { TokenIsElevated: 1 };
        let mut len = 0u32;
        // SAFETY: the buffer is a TOKEN_ELEVATION of exactly the size that is passed.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&mut answer as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            )
        };
        // SAFETY: opened above, closed once.
        unsafe { CloseHandle(token) };
        ok == 0 || answer.TokenIsElevated != 0
    }
}

/// Starts a checked program: no shell, no arguments, no input or output, its own process group (so Ctrl+C in a
/// terminal that runs NEXUS does not end the IDE).
/// @param program the checked file; it stays open until the start call has returned.
/// @param env the complete environment. @param folder the working folder (the person's own folder).
pub fn start(program: &Checked, env: &[(OsString, OsString)], folder: &Path) -> io::Result<Child> {
    let mut command = Command::new(&program.path);
    command
        .current_dir(folder)
        // SECURITY: nothing of NEXUS's own environment is passed on, only the list the caller built (CWE-526).
        .env_clear()
        .envs(env.iter().map(|(n, v)| (n, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x200;
        command.creation_flags(CREATE_NEW_PROCESS_GROUP);
    }
    command.spawn()
}

/// Watches a started program for a moment.
/// @returns None while it still runs after `limit`, or its exit code (None inside when a signal ended it).
/// The program is never stopped. A thread waits for its end, so that the system can clear its entry.
pub fn ended_quickly(mut child: Child, limit: Duration) -> Option<Option<i32>> {
    let until = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status.code()),
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(50)),
            _ => break,
        }
    }
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A folder below the system's temp folder that is removed at the end, also after a failed test.
    pub(crate) struct TempFolder(pub(crate) PathBuf);

    impl TempFolder {
        pub(crate) fn new(tag: &str) -> Self {
            let name = format!("nexus-ide-{tag}-{}", crate::rng::random_hex(6).unwrap());
            let dir = std::env::temp_dir().join(name);
            fs::create_dir_all(&dir).unwrap();
            // An installed IDE lies in the person's profile, which other accounts cannot change. The temporary folder of a
            // test run can lie on a drive where they can, and the checks rightly refuse a program there (PC run W-1,
            // 2026-12-26). So this folder is closed first, as a profile is.
            #[cfg(windows)]
            crate::winacl::restrict_dir_to_owner(&dir).unwrap();
            // The real place: the temp folder itself is a link on some systems.
            let dir = fs::canonicalize(&dir).unwrap();
            let text = dir.to_string_lossy().into_owned();
            TempFolder(PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text)))
        }
    }

    impl Drop for TempFolder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn path_text_rules_hold_for_windows_and_unix() {
        let ok = |p: &str, w: bool| assert_eq!(check_shape(p, w), Ok(()), "{p}");
        let bad = |p: &str, w: bool| assert_eq!(check_shape(p, w), Err(Problem::PathShape), "{p:?}");
        ok(r"C:\Users\alice\AppData\Local\NEXUS P2P IDE\p2p-ide.exe", true);
        ok("/usr/bin/p2p-ide", false);
        for p in [
            "",
            r"\\server\share\p2p-ide.exe",
            r"\\?\C:\Users\a\p2p-ide.exe",
            r"\\.\pipe\x",
            r"\Users\a\p2p-ide.exe",
            r"C:Users\a\p2p-ide.exe",
            r"C:\",
            "p2p-ide.exe",
            r"..\p2p-ide.exe",
            r"C:\Users\..\p2p-ide.exe",
            r"C:\Users\.\p2p-ide.exe",
            r"C:\Users\\p2p-ide.exe",
            "C:/Users/a/p2p-ide.exe",
            r"C:\Users/a\p2p-ide.exe",
            r"C:\Users\a\p2p-ide.exe:hidden.exe",
            r"C:\Users\a. \p2p-ide.exe",
            r"C:\Users\a\p2p-ide.exe.",
            "C:\\Users\\a\u{202e}\\p2p-ide.exe",
            "C:\\Users\\a\n\\p2p-ide.exe",
        ] {
            bad(p, true);
        }
        for p in ["", "p2p-ide", "./p2p-ide", "/usr/../bin/p2p-ide", "/usr//bin/p2p-ide", "/usr/bin/", "~/p2p-ide", "/a\u{0}b"]
        {
            bad(p, false);
        }
        let long = |n: usize| format!(r"C:\{}", "a".repeat(n - 3));
        ok(&long(MAX_PATH_CHARS), true);
        bad(&long(MAX_PATH_CHARS + 1), true);
    }

    #[test]
    fn blocked_names_never_reach_the_ide() {
        for n in [
            "NEXUS_API",
            "nexus_x",
            "KAIROS_HOME",
            "OPENAI_API_KEY",
            "GITHUB_TOKEN",
            "MY_SECRET",
            "DB_PASSWORD",
            "HTTPS_PROXY",
            "no_proxy",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "NODE_OPTIONS",
            "NODE_PATH",
            "BASH_ENV",
            "ENV",
            "=C:",
            "",
        ] {
            assert!(blocked_name(n), "{n}");
        }
        for n in ["PATH", "HOME", "LOCALAPPDATA", "TEMP", "KEYBOARD", "ENVIRONMENT", "DISPLAY"] {
            assert!(!blocked_name(n), "{n}");
        }
        assert!(DESKTOP_NAMES.iter().all(|n| !blocked_name(n)));
    }

    #[test]
    fn desktop_environment_is_the_exact_list() {
        // Every name is "set"; only the fixed list gets through, and an empty or huge value does not.
        let env = desktop_env(Path::new("/home/alice"), &|name| match name {
            "LANG" => Some("".into()),
            "SHELL" => Some("x".repeat(5_000).into()),
            _ => Some("v".into()),
        });
        let names: Vec<_> = env.iter().map(|(n, _)| n.to_str().unwrap()).collect();
        let mut want = vec!["PATH", "HOME"];
        want.extend(DESKTOP_NAMES.iter().filter(|n| !["LANG", "SHELL"].contains(n)));
        assert_eq!(names, want);
        assert_eq!(env[0].1, "/usr/local/bin:/usr/bin:/bin");
        assert_eq!(env[1].1, "/home/alice");
    }

    #[test]
    fn windows_environment_block_is_split_and_filtered() {
        let block: Vec<u16> =
            "=C:=C:\\x\0PATH=C:\\Windows\0NEXUS_KEY=1\0A_TOKEN=2\0X=a=b\0TEMP=\0broken".encode_utf16().collect();
        let got = split_block(&block);
        let want = [("PATH", "C:\\Windows"), ("X", "a=b"), ("TEMP", "")];
        assert_eq!(got, want.map(|(a, b)| (a.to_string(), b.to_string())));
    }

    #[cfg(unix)]
    mod unix {
        use super::*;
        use std::os::unix::fs::{symlink, PermissionsExt};

        fn program(dir: &Path, name: &str, body: &str) -> PathBuf {
            let p = dir.join(name);
            fs::write(&p, body).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        }

        fn mode(p: &Path, m: u32) {
            fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
        }

        fn problem(p: &Path, profile: &Path) -> Problem {
            check(p, "p2p-ide", profile).unwrap_err()
        }

        #[test]
        fn only_a_plain_safe_program_file_passes() {
            let t = TempFolder::new("check");
            let bin = t.0.join("bin");
            fs::create_dir(&bin).unwrap();
            mode(&bin, 0o755);
            mode(&t.0, 0o755);
            let good = program(&bin, "p2p-ide", "abc");
            let checked = check(&good, "p2p-ide", &t.0).unwrap();
            assert_eq!(checked.path(), good);
            // The published SHA-256 test value for the three letters "abc" (NIST FIPS 180 example).
            let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
            assert_eq!(checked.sha256().unwrap(), abc);
            assert_eq!(checked.sha256().unwrap(), abc, "a second read starts at the beginning again");

            assert_eq!(problem(&t.0.join("gone").join("p2p-ide"), &t.0), Problem::NotFound);
            assert_eq!(problem(&good.join("p2p-ide"), &t.0), Problem::NotFound);
            assert_eq!(problem(&program(&bin, "other", "x"), &t.0), Problem::WrongName);
            assert_eq!(problem(Path::new("bin/p2p-ide"), &t.0), Problem::PathShape);
            // A folder with the right name.
            let folder = t.0.join("d");
            fs::create_dir_all(folder.join("p2p-ide")).unwrap();
            assert_eq!(problem(&folder.join("p2p-ide"), &t.0), Problem::NotAProgram);
            // A link as the file, and a link as a folder in the path.
            let links = t.0.join("links");
            fs::create_dir(&links).unwrap();
            symlink(&good, links.join("p2p-ide")).unwrap();
            assert_eq!(problem(&links.join("p2p-ide"), &t.0), Problem::Link);
            symlink(&bin, t.0.join("through")).unwrap();
            assert_eq!(problem(&t.0.join("through").join("p2p-ide"), &t.0), Problem::Link);
            // No run permission; others may write the file; others may write a folder above it.
            mode(&good, 0o644);
            assert_eq!(problem(&good, &t.0), Problem::NotAProgram);
            for m in [0o775, 0o757] {
                mode(&good, m);
                assert_eq!(problem(&good, &t.0), Problem::OthersCanChange);
            }
            mode(&good, 0o755);
            for m in [0o775, 0o757] {
                mode(&bin, m);
                assert_eq!(problem(&good, &t.0), Problem::OthersCanChange);
            }
            // The sticky bit makes a shared folder safe for a file of the person.
            mode(&bin, 0o1777);
            assert!(check(&good, "p2p-ide", &t.0).is_ok());
        }

        #[test]
        fn hash_follows_the_open_file_and_not_the_path() {
            let t = TempFolder::new("swap");
            mode(&t.0, 0o755);
            let p = program(&t.0, "p2p-ide", "one");
            let first = check(&p, "p2p-ide", &t.0).unwrap();
            let one = first.sha256().unwrap();
            // Another file takes the place: the open one still gives the old hash, a new check gives the new one.
            let other = program(&t.0, "new", "two");
            fs::rename(&other, &p).unwrap();
            assert_eq!(first.sha256().unwrap(), one);
            assert_ne!(check(&p, "p2p-ide", &t.0).unwrap().sha256().unwrap(), one);
        }

        #[test]
        fn start_gives_no_arguments_and_exactly_the_environment() {
            let t = TempFolder::new("start");
            mode(&t.0, 0o755);
            let out = t.0.join("seen");
            let body = format!("#!/bin/sh\n{{ echo \"args=$#\"; pwd; /usr/bin/env; }} > '{}'\nexit 7\n", out.display());
            let p = program(&t.0, "p2p-ide", &body);
            let checked = check(&p, "p2p-ide", &t.0).unwrap();
            let env = desktop_env(&t.0, &|n| (n == "DISPLAY").then(|| ":9".into()));
            let child = start(&checked, &env, &t.0).unwrap();
            assert_eq!(ended_quickly(child, Duration::from_secs(20)), Some(Some(7)));
            let seen = fs::read_to_string(&out).unwrap();
            let mut lines: Vec<&str> = seen.lines().collect();
            assert_eq!(lines.remove(0), "args=0");
            assert_eq!(Path::new(lines.remove(0)), t.0);
            // The shell of the test script adds PWD, SHLVL and _ itself.
            let mut names: Vec<&str> = lines
                .iter()
                .filter_map(|l| l.split_once('=').map(|x| x.0))
                .filter(|n| !["PWD", "OLDPWD", "SHLVL", "_"].contains(n))
                .collect();
            names.sort_unstable();
            assert_eq!(names, ["DISPLAY", "HOME", "PATH"]);
        }

        #[test]
        fn a_program_that_keeps_running_is_left_alone() {
            let t = TempFolder::new("runs");
            mode(&t.0, 0o755);
            let p = program(&t.0, "p2p-ide", "#!/bin/sh\nexec sleep 2\n");
            let checked = check(&p, "p2p-ide", &t.0).unwrap();
            let child = start(&checked, &desktop_env(&t.0, &|_| None), &t.0).unwrap();
            let pid = child.id();
            assert_eq!(ended_quickly(child, Duration::from_millis(200)), None);
            // SAFETY: signal 0 only asks whether the process exists.
            assert_eq!(unsafe { libc::kill(pid as i32, 0) }, 0);
        }
    }

    /// Windows cases that need the real system. They are compiled for Windows and run on a Windows PC only.
    #[cfg(windows)]
    mod windows {
        use super::*;

        #[test]
        fn a_held_file_cannot_be_replaced_and_other_places_are_refused() {
            let t = TempFolder::new("held");
            let p = t.0.join("p2p-ide.exe");
            fs::write(&p, b"MZ").unwrap();
            let held = check(&p, "P2P-IDE.exe", &t.0).unwrap();
            assert!(fs::write(&p, b"other").is_err(), "a held program must not be writable");
            assert!(fs::remove_file(&p).is_err(), "a held program must not be removable");
            drop(held);
            let elsewhere = t.0.join("elsewhere");
            fs::create_dir(&elsewhere).unwrap();
            assert_eq!(check(&p, "p2p-ide.exe", &elsewhere).unwrap_err(), Problem::OutsideProfile);
            let batch = t.0.join("p2p-ide.cmd");
            fs::write(&batch, b"").unwrap();
            assert_eq!(check(&batch, "p2p-ide.cmd", &t.0).unwrap_err(), Problem::NotAProgram);
        }

        #[test]
        fn the_persons_environment_has_the_normal_names() {
            let env = person_env().unwrap();
            let has = |n: &str| env.iter().any(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(n));
            assert!(has("SystemRoot") && has("LOCALAPPDATA") && has("TEMP") && has("PATH"));
            assert!(env.iter().all(|(k, _)| !blocked_name(&k.to_string_lossy())));
        }
    }
}
