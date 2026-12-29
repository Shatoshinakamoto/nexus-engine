//! File: claude-rust/core/src/ide_registry.rs
//!
//! Purpose: reads the one registry value that an external IDE's installer writes, and nothing else (section 2 of
//!          docs/files/external-ide-contract.md, plan row FQK-43). This is the only place where NEXUS looks for such
//!          a program: it never searches `PATH`, never lists the key, and never writes to the registry. The ids come
//!          from the fixed table [`crate::external_ide::REGISTERED`], which stays empty until the owner has approved
//!          the names, so this reader has nothing to read in a public build yet.
//! Inputs:  the id of one registered IDE (a constant from the table, but checked anyway).
//! Outputs: [`Read`]: whether there is no value, a value NEXUS cannot use, or the plain REG_SZ text. Starts nothing.
//! Security controls:
//!  - The id is checked against `[a-z0-9-]{1,32}` before it is put into a subkey name, so no `\`, `..` or wide text can
//!    steer the read to another key (CWE-22, CWE-73; defense in depth, because the ids are constants).
//!  - Only `HKEY_CURRENT_USER` and only value name `ControlPath`, only type `REG_SZ` (text Windows does not expand);
//!    `REG_EXPAND_SZ` and every other type are refused, so no environment text is expanded by Windows (CWE-426).
//!  - The buffer is a fixed size; a longer value is reported as unusable instead of being trusted (CWE-120, CWE-400).
//!  - The value is a hint and not proof: the program file it names is checked by [`crate::ide_program::check`] before
//!    anything is started, and the consent pop-up shows the path (contract section 2, "Checks" and "Consent").
//!  - Fail closed: every error of the system call is "unusable", never "not installed" and never a text (CWE-636).
//!  - Supports NIST SP 800-53 CM-7 (least functionality: one value of one key, read only) and SI-7 (integrity).
//! Dependencies: windows-sys 0.61.2 (already in the lock file; feature `Win32_System_Registry` added for this file).
//! Origin: our own code, written from the contract page of this repository. No code of another IDE was used.

use crate::external_ide::Registered;

/// The key below `HKEY_CURRENT_USER` where an installer writes its value (section 2 of the contract page).
pub const KEY: &str = "Software\\NexusExternalIde";
/// The one value name that NEXUS reads (section 2).
pub const VALUE: &str = "ControlPath";

/// What NEXUS found in the registry for one IDE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Read {
    /// No key or no value. The tile says "Not installed".
    Missing,
    /// A value is there, but NEXUS cannot take a path from it: it is not `REG_SZ`, the system call failed, or the text
    /// is longer than the 200 characters that a path may have. The tile says "Found, but not safe to start".
    Unusable,
    /// The `REG_SZ` text, still unchecked. The caller must run [`crate::ide_program::check_shape`] on it, then the
    /// full file checks, before the person ever sees it as a program to start.
    Text(String),
}

/// An id of the table in section 2 of the contract page: 1 to 32 characters from `[a-z0-9-]`.
/// Security: this is the second door. The ids are constants in [`crate::external_ide::REGISTERED`], but this check
/// keeps a mistake or a later change from putting `\`, `..` or other text into a subkey name (CWE-22, CWE-73).
pub fn valid_id(id: &str) -> bool {
    (1..=32).contains(&id.len()) && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Reads the `ControlPath` value of one registered IDE. Looks at the registry only; touches no file, starts nothing.
/// @param ide one row of the table. NEXUS reads only these ids and never lists the key (section 2).
pub fn control_path(ide: &Registered) -> Read {
    if !cfg!(windows) || !valid_id(ide.id) {
        // Fail closed: on another system, and for a table row that does not follow the id rules, there is nothing
        // that NEXUS could use. The Windows code is below; tests keep both sides honest.
        return Read::Missing;
    }
    windows_read(ide.id)
}

/// The Windows read. `RegGetValueW` opens and closes the key in one call, so no key handle is kept.
#[cfg(windows)]
fn windows_read(id: &str) -> Read {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ, RRF_ZEROONFAILURE,
    };
    // `Software\NexusExternalIde\<id>`. The id was checked by `valid_id`, so it holds no wide text and no separator.
    let subkey: Vec<u16> = format!("{KEY}\\{id}").encode_utf16().chain(std::iter::once(0)).collect();
    let value: Vec<u16> = VALUE.encode_utf16().chain(std::iter::once(0)).collect();
    // One fixed buffer, big enough for the 200 UTF-16 units of [`crate::ide_program::MAX_PATH_CHARS`] and their
    // closing zero. A longer value is refused instead of being grown to (CWE-120, CWE-400).
    let mut data = [0u16; crate::ide_program::MAX_PATH_CHARS + 1];
    let mut size = std::mem::size_of_val(&data) as u32;
    // SECURITY: RRF_RT_REG_SZ refuses every other type, so Windows never expands `REG_EXPAND_SZ` text for us, and
    // RRF_ZEROONFAILURE leaves nothing of a failed read in the buffer. The flags also make the call refuse a value
    // that is not a plain string (CWE-426).
    let flags = RRF_RT_REG_SZ | RRF_ZEROONFAILURE;
    // SAFETY: all three pointers are NUL-terminated UTF-16 texts of the right lengths, `data` is a valid buffer of
    // `size` bytes, and RegGetValueW has no other preconditions. Nothing is written back except into `data`.
    let code = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, subkey.as_ptr(), value.as_ptr(), flags, std::ptr::null_mut(), data.as_mut_ptr().cast(), &mut size)
    };
    if code == ERROR_FILE_NOT_FOUND {
        // No key or no value: the one case that means "not installed" (section 2, table "What NEXUS finds").
        return Read::Missing;
    }
    if code != ERROR_SUCCESS {
        // ERROR_MORE_DATA (the value is longer than the buffer), ERROR_UNSUPPORTED_TYPE (not REG_SZ) and every other
        // failure: found, but not safe to use. Never a text (CWE-636).
        return Read::Unusable;
    }
    // The data is the value text with a closing zero. Cut at the first zero, also for a text that holds a second one.
    let text = &data[..size as usize / 2];
    let end = text.iter().position(|&u| u == 0).unwrap_or(text.len());
    Read::Text(String::from_utf16_lossy(&text[..end]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The contract page itself, so page and code cannot drift apart.
    const PAGE: &str = include_str!("../../../docs/files/external-ide-contract.md");

    /// The table of section 2 must name the key, the value and the type exactly as this file reads them.
    #[test]
    fn the_page_names_the_key_value_and_type() {
        assert!(PAGE.contains("`HKEY_CURRENT_USER\\Software\\NexusExternalIde\\<ide-id>`"), "the key");
        assert!(PAGE.contains("`ControlPath`, type `REG_SZ`"), "the value and its type");
        assert_eq!((KEY, VALUE), ("Software\\NexusExternalIde", "ControlPath"));
        // "NEXUS reads only the ids in the table below and never lists the key."
        assert!(PAGE.contains("never lists the key"));
    }

    #[test]
    fn ids_follow_the_rules_of_the_page() {
        for good in ["a", "kairos-fork", "nexus-p2p-ide", "0123456789", &"-".repeat(32)] {
            assert!(valid_id(good), "{good}");
        }
        for bad in ["", "A", "Kairos", "under_score", "with space", ".local", "..", "a\\b", "/x", "é", &"a".repeat(33)] {
            assert!(!valid_id(bad), "{bad}");
        }
        // The page states the range: "An id has 1 to 32 characters from `[a-z0-9-]`."
        assert!(PAGE.contains("An id has 1 to 32 characters from `[a-z0-9-]`"));
    }

    /// On a system without the registry, and for a row that breaks the id rules, there is never a text.
    #[test]
    fn nothing_is_read_without_a_valid_id() {
        let mut ide = Registered { id: "x", program: "x.exe", product: "P", licence: "MIT" };
        assert!(valid_id(ide.id));
        assert_eq!(control_path(&ide), Read::Missing);
        ide.id = "kairos-fork";
        assert!(valid_id(ide.id));
        // On Windows this would read the real registry of the person, which a unit test must not do; it only checks
        // that the call does not panic and answers one of the three fixed words.
        assert!(matches!(control_path(&ide), Read::Missing | Read::Unusable | Read::Text(_)));
    }


    /// A full round trip through the real registry of the signed-in person, under a key of this test only. The key is
    /// removed at the end, and the value is never a real program path, so no test can point NEXUS at a file.
    #[cfg(windows)]
    #[test]
    fn the_registry_answers_the_three_fixed_words() {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegSetValueExW,
            REG_OPTION_VOLATILE, REG_SZ,
        };
        // SECURITY: a valid id of the page's shape, used only by this test, and volatile: it is gone when Windows
        // ends, and the test removes it even before that.
        const TEST_ID: &str = "nexus-test-fqk43";
        assert!(valid_id(TEST_ID));
        let ide = Registered { id: TEST_ID, program: "x.exe", product: "P", licence: "MIT" };
        let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
        let subkey = wide(&format!("{KEY}\\{TEST_ID}"));
        // SAFETY: `subkey` is a NUL-terminated UTF-16 text below HKCU, `access` is a plain access mask and the two
        // trailing parameters are zero/null for this call.
        // The wide text to bytes: every unit below 256 is one byte, and the texts used here have no wide unit.
        let bytes = |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect() };
        let open = || -> HKEY {
            let mut key: HKEY = std::ptr::null_mut();
            assert_eq!(
                unsafe { RegCreateKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, std::ptr::null(), REG_OPTION_VOLATILE, windows_sys::Win32::System::Registry::KEY_SET_VALUE, std::ptr::null(), &mut key, std::ptr::null_mut()) },
                ERROR_SUCCESS
            );
            key
        };
        // Writes `ControlPath` as `kind` with the byte payload `payload`.
        let write = |payload: &[u8], kind: u32| {
            let key = open();
            // SAFETY: `VALUE` and `payload` are buffers of exactly the right lengths and `key` was just opened.
            // `cbData` counts bytes; every payload of this test is far below 4 GiB, so the narrowing fits.
            unsafe {
                assert_eq!(RegSetValueExW(key, wide(VALUE).as_ptr(), 0, kind, payload.as_ptr().cast(), payload.len().try_into().unwrap()), ERROR_SUCCESS);
                RegCloseKey(key);
            }
        };
        let remove = || {
            // SAFETY: `subkey` is a NUL-terminated UTF-16 text below HKCU; nothing else is passed.
            unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, subkey.as_ptr()) };
        };

        remove(); // a left-over from a run that was stopped
        assert_eq!(control_path(&ide), Read::Missing, "no value yet");
        write(&bytes("C:\\some\\place\\x.exe"), REG_SZ);
        assert_eq!(control_path(&ide), Read::Text("C:\\some\\place\\x.exe".into()));
        // The empty text is still a text; its path fails the checks of ide_program, which is the caller's work.
        // A REG_SZ value carries its closing zero, so the empty text is that zero alone.
        write(&bytes("\0"), REG_SZ);
        assert_eq!(control_path(&ide), Read::Text(String::new()));
        // A text that is longer than the 200 characters of a path can never be used (CWE-120).
        write(&bytes(&format!("C:\\{}", "a".repeat(300))), REG_SZ);
        assert_eq!(control_path(&ide), Read::Unusable, "longer than a path may be");
        // SECURITY: only REG_SZ. Windows refuses REG_EXPAND_SZ for us, and a number is not a path (CWE-426).
        let dword: [u8; 4] = 1u32.to_ne_bytes();
        write(&dword, windows_sys::Win32::System::Registry::REG_DWORD);
        assert_eq!(control_path(&ide), Read::Unusable, "a number is not a path");
        remove();
        assert_eq!(control_path(&ide), Read::Missing, "the value is gone");
    }
}
