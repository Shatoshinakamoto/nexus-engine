//! File: claude-rust/core/src/window_rules.rs
//!
//! Purpose: the rules the Tauri window applies before it lets anything happen: which pages the window may show,
//! which address may call the bridge, which downloads it may save and under what name. Kept here, without
//! Tauri, so they are unit-tested without a display. Counterpart of claude-electron `src/main/ui-files.ts`
//! (`isAppUrl`, `safeDownloadName`) and the guards in its `main.ts`.
//! Inputs: URLs reported by the web view (navigation, IPC sender, download) and the file name a page suggests
//!         for a download: all untrusted.
//! Outputs: yes/no decisions and a cleaned destination path.
//! Security:
//!  - The app origin is compared exactly (scheme, host and port), never by prefix, and URLs with user
//!    information are refused, so `tauri://localhost.evil.example` or `tauri://x@localhost` never pass
//!    (CWE-346 origin validation, CWE-601).
//!  - The window may show only the app's own pages, plus `blob:` URLs the app page itself created (the settings
//!    export download); everything else is refused (plan section 9.4, OWASP ASVS V14.5).
//!  - Download names lose path separators, control characters, characters Windows reserves and leading dots,
//!    are shortened, never name a Windows device, and never replace an existing file (CWE-22, CWE-73).
//!
//! Dependencies: url (WHATWG parsing, the same rules as the TypeScript `URL` class), crate::js (UTF-16 lengths).

use std::path::{Path, PathBuf};

use url::Url;

use crate::js::{js_trim, utf16_prefix};

/// Origins Tauri serves the bundled UI from: `tauri://localhost` on Linux and macOS, `http://tauri.localhost`
/// on Windows (`https://` when the HTTPS scheme option is on).
pub const APP_ORIGINS: [&str; 3] = [
    "tauri://localhost",
    "http://tauri.localhost",
    "https://tauri.localhost",
];

/// File name used when a suggested name cleans down to nothing (the same fallback as claude-electron).
pub const FALLBACK_DOWNLOAD_NAME: &str = "nexus-desktop-export.json";
/// Longest download name kept, in UTF-16 code units (JavaScript `slice(0, 100)` in claude-electron).
const MAX_DOWNLOAD_NAME: usize = 100;
/// How many " (n)" variants are tried before a download is refused rather than overwrite anything.
const MAX_NAME_VARIANTS: u32 = 999;

/// `scheme://host[:port]` of a URL that has a host, or None (opaque URLs such as `data:` or `blob:`).
/// URLs that carry a user name or password have no acceptable origin.
fn origin_of(u: &Url) -> Option<String> {
    if !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    let host = u.host_str()?;
    Some(format!(
        "{}://{}{}",
        u.scheme(),
        host,
        u.port().map(|p| format!(":{p}")).unwrap_or_default()
    ))
}

/// True when `origin` is the app's own origin, or the development server's in a development build.
fn is_app_origin(origin: &str, dev_origin: Option<&str>) -> bool {
    // SECURITY: exact string match against a fixed list, never a prefix or suffix test (CWE-346).
    APP_ORIGINS.contains(&origin) || dev_origin.is_some_and(|d| d == origin)
}

/// True when `url` is a page of this app.
/// @param url any URL text (untrusted).
/// @param dev_origin the Vite dev-server origin, only in development builds; None in release builds.
pub fn is_app_page(url: &str, dev_origin: Option<&str>) -> bool {
    Url::parse(url)
        .ok()
        .and_then(|u| origin_of(&u))
        .is_some_and(|o| is_app_origin(&o, dev_origin))
}

/// True when `url` is a `blob:` URL created by a page of this app (`blob:tauri://localhost/<uuid>`).
pub fn is_app_blob(url: &str, dev_origin: Option<&str>) -> bool {
    let Ok(u) = Url::parse(url) else { return false };
    if u.scheme() != "blob" {
        return false;
    }
    // A blob URL's path is the URL of the page that created it, followed by the blob's id.
    is_app_page(u.path(), dev_origin)
}

/// The navigation rule of the app window: its own pages, and blob URLs its pages made (a download of the
/// settings export goes through this check before the download handler sees it). Everything else is refused.
pub fn navigation_allowed(url: &str, dev_origin: Option<&str>) -> bool {
    is_app_page(url, dev_origin) || is_app_blob(url, dev_origin)
}

/// The download rule: only blob URLs made by the app page (the settings export). Nothing on the network or on
/// disk can be downloaded through the window.
pub fn download_allowed(url: &str, dev_origin: Option<&str>) -> bool {
    is_app_blob(url, dev_origin)
}

/// Windows device names, which cannot be used as file names even with an extension.
fn is_windows_device_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit())
}

/// A file name that is safe to create in the Downloads folder.
/// Same rules as claude-electron `safeDownloadName` (runs of control characters and `<>:"/\|?*` become one `_`,
/// leading dots are removed, the result is trimmed and cut to 100 UTF-16 units), plus: Windows device names get
/// a leading `_`, and trailing dots and spaces are removed (Windows would drop them silently).
/// @param name the name the page suggested (untrusted).
/// @returns a non-empty name without path separators.
pub fn safe_download_name(name: &str) -> String {
    let mut cleaned = String::with_capacity(name.len());
    let mut in_run = false;
    for c in name.chars() {
        // SECURITY: no separator, drive colon or control character survives, so the name stays one path
        // component inside the Downloads folder (CWE-22).
        let bad = c < '\u{20}'
            || c == '\u{7f}'
            || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*');
        if bad {
            if !in_run {
                cleaned.push('_');
            }
            in_run = true;
        } else {
            cleaned.push(c);
            in_run = false;
        }
    }
    let cleaned = cleaned.trim_start_matches('.');
    let cleaned = utf16_prefix(js_trim(cleaned), MAX_DOWNLOAD_NAME);
    let cleaned = cleaned.trim_end_matches(['.', ' ']);
    if cleaned.is_empty() {
        return FALLBACK_DOWNLOAD_NAME.to_string();
    }
    if is_windows_device_name(cleaned) {
        return format!("_{cleaned}");
    }
    cleaned.to_string()
}

/// Where a download is saved: `dir/<safe name>`, or `dir/<stem> (n).<ext>` when that file exists. Never an
/// existing file.
/// @param dir the person's Downloads folder.
/// @param suggested the name the page suggested (cleaned here).
/// @returns None when no free name was found among 1,000 variants.
pub fn download_target(dir: &Path, suggested: &str) -> Option<PathBuf> {
    let name = safe_download_name(suggested);
    let first = dir.join(&name);
    // `symlink_metadata` also sees a dangling link, which `exists()` would report as free.
    if std::fs::symlink_metadata(&first).is_err() {
        return Some(first);
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name.as_str(), ""),
    };
    (1..=MAX_NAME_VARIANTS)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|p| std::fs::symlink_metadata(p).is_err())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEV: Option<&str> = Some("http://127.0.0.1:5173");

    #[test]
    fn only_the_app_origin_is_an_app_page() {
        for ok in [
            "tauri://localhost",
            "tauri://localhost/",
            "tauri://localhost/index.html#/settings",
            "http://tauri.localhost/assets/x.js",
            "https://tauri.localhost/",
        ] {
            assert!(is_app_page(ok, None), "{ok}");
        }
        for bad in [
            "tauri://localhost.evil.example/",
            "tauri://evil.example/",
            "tauri://user@localhost/",
            "tauri://localhost:8080/",
            "http://tauri.localhost.evil.example/",
            "https://example.com/",
            "about:blank",
            "data:text/html,<p>x</p>",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://127.0.0.1:5173/",
            "",
            "not a url",
        ] {
            assert!(!is_app_page(bad, None), "{bad}");
        }
        assert!(is_app_page("http://127.0.0.1:5173/src/main.tsx", DEV));
        assert!(!is_app_page("http://127.0.0.1:5174/", DEV));
        assert!(!is_app_page("http://localhost:5173/", DEV));
    }

    #[test]
    fn blob_urls_count_only_when_the_app_made_them() {
        let id = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
        assert!(is_app_blob(&format!("blob:tauri://localhost/{id}"), None));
        assert!(is_app_blob(
            &format!("blob:http://tauri.localhost/{id}"),
            None
        ));
        assert!(!is_app_blob(
            &format!("blob:https://example.com/{id}"),
            None
        ));
        assert!(!is_app_blob(
            &format!("blob:tauri://localhost.evil.example/{id}"),
            None
        ));
        assert!(!is_app_blob(&format!("tauri://localhost/{id}"), None));
        assert!(!is_app_blob("blob:", None));
        assert!(!is_app_blob("blob:null/abc", None));
        assert!(is_app_blob(
            &format!("blob:http://127.0.0.1:5173/{id}"),
            DEV
        ));
        assert!(!is_app_blob(
            &format!("blob:http://127.0.0.1:5173/{id}"),
            None
        ));
    }

    #[test]
    fn navigation_and_downloads_follow_the_same_origins() {
        let blob = "blob:tauri://localhost/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
        assert!(navigation_allowed("tauri://localhost/index.html", None));
        assert!(navigation_allowed(blob, None));
        assert!(!navigation_allowed("https://ollama.com/download", None));
        assert!(!navigation_allowed("about:blank", None));
        assert!(download_allowed(blob, None));
        assert!(
            !download_allowed("tauri://localhost/index.html", None),
            "only blobs"
        );
        assert!(!download_allowed("https://example.com/installer.exe", None));
        assert!(!download_allowed("data:application/json,{}", None));
    }

    #[test]
    fn download_names_match_the_electron_rules() {
        // The cases of claude-electron test/ipc-ui-files.test.ts.
        assert_eq!(
            safe_download_name("nexus-desktop-settings.json"),
            "nexus-desktop-settings.json"
        );
        assert_eq!(safe_download_name("../../.bashrc"), "_.._.bashrc");
        assert_eq!(safe_download_name("..\\..\\x.json"), "_.._x.json");
        assert_eq!(safe_download_name("a\u{0}b\nc.json"), "a_b_c.json");
        assert_eq!(safe_download_name("..."), FALLBACK_DOWNLOAD_NAME);
        assert!(safe_download_name(&"x".repeat(500)).len() <= 100);
        // Additions for files written directly into the Downloads folder.
        assert_eq!(safe_download_name("CON.json"), "_CON.json");
        assert_eq!(safe_download_name("lpt1"), "_lpt1");
        assert_eq!(safe_download_name("COM10.json"), "COM10.json");
        assert_eq!(safe_download_name("report. . "), "report");
        assert_eq!(safe_download_name("C:\\Windows\\x"), "C_Windows_x");
        assert_eq!(safe_download_name(""), FALLBACK_DOWNLOAD_NAME);
        assert_eq!(safe_download_name("ok 😀.json"), "ok 😀.json");
    }

    #[test]
    fn downloads_never_replace_a_file() {
        let dir = std::env::temp_dir().join(format!("nexus-window-rules-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let first = download_target(&dir, "settings.json").unwrap();
        assert_eq!(first, dir.join("settings.json"));
        std::fs::write(&first, b"{}").unwrap();
        let second = download_target(&dir, "settings.json").unwrap();
        assert_eq!(second, dir.join("settings (1).json"));
        std::fs::write(&second, b"{}").unwrap();
        assert_eq!(
            download_target(&dir, "settings.json").unwrap(),
            dir.join("settings (2).json")
        );
        assert_eq!(
            download_target(&dir, "../settings.json").unwrap(),
            dir.join("_settings.json"),
            "a cleaned name stays inside the folder"
        );
        #[cfg(unix)]
        {
            // A dangling link is not a free name.
            std::os::unix::fs::symlink(dir.join("missing"), dir.join("link.json")).unwrap();
            assert_eq!(
                download_target(&dir, "link.json").unwrap(),
                dir.join("link (1).json")
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
