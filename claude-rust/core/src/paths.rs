//! File: claude-rust/core/src/paths.rs
//!
//! Purpose: the layout of NEXUS Desktop's data folder (plan section 4.2), the bundle id it is named after, and
//! the `--nexus-data-dir=<absolute path>` switch for portable use and tests. Port of claude-electron
//! `src/main/paths.ts`.
//! Inputs: the data root chosen at start-up (Tauri's app data folder, named after the bundle id) or the switch.
//! Outputs: absolute paths for every store.
//! Security:
//!  - Every store lives inside one owner-only folder created by [`ensure_layout`] (CWE-276, NIST AC-3); no path
//!    is ever built from window input.
//!  - The universal app and the two preview variants use different bundle ids and therefore different folders, so
//!    two apps never append to one hash-chained activity log (plan section 4.2); settings move over only through
//!    the first-run import, which shows and confirms what it takes.
//!  - The switch accepts absolute paths only, so the data folder never depends on the working folder (CWE-427).
//!  - Unlike the Electron variant there is no `vault-key.bin`: the vault and key-store keys live in the
//!    operating system's key store itself (see crate::keystore).
//!
//! Dependencies: std::path, crate::fsutil.

use std::io;
use std::path::{Path, PathBuf};

use crate::fsutil::{ensure_private_dir, lexical_normalize};

/// Reverse-DNS id of the universal NEXUS Desktop (plan section 11.2 step N2, 2026-11-24): data folder name,
/// key-store service name, Windows AppUserModelID. Neutral, so it outlives the two preview variants.
pub const BUNDLE_ID: &str = "dev.nexusengine.nexus-desktop";
/// The Rust preview's id: its data folder is the first one the first-run wizard offers to import from.
pub const RUST_PREVIEW_BUNDLE_ID: &str = "dev.nexusengine.claude-rust";
pub const RUST_PREVIEW_APP_NAME: &str = "NEXUS Desktop (Rust preview)";
/// Name shown in titles and dialogs.
pub const PRODUCT_NAME: &str = "NEXUS Desktop";
/// The Electron variant: its data folder name, and how the first-run wizard names it when offering to import its
/// settings (plan section 5.5). Both variants are called NEXUS Desktop, so the wizard adds which one.
pub const OTHER_BUNDLE_ID: &str = "dev.nexusengine.claude-electron";
pub const OTHER_APP_NAME: &str = "NEXUS Desktop (Electron version)";
/// Command-line switch for a portable or test data folder.
pub const DATA_DIR_SWITCH: &str = "--nexus-data-dir=";

/// Paths of every store under one data root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataLayout {
    pub root: PathBuf,
    /// `claude-desktop.json`, the settings file.
    pub config: PathBuf,
    /// The last saved versions of the settings file.
    pub config_history: PathBuf,
    /// `audit.jsonl`, the hash-chained activity log (archives next to it).
    pub audit: PathBuf,
    /// `secrets.json`: encrypted key-store values (the key itself is in the OS key store).
    pub secrets: PathBuf,
    /// One `<slot>.enc` file per vault slot.
    pub vault_dir: PathBuf,
    /// Service databases and `pids.json`.
    pub services_dir: PathBuf,
    /// What the orphan check needs at the next launch.
    pub pids: PathBuf,
    /// `<service>.log` files.
    pub logs_dir: PathBuf,
    /// Support bundles written by Help › Diagnostics.
    pub diagnostics_dir: PathBuf,
    /// The window's own web storage (WebKitGTK / WebView2 profile), kept inside the owner-only folder.
    pub webview_dir: PathBuf,
}

/// Paths of every store under `root`.
pub fn layout(root: &Path) -> DataLayout {
    DataLayout {
        root: root.to_path_buf(),
        config: root.join("claude-desktop.json"),
        config_history: root.join("config-history"),
        audit: root.join("audit.jsonl"),
        secrets: root.join("secrets.json"),
        vault_dir: root.join("vault"),
        services_dir: root.join("services"),
        pids: root.join("services").join("pids.json"),
        logs_dir: root.join("logs"),
        diagnostics_dir: root.join("diagnostics"),
        webview_dir: root.join("webview"),
    }
}

/// Creates the root and every sub-folder with owner-only permissions.
pub fn ensure_layout(l: &DataLayout) -> io::Result<()> {
    ensure_private_dir(&l.root)?;
    for dir in [
        &l.config_history,
        &l.vault_dir,
        &l.services_dir,
        &l.logs_dir,
        &l.diagnostics_dir,
        &l.webview_dir,
    ] {
        ensure_private_dir(dir)?;
    }
    Ok(())
}

/// The data folder named by `--nexus-data-dir=<absolute path>`, cleaned up lexically.
/// @param args the process arguments (the program name included or not).
/// @returns None when the switch is missing, empty or relative (the default folder is used then).
pub fn data_dir_from_args<I, S>(args: I) -> Option<PathBuf>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    // The last occurrence wins, as with Chromium switches.
    let value = args
        .into_iter()
        .filter_map(|a| a.as_ref().strip_prefix(DATA_DIR_SWITCH).map(str::to_string))
        .last()?;
    let path = PathBuf::from(value);
    // SECURITY: absolute only, so the data folder never depends on the working folder (CWE-427).
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return None;
    }
    Some(lexical_normalize(&path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::test_os::abs;

    #[test]
    fn switch_must_be_absolute() {
        assert_eq!(
            data_dir_from_args(["app", "--nexus-data-dir=relative/x"]),
            None
        );
        assert_eq!(data_dir_from_args(["app", "--nexus-data-dir="]), None);
        assert_eq!(data_dir_from_args(["app"]), None);
        // `/tmp/a/../b` on Linux and macOS, `C:\tmp\a\..\b` on Windows.
        let switch = format!("--nexus-data-dir={}", abs("/tmp/a/../b"));
        assert_eq!(
            data_dir_from_args(["app", switch.as_str()]),
            Some(PathBuf::from(abs("/tmp/b")))
        );
        // On Windows a path without a drive letter depends on the current drive, so it is not absolute there.
        if cfg!(windows) {
            assert_eq!(data_dir_from_args(["app", "--nexus-data-dir=/tmp/b"]), None);
        }
    }

    #[test]
    fn layout_stays_inside_the_root() {
        let l = layout(Path::new("/data"));
        for p in [
            &l.config,
            &l.config_history,
            &l.audit,
            &l.secrets,
            &l.vault_dir,
            &l.pids,
            &l.logs_dir,
            &l.diagnostics_dir,
            &l.webview_dir,
        ] {
            assert!(p.starts_with("/data"), "{p:?}");
        }
    }
}
