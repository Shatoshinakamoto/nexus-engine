//! File: claude-rust/core/src/ide_choice.rs
//!
//! Purpose: "Choose your IDE" (plan row FQK-3; sections 4.1 to 4.3 of
//!          docs/roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md): the stored choice, what NEXUS finds on this computer, and
//!          what the two tiles may offer. crate::ide_bridge asks the person and calls this file.
//! Inputs:  `<app data>/ide-choice.json` (untrusted: any program of the person can edit it), the person's folder.
//! Outputs: the state of the tiles as JSON; the checked program that Open may start.
//! Security controls:
//!  - The choice lives in its own file that only the person can read. No settings document, settings bundle, share
//!    code, board, hand-off folder or environment variable reads or writes it (NIST SP 800-53 AC-3, CWE-862).
//!  - Everything that does not fit reads as the default, our own IDE. A damaged file is reported, never repaired in
//!    silence.
//!  - Looking for an IDE only looks at files and starts nothing.
//!  - An approval covers one path and the SHA-256 of the file at that path (CWE-367).
//!  - A second IDE is offered only in test builds ([`external_ide::tile_allowed`]).
//! Dependencies: serde, serde_json; crate::fsutil for private files; crate::ide_program for the file checks.
//! Origin: our own code, written from our plan.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::external_ide;
use crate::fsutil::{ensure_private_dir, read_text_capped, write_file_atomic};
use crate::ide_program::{self, Checked, Problem};
use crate::ide_registry;

/// Our own IDE, the default.
pub const NEXUS_P2P_IDE: &str = "nexus-p2p-ide";
/// The original Kairos of haelyra (plan row FQK-4), shown only in test builds.
pub const KAIROS: &str = "kairos";
/// Program file of our own IDE: the package name in `app/src-tauri/Cargo.toml` of nexus-p2p-ide.
pub const PROGRAM: &str = if cfg!(windows) { "p2p-ide.exe" } else { "p2p-ide" };
/// Name of the choice file in the app data folder.
pub const FILE: &str = "ide-choice.json";
/// Largest choice file that is read (CWE-400).
const MAX_FILE: usize = 16 * 1024;

/// The stored file, version 1.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Stored {
    pub version: u32,
    /// Id of the chosen IDE; every unknown value reads as [`NEXUS_P2P_IDE`].
    #[serde(default)]
    pub chosen: String,
    /// The switch "Show other IDEs (experimental)".
    #[serde(default)]
    pub show_other: bool,
    /// Program of our own IDE that the person picked in the system file dialog.
    #[serde(default)]
    pub program: Option<String>,
    /// The program that the person allowed NEXUS to start.
    #[serde(default)]
    pub approved: Option<Approved>,
}

/// One allowed program: this file, at this place.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Approved {
    pub path: String,
    pub sha256: String,
}

/// The choice as it is used, plus whether the file on disk could not be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub stored: Stored,
    pub damaged: bool,
}

/// Loads the choice. A missing file is the default. A file that is too large, unreadable or not valid is the default
/// too, and `damaged` says so.
/// @param dir the app data folder. @param others whether this build may show a second IDE.
pub fn load(dir: &Path, others: bool) -> Choice {
    let read = read_text_capped(&dir.join(FILE), MAX_FILE);
    let parsed = match &read {
        Ok(None) => Some(Stored::default()),
        Ok(Some(text)) => serde_json::from_str::<Stored>(text).ok().filter(|s| s.version == 1),
        Err(_) => None,
    };
    let damaged = parsed.is_none();
    let mut stored = parsed.unwrap_or_default();
    stored.version = 1;
    // SECURITY: outside test builds the switch and the second IDE do not exist, whatever the file says (CM-7).
    stored.show_other &= others;
    if !(stored.show_other && stored.chosen == KAIROS) {
        stored.chosen = NEXUS_P2P_IDE.into();
    }
    Choice { stored, damaged }
}

/// Saves the choice, readable by the person only.
/// @returns a fixed sentence when it could not be saved.
pub fn save(dir: &Path, stored: &Stored) -> Result<(), &'static str> {
    const FAILED: &str = "NEXUS could not save your choice.";
    ensure_private_dir(dir).map_err(|_| FAILED)?;
    let text = serde_json::to_vec_pretty(stored).map_err(|_| FAILED)?;
    let path = dir.join(FILE);
    write_file_atomic(&path, &text).map_err(|_| FAILED)?;
    // SECURITY: Windows has no file modes; the access list is set to this person only (CWE-732).
    #[cfg(windows)]
    crate::winacl::restrict_to_owner(&path).map_err(|_| FAILED)?;
    Ok(())
}

/// The place where the installer of our own IDE puts the program (nexus-p2p-ide `tauri.conf.json`: product name
/// "NEXUS P2P IDE", an installer for one person on Windows, a package for the whole system on Linux). None where the
/// IDE has no installer that was tried.
pub fn usual_place(home: &Path) -> Option<PathBuf> {
    if cfg!(windows) {
        Some(home.join("AppData").join("Local").join("NEXUS P2P IDE").join(PROGRAM))
    } else if cfg!(target_os = "linux") {
        Some(Path::new("/usr/bin").join(PROGRAM))
    } else {
        None
    }
}

/// The program of our own IDE that this choice names. A picked program always wins: when it is gone, NEXUS says so
/// and never falls back to another file in silence.
pub fn program_path(stored: &Stored, usual: Option<PathBuf>) -> Option<PathBuf> {
    stored.program.as_ref().map(PathBuf::from).or(usual)
}

/// Runs the file checks for our own IDE. Starts nothing.
pub fn check_program(stored: &Stored, usual: Option<PathBuf>, home: &Path) -> Result<Checked, Problem> {
    let path = program_path(stored, usual).ok_or(Problem::NotFound)?;
    ide_program::check(&path, PROGRAM, home)
}

/// True when the person has already allowed exactly this file at exactly this place.
pub fn is_approved(stored: &Stored, path: &str, sha256: &str) -> bool {
    stored.approved.as_ref().is_some_and(|a| a.path == path && a.sha256 == sha256)
}

/// What the page shows: fixed state words plus the path that was looked at. Starts nothing.
/// @param others whether this build may show a second IDE. @param admin whether NEXUS has administrator rights.
pub fn status(choice: &Choice, usual: Option<PathBuf>, home: &Path, others: bool, admin: bool) -> Value {
    let stored = &choice.stored;
    let path = program_path(stored, usual.clone()).map(|p| p.to_string_lossy().into_owned());
    let (state, reason) = match check_program(stored, usual, home) {
        Ok(_) => ("found", None),
        Err(Problem::NotFound) => ("notFound", None),
        Err(p) => ("unsafe", Some(p.text())),
    };
    let ours = stored.chosen == NEXUS_P2P_IDE;
    let mut tiles = vec![json!({
        "id": NEXUS_P2P_IDE,
        "chosen": ours,
        "canChoose": !ours,
        "state": state,
        "reason": reason,
        "path": path,
        "picked": stored.program.is_some(),
        // Open works only for the chosen IDE, and never with administrator rights (CWE-250).
        "canOpen": ours && state == "found" && !admin,
    })];
    if stored.show_other {
        tiles.push(kairos_tile(stored, home));
    }
    json!({
        "chosen": stored.chosen,
        "damaged": choice.damaged,
        "admin": admin,
        "othersAllowed": others,
        "showOther": stored.show_other,
        "tiles": tiles,
    })
}

/// The Kairos tile: on Windows whether its command file lies at the default place, elsewhere "unknown", because
/// looking for it there is not built yet (row FQK-4). NEXUS never starts it, so `canOpen` is always false, and on
/// Windows it cannot be chosen (plan 4.1).
///
/// When a build has the contract's registry reader (FQK-43) and a row is registered, the state and the path come
/// from the registry value instead: the file itself is only checked at the start, never here, so this reads the
/// registry and does not look at the file. Without a registered row, and before the names of section 2 are
/// approved, the tile stays as it was.
fn kairos_tile(stored: &Stored, home: &Path) -> Value {
    let chosen = stored.chosen == KAIROS;
    let (state, path) = if cfg!(windows) && !external_ide::REGISTERED.is_empty() {
        // FQK-43: the registry value is the only place to look. The text is not checked here; the check runs
        // when the person presses Open, and "Installed, not checked yet" is the state until then.
        let row = &external_ide::REGISTERED[0];
        match ide_registry::control_path(row) {
            ide_registry::Read::Missing => ("notFound", Value::Null),
            ide_registry::Read::Unusable => ("unsafe", Value::Null),
            ide_registry::Read::Text(p) => ("found", json!(p)),
        }
    } else if !stored.show_other {
        ("notShowing", Value::Null)
    } else if plain_file_below(home, &external_ide::KAIROS_WINDOWS_COMMAND) {
        ("commandFound", Value::Null)
    } else {
        ("notFound", Value::Null)
    };
    json!({
        "id": KAIROS,
        "chosen": chosen,
        "canChoose": !chosen && !cfg!(windows),
        "state": state,
        "reason": Value::Null,
        "path": path,
        "picked": false,
        "canOpen": false,
    })
}

/// True when `home`/`parts` is a plain file and nothing on the way below `home` is a link.
/// Security: only file data is read, never the content (CWE-59).
fn plain_file_below(home: &Path, parts: &[&str]) -> bool {
    let mut path = home.to_path_buf();
    parts.iter().enumerate().all(|(i, part)| {
        path.push(part);
        std::fs::symlink_metadata(&path).is_ok_and(|m| {
            !ide_program::is_link(&m) && if i + 1 == parts.len() { m.is_file() } else { m.is_dir() }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ide_program::tests::TempFolder;
    use std::fs;

    fn stored(chosen: &str, show_other: bool) -> Stored {
        Stored { version: 1, chosen: chosen.into(), show_other, ..Stored::default() }
    }

    #[test]
    fn a_new_profile_and_every_odd_file_read_as_our_own_ide() {
        let t = TempFolder::new("choice");
        let fresh = load(&t.0, true);
        assert_eq!((fresh.stored.chosen.as_str(), fresh.damaged), (NEXUS_P2P_IDE, false));
        for (text, damaged) in [
            ("", true),
            ("{", true),
            ("[]", true),
            (r#"{"version":2,"chosen":"kairos","showOther":true}"#, true),
            (r#"{"version":1,"chosen":"kairos","showOther":true,"extra":1}"#, true),
            (r#"{"version":1,"chosen":"other","showOther":true}"#, false),
            (r#"{"version":1,"chosen":"kairos","showOther":false}"#, false),
            (r#"{"version":1}"#, false),
        ] {
            fs::write(t.0.join(FILE), text).unwrap();
            let c = load(&t.0, true);
            assert_eq!((c.stored.chosen.as_str(), c.damaged), (NEXUS_P2P_IDE, damaged), "{text}");
        }
        fs::write(t.0.join(FILE), " ".repeat(MAX_FILE + 1)).unwrap();
        assert!(load(&t.0, true).damaged);
    }

    #[test]
    fn a_public_build_has_no_second_ide_whatever_the_file_says() {
        let t = TempFolder::new("gate");
        save(&t.0, &stored(KAIROS, true)).unwrap();
        assert_eq!(load(&t.0, true).stored.chosen, KAIROS);
        let public = load(&t.0, false);
        assert_eq!((public.stored.chosen.as_str(), public.stored.show_other), (NEXUS_P2P_IDE, false));
        let s = status(&public, None, &t.0, false, false);
        assert_eq!(s["tiles"].as_array().unwrap().len(), 1);
        assert_eq!((&s["othersAllowed"], &s["showOther"]), (&json!(false), &json!(false)));
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let t = TempFolder::new("private");
        let dir = t.0.join("data");
        save(&dir, &stored(NEXUS_P2P_IDE, false)).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&dir), mode(&dir.join(FILE))), (0o700, 0o600));
    }

    #[test]
    fn open_is_offered_only_for_a_found_chosen_ide_without_admin_rights() {
        let t = TempFolder::new("offer");
        let program = t.0.join(PROGRAM);
        let usual = || Some(program.clone());
        let tile = |c: &Choice, admin: bool| status(c, usual(), &t.0, true, admin)["tiles"][0].clone();
        let ours = Choice { stored: stored(NEXUS_P2P_IDE, true), damaged: false };
        assert_eq!((&tile(&ours, false)["state"], &tile(&ours, false)["canOpen"]), (&json!("notFound"), &json!(false)));
        fs::write(&program, "x").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(tile(&ours, false)["state"], "unsafe", "no run permission");
            assert_eq!(tile(&ours, false)["reason"], Problem::NotAProgram.text());
            fs::set_permissions(&t.0, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let got = tile(&ours, false);
        assert_eq!((&got["state"], &got["canOpen"], &got["canChoose"]), (&json!("found"), &json!(true), &json!(false)));
        assert_eq!(tile(&ours, true)["canOpen"], false, "administrator rights");
        let other = Choice { stored: stored(KAIROS, true), damaged: false };
        let got = tile(&other, false);
        assert_eq!((&got["state"], &got["canOpen"], &got["canChoose"]), (&json!("found"), &json!(false), &json!(true)));
    }

    #[test]
    fn a_picked_program_that_is_gone_is_not_replaced_by_the_usual_one() {
        let t = TempFolder::new("picked");
        let usual = t.0.join(PROGRAM);
        fs::write(&usual, "x").unwrap();
        let gone = t.0.join("gone").join(PROGRAM).to_string_lossy().into_owned();
        let mut s = stored(NEXUS_P2P_IDE, false);
        s.program = Some(gone.clone());
        assert_eq!(check_program(&s, Some(usual.clone()), &t.0).unwrap_err(), Problem::NotFound);
        let tile = status(&Choice { stored: s, damaged: false }, Some(usual), &t.0, true, false)["tiles"][0].clone();
        assert_eq!((&tile["state"], &tile["path"], &tile["picked"]), (&json!("notFound"), &json!(gone), &json!(true)));
    }

    #[test]
    fn an_approval_covers_one_file_at_one_place() {
        let mut s = stored(NEXUS_P2P_IDE, false);
        assert!(!is_approved(&s, "/a", "1"));
        s.approved = Some(Approved { path: "/a".into(), sha256: "1".into() });
        assert!(is_approved(&s, "/a", "1"));
        assert!(!is_approved(&s, "/b", "1"));
        assert!(!is_approved(&s, "/a", "2"));
    }

    #[test]
    fn the_kairos_tile_never_offers_open() {
        let t = TempFolder::new("kairos");
        for chosen in [NEXUS_P2P_IDE, KAIROS] {
            let c = Choice { stored: stored(chosen, true), damaged: false };
            let tile = status(&c, None, &t.0, true, false)["tiles"][1].clone();
            assert_eq!((&tile["id"], &tile["canOpen"]), (&json!(KAIROS), &json!(false)));
            assert_eq!(tile["state"], if cfg!(windows) { "notFound" } else { "unknown" });
        }
    }

    #[test]
    fn the_command_file_counts_only_as_a_plain_file_without_links() {
        let t = TempFolder::new("command");
        let parts = external_ide::KAIROS_WINDOWS_COMMAND;
        assert!(!plain_file_below(&t.0, &parts));
        let dir = t.0.join(parts[0]).join(parts[1]);
        fs::create_dir_all(dir.join(parts[2])).unwrap();
        assert!(!plain_file_below(&t.0, &parts), "a folder with that name");
        fs::remove_dir(dir.join(parts[2])).unwrap();
        fs::write(dir.join(parts[2]), "").unwrap();
        assert!(plain_file_below(&t.0, &parts));
        #[cfg(unix)]
        {
            let real = t.0.join("real");
            fs::rename(t.0.join(parts[0]), &real).unwrap();
            std::os::unix::fs::symlink(&real, t.0.join(parts[0])).unwrap();
            assert!(!plain_file_below(&t.0, &parts), "a link on the way");
        }
    }
}
