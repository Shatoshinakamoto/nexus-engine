//! File: claude-rust/core/src/model_import.rs
//! Purpose: import local model files into the NEXUS models folder (plan NTI-128, the counterpart of LM Studio's
//!          documented `lms import`): a GGUF or safetensors file the person chose in the native file dialog is
//!          copied, hard-linked or moved to `<models>/imported/<publisher>/<model>/<file>`, where Models › Files
//!          and the Model Workshop find it like a Discover download.
//! Inputs: absolute paths from the operating system's file dialog (produced by the OS, still untrusted: a path
//!         can be a link, a device or a file of the wrong type); publisher / model names from the window
//!         (untrusted, optional); the mode.
//! Outputs: a checked plan per file (shown in the native confirmation), then the imported file and, for copies,
//!          its SHA-256.
//! Security:
//!  - Only regular files: a chosen path that is a symbolic link is refused, and the opened file must be the same
//!    file that was checked (device and inode on Unix), so a swap between check and use is caught (CWE-59, CWE-61,
//!    CWE-367).
//!  - Allow-listed types by content, not name alone: GGUF needs the `GGUF` magic; safetensors needs a sane header
//!    length followed by `{` (CWE-434). Pickle formats are never imported (CWE-502).
//!  - Destination names come from allow-listed parts only (the Hub repository pattern and file-name check) and
//!    stay under `<models>/imported` (CWE-22); an existing file is never overwritten.
//!  - Copies go to a temporary name in the destination folder and are renamed into place when complete, so a
//!    stopped import leaves no half file under the final name; at most [`MAX_FILES`] files per import (CWE-400).
//!  - Nothing is executed or loaded here; the bridge asks for a native confirmation that names every file, the
//!    destination and the mode before [`execute`] runs, and writes the activity log.
//!
//! Dependencies: std, sha2, crate::hub (RepoId, check_repo_path).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::hub::{check_repo_path, RepoId};

/// Most files one import may take.
pub const MAX_FILES: usize = 16;
/// Largest file imported (4 TiB).
pub const MAX_FILE_BYTES: u64 = 4 << 40;
/// Largest safetensors header accepted (the format itself caps it at 100 MB).
const MAX_ST_HEADER: u64 = 100_000_000;
/// Default publisher when the person names none.
pub const DEFAULT_PUBLISHER: &str = "local";

/// How a file is brought in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Copy (the original stays; uses disk space).
    Copy,
    /// Hard link (same file, no extra space; same drive only).
    Link,
    /// Move (the original leaves its folder; same drive only).
    Move,
}

impl Mode {
    /// Reads `copy` (default), `link` or `move`.
    pub fn parse(s: Option<&str>) -> Option<Mode> {
        match s.unwrap_or("copy") {
            "copy" | "" => Some(Mode::Copy),
            "link" => Some(Mode::Link),
            "move" => Some(Mode::Move),
            _ => None,
        }
    }

    /// Words for the confirmation dialog.
    pub fn describe(self) -> &'static str {
        match self {
            Mode::Copy => "Copied: the original file stays where it is.",
            Mode::Link => "Hard-linked: the same file appears in both folders and uses no extra space.",
            Mode::Move => "Moved: the file leaves its current folder.",
        }
    }
}

/// One checked file, ready to import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Planned {
    pub src: PathBuf,
    pub dest: PathBuf,
    /// `gguf` or `safetensors`.
    pub format: &'static str,
    pub size: u64,
    /// `<publisher>/<model>`.
    pub repo: String,
    #[cfg(unix)]
    ident: (u64, u64),
}

/// A model name built from a file stem: allowed characters kept, others become `-`, trimmed, at most 96.
fn name_from_stem(stem: &str) -> String {
    let s: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(96)
        .collect();
    let s = s.trim_matches(|c| c == '-' || c == '.').to_string();
    if s.is_empty() || s.contains("..") {
        "model".into()
    } else {
        s
    }
}

/// Reads the first bytes of an opened file and names its format, or says why it is not a model file NEXUS takes.
fn sniff(f: &mut File, name_lower: &str, size: u64) -> Result<&'static str, String> {
    let mut head = [0u8; 9];
    let n = f
        .read(&mut head)
        .map_err(|_| "The file could not be read.".to_string())?;
    if name_lower.ends_with(".gguf") {
        return if n >= 4 && &head[..4] == b"GGUF" {
            Ok("gguf")
        } else {
            Err("The file is named .gguf but is not a GGUF file.".into())
        };
    }
    if name_lower.ends_with(".safetensors") {
        if n < 9 {
            return Err("The file is too short to be safetensors.".into());
        }
        let len = u64::from_le_bytes(head[..8].try_into().expect("8 bytes"));
        return if (2..=MAX_ST_HEADER).contains(&len) && len + 8 <= size && head[8] == b'{' {
            Ok("safetensors")
        } else {
            Err("The file is named .safetensors but its header is not valid.".into())
        };
    }
    Err("Only .gguf and .safetensors files can be imported (pickle formats can run code when loaded).".into())
}

#[cfg(unix)]
fn ident(m: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (m.dev(), m.ino())
}

/// Checks one chosen file and works out where it goes.
/// @param models_root the NEXUS models folder (`~/.cache/nexus/models`).
/// @param publisher, model optional names (Hub repository pattern); defaults `local` and the file stem.
/// @returns the plan, or a reason for the person.
pub fn plan(src: &Path, models_root: &Path, publisher: Option<&str>, model: Option<&str>) -> Result<Planned, String> {
    let text = src.to_str().ok_or("The path is not valid text.")?;
    if !src.is_absolute() || text.chars().any(char::is_control) {
        return Err("Only absolute paths from the file dialog are accepted.".into());
    }
    // SECURITY: the chosen item itself must not be a link (CWE-59).
    let meta = fs::symlink_metadata(src).map_err(|_| "The file could not be read.".to_string())?;
    if meta.file_type().is_symlink() {
        return Err("Links are not imported; choose the file they point to.".into());
    }
    if !meta.is_file() {
        return Err("Only regular files can be imported.".into());
    }
    let size = meta.len();
    if size == 0 || size > MAX_FILE_BYTES {
        return Err("The file is empty or larger than NEXUS accepts.".into());
    }
    let name = src
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("The file name is not valid text.")?;
    // SECURITY: the destination name must pass the same checks as Hub file names, with no folder part (CWE-22).
    // Allow-list: ASCII letters, digits, '.', '_', '-' (no spaces, so the name is safe in every runtime and shell).
    let allowed = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !allowed || name.len() > 200 || check_repo_path(name).is_none() || name.starts_with('.') {
        return Err("The file name has characters NEXUS does not accept; rename it first.".into());
    }
    let lower = name.to_ascii_lowercase();
    let mut f = File::open(src).map_err(|_| "The file could not be opened.".to_string())?;
    #[cfg(unix)]
    let id = {
        let m = f.metadata().map_err(|_| "The file could not be read.".to_string())?;
        // SECURITY: the opened file must be the one that was checked (CWE-367).
        if ident(&m) != ident(&meta) {
            return Err("The file changed while it was being checked.".into());
        }
        ident(&m)
    };
    let format = sniff(&mut f, &lower, size)?;
    let publisher = publisher
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_PUBLISHER);
    let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or(name);
    let model = model
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| name_from_stem(stem));
    let repo = RepoId::parse(&format!("{publisher}/{model}"))
        .ok_or("Publisher and model names may use letters, digits, '.', '_' and '-' only.")?;
    let dest = models_root
        .join("imported")
        .join(&repo.owner)
        .join(&repo.name)
        .join(name);
    if fs::symlink_metadata(&dest).is_ok() {
        return Err(format!("{} is already imported under {}.", name, repo.id()));
    }
    Ok(Planned {
        src: src.to_path_buf(),
        dest,
        format,
        size,
        repo: repo.id(),
        #[cfg(unix)]
        ident: id,
    })
}

fn cross_device(e: &std::io::Error) -> bool {
    // EXDEV (18 on Linux and macOS); Windows reports ERROR_NOT_SAME_DEVICE (17).
    matches!(e.raw_os_error(), Some(18) | Some(17))
}

/// Re-checks that `p.src` is still the regular file that was planned (right before a link or move).
fn still_same(p: &Planned) -> Result<(), String> {
    let m = fs::symlink_metadata(&p.src).map_err(|_| "The file is gone.".to_string())?;
    if m.file_type().is_symlink() || !m.is_file() || m.len() != p.size {
        return Err("The file changed after it was checked.".into());
    }
    #[cfg(unix)]
    if ident(&m) != p.ident {
        return Err("The file changed after it was checked.".into());
    }
    Ok(())
}

/// Imports one planned file.
/// @returns the SHA-256 of a copy (None for link and move, which do not read the file), or a reason.
pub fn execute(p: &Planned, mode: Mode) -> Result<Option<String>, String> {
    let dir = p.dest.parent().ok_or("No destination folder.")?;
    fs::create_dir_all(dir).map_err(|_| "The models folder could not be written.".to_string())?;
    // SECURITY: `imported/<publisher>/<model>` must be real folders, not links planted to send the file
    // elsewhere (CWE-59).
    for d in dir.ancestors().take(3) {
        match fs::symlink_metadata(d) {
            Ok(m) if m.is_dir() => {}
            _ => return Err("The models folder has a link or file where a folder should be.".into()),
        }
    }
    if fs::symlink_metadata(&p.dest).is_ok() {
        return Err("A file with that name was imported meanwhile.".into());
    }
    match mode {
        Mode::Link => {
            still_same(p)?;
            fs::hard_link(&p.src, &p.dest).map_err(|e| {
                if cross_device(&e) {
                    "Hard links work only on the same drive; choose Copy instead.".to_string()
                } else {
                    "The hard link could not be made.".to_string()
                }
            })?;
            Ok(None)
        }
        Mode::Move => {
            still_same(p)?;
            // SECURITY: link-then-unlink instead of rename, because rename would silently replace a file that
            // appeared under the destination name after the check; hard_link fails instead (CWE-367).
            fs::hard_link(&p.src, &p.dest).map_err(|e| {
                if cross_device(&e) {
                    "Moving works only on the same drive; choose Copy instead.".to_string()
                } else {
                    "The file could not be moved.".to_string()
                }
            })?;
            if fs::remove_file(&p.src).is_err() {
                return Err("The file was added, but the original could not be removed.".into());
            }
            Ok(None)
        }
        Mode::Copy => {
            let mut src = File::open(&p.src).map_err(|_| "The file could not be opened.".to_string())?;
            let m = src.metadata().map_err(|_| "The file could not be read.".to_string())?;
            #[cfg(unix)]
            if ident(&m) != p.ident {
                return Err("The file changed after it was checked.".into());
            }
            if m.len() != p.size {
                return Err("The file changed after it was checked.".into());
            }
            let tmp = dir.join(format!(
                ".nexus-import-{}",
                crate::rng::random_hex(8).map_err(|_| "No random source.".to_string())?
            ));
            // SECURITY: create_new never follows or reuses an existing name (CWE-59).
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|_| "The models folder could not be written.".to_string())?;
            let mut h = Sha256::new();
            let mut buf = vec![0u8; 1 << 20];
            let mut total = 0u64;
            let res: Result<(), String> = (|| {
                loop {
                    let n = src.read(&mut buf).map_err(|_| "Reading the file failed.".to_string())?;
                    if n == 0 {
                        break;
                    }
                    total += n as u64;
                    if total > p.size {
                        return Err("The file grew while it was copied.".into());
                    }
                    h.update(&buf[..n]);
                    out.write_all(&buf[..n])
                        .map_err(|_| "Writing the copy failed (disk full?).".to_string())?;
                }
                if total != p.size {
                    return Err("The file changed while it was copied.".into());
                }
                out.sync_all().map_err(|_| "Writing the copy failed.".to_string())
            })();
            drop(out);
            if let Err(e) = res {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
            if fs::symlink_metadata(&p.dest).is_ok() {
                let _ = fs::remove_file(&tmp);
                return Err("A file with that name was imported meanwhile.".into());
            }
            fs::rename(&tmp, &p.dest).map_err(|_| {
                let _ = fs::remove_file(&tmp);
                "The copy could not be put in place.".to_string()
            })?;
            Ok(Some(h.finalize().iter().map(|b| format!("{b:02x}")).collect()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nti128-{tag}-{}", crate::rng::random_hex(6).unwrap()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn gguf(dir: &Path, name: &str) -> PathBuf {
        let p = dir.join(name);
        let mut b = b"GGUF".to_vec();
        b.extend_from_slice(&[3, 0, 0, 0]);
        b.extend(std::iter::repeat_n(7u8, 1000));
        fs::write(&p, b).unwrap();
        p
    }

    #[test]
    fn nti128_copy_link_move_into_publisher_model() {
        let d = tmp("ok");
        let root = d.join("models");
        let src = gguf(&d, "Tiny Model-Q4_K_M.gguf");
        assert!(
            plan(&src, &root, None, None).is_err(),
            "spaces in the file name are refused"
        );
        let src = gguf(&d, "tiny-q4_k_m.gguf");
        let p = plan(&src, &root, None, None).unwrap();
        assert_eq!(p.repo, "local/tiny-q4_k_m");
        assert_eq!(p.dest, root.join("imported/local/tiny-q4_k_m/tiny-q4_k_m.gguf"));
        assert_eq!(p.format, "gguf");
        let sha = execute(&p, Mode::Copy).unwrap().unwrap();
        let want: String = Sha256::digest(fs::read(&src).unwrap())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(sha, want);
        assert!(src.exists() && p.dest.exists());
        assert!(
            plan(&src, &root, None, None).is_err(),
            "an imported file is never overwritten"
        );
        let p2 = plan(&src, &root, Some("me"), Some("tiny")).unwrap();
        assert_eq!(execute(&p2, Mode::Link).unwrap(), None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(fs::metadata(&p2.dest).unwrap().ino(), fs::metadata(&src).unwrap().ino());
        }
        let p3 = plan(&src, &root, Some("me"), Some("moved")).unwrap();
        execute(&p3, Mode::Move).unwrap();
        assert!(!src.exists() && p3.dest.exists());
        assert!(fs::read_dir(p.dest.parent().unwrap()).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".nexus-import-")));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn nti128_refuses_links_wrong_types_and_bad_names() {
        let d = tmp("bad");
        let root = d.join("models");
        let real = gguf(&d, "real.gguf");
        #[cfg(unix)]
        {
            let link = d.join("link.gguf");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(plan(&link, &root, None, None).unwrap_err().contains("Links"));
        }
        let fake = d.join("fake.gguf");
        fs::write(&fake, b"not a gguf at all").unwrap();
        assert!(plan(&fake, &root, None, None).unwrap_err().contains("not a GGUF"));
        let pickle = d.join("model.ckpt");
        fs::write(&pickle, b"\x80\x02}q\x00.").unwrap();
        assert!(plan(&pickle, &root, None, None).unwrap_err().contains("pickle"));
        let st = d.join("w.safetensors");
        let mut b = 2u64.to_le_bytes().to_vec();
        b.extend_from_slice(b"{}");
        fs::write(&st, &b).unwrap();
        assert_eq!(plan(&st, &root, None, None).unwrap().format, "safetensors");
        let bad_st = d.join("x.safetensors");
        fs::write(&bad_st, u64::MAX.to_le_bytes()).unwrap();
        assert!(plan(&bad_st, &root, None, None).is_err());
        assert!(plan(Path::new("relative.gguf"), &root, None, None).is_err());
        assert!(plan(&d, &root, None, None).is_err(), "folders are refused");
        for bad in ["../x", "a/b", "..", " "] {
            let r = plan(&real, &root, Some(bad), None);
            assert!(r.is_err() || bad.trim().is_empty(), "publisher {bad:?}");
        }
        assert!(plan(&real, &root, None, Some("../../etc")).is_err());
        let empty = d.join("empty.gguf");
        fs::write(&empty, b"").unwrap();
        assert!(plan(&empty, &root, None, None).is_err());
        assert_eq!(Mode::parse(None), Some(Mode::Copy));
        assert_eq!(Mode::parse(Some("delete")), None);
        assert_eq!(name_from_stem("My Model (v2)"), "My-Model--v2");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn nti128_changed_file_is_refused_before_link_or_move() {
        let d = tmp("swap");
        let root = d.join("models");
        let src = gguf(&d, "a.gguf");
        let p = plan(&src, &root, None, None).unwrap();
        fs::write(&src, b"GGUF-but-different-size").unwrap();
        assert!(execute(&p, Mode::Link).unwrap_err().contains("changed"));
        assert!(execute(&p, Mode::Move).unwrap_err().contains("changed"));
        assert!(execute(&p, Mode::Copy).unwrap_err().contains("changed"));
        assert!(!p.dest.exists());
        let _ = fs::remove_dir_all(&d);
    }
}
