// =============================================================================
// File: crates/nexus-detect/src/acquire.rs
// Purpose: Stage 0 of detection, "acquire safely" (`UNX-DET-01`, page 04
//          section 3): approved roots, the link rule, caps and timeouts.
// Inputs:  A folder the user approved, and paths under it (relative or absolute).
// Outputs: `ConfinedFile` handles that are proven to be regular files inside the
//          root, and `ScanReport`s listing files by their path relative to the root.
// Trust boundary: Folder contents are attacker-controlled: names, links, FIFOs,
//          deep trees and huge counts.
// Security controls:
//   - CWE-22 / CWE-59: a link is followed only while its target stays inside the
//     approved root. The check is made on the opened file: on Linux the real path
//     of the open handle is read from /proc/self/fd; elsewhere the canonical path
//     is compared before and after opening and the file identity must match.
//   - CWE-400 / CWE-770: caps on file count, depth, metadata size and wall-clock
//     time, all decided before reading.
//   - CWE-200 / UNX-SR-11: reports carry paths relative to the root only.
//   - Only regular files are returned; FIFOs, sockets and devices are skipped and
//     reported, never opened for reading (a FIFO open could block).
// Dependencies: standard library only.
// =============================================================================

//! Safe acquisition of model files under an approved root (`UNX-DET-01`).

use std::collections::HashSet;
use std::fs::{self, File};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::{DetectError, Result};

/// Caps applied by acquisition and sniffing. All are decided before any read.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Largest metadata block read into memory per file (64 MiB, the `.nexus` v1
    /// manifest cap; page 04 section 3).
    pub max_metadata_bytes: u64,
    /// Most files a scan lists before it stops and reports `truncated`.
    pub max_files: usize,
    /// Deepest folder level a scan enters below the root.
    pub max_depth: usize,
    /// Most entries a single folder may hold before the scan stops reading it.
    pub max_entries_per_dir: usize,
    /// Wall-clock limit for one scan.
    pub scan_timeout: Duration,
    /// Wall-clock limit for sniffing one file.
    pub per_file_timeout: Duration,
    /// Most archive members (ZIP or tar) read from one file's directory.
    pub max_archive_entries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_metadata_bytes: 64 * 1024 * 1024,
            max_files: 100_000,
            max_depth: 16,
            max_entries_per_dir: 50_000,
            scan_timeout: Duration::from_secs(120),
            per_file_timeout: Duration::from_secs(10),
            max_archive_entries: 65_536,
        }
    }
}

/// A folder the user approved. Everything detection reads must resolve inside it.
#[derive(Debug, Clone)]
pub struct ApprovedRoot {
    canonical: PathBuf,
}

/// A regular file opened inside an approved root.
#[derive(Debug)]
pub struct ConfinedFile {
    /// The open handle. Read only through it (no second path lookup).
    pub file: File,
    /// Path relative to the root as it was asked for (safe to show and log).
    pub relative: PathBuf,
    /// Length of the file in bytes, from the open handle.
    pub len: u64,
}

impl ApprovedRoot {
    /// Approves `path` as a root. It must exist and be a directory.
    ///
    /// # Errors
    /// I/O errors, or [`DetectError::RootNotDirectory`].
    pub fn new(path: impl AsRef<Path>) -> Result<Self> {
        let canonical = fs::canonicalize(path.as_ref())?;
        if !fs::metadata(&canonical)?.is_dir() {
            return Err(DetectError::RootNotDirectory);
        }
        Ok(Self { canonical })
    }

    /// The canonical root path. For local use only; never put it in a report.
    pub fn canonical(&self) -> &Path {
        &self.canonical
    }

    /// True when `real` (a canonical path) is the root or inside it.
    fn contains(&self, real: &Path) -> bool {
        real.starts_with(&self.canonical)
    }

    /// Opens `candidate` (relative to the root, or absolute) as a confined regular file.
    ///
    /// # Errors
    /// [`DetectError::OutsideRoot`] when the path or any link on it resolves outside the
    /// root, [`DetectError::NotRegularFile`] for anything but a regular file, I/O errors.
    ///
    /// # Security
    /// Implements the link rule of page 04 section 3: resolve, check, open, then check
    /// the opened file again (CWE-22, CWE-59, CWE-367). FIFOs are refused before the
    /// open so it cannot block.
    pub fn open(&self, candidate: impl AsRef<Path>, _limits: &Limits) -> Result<ConfinedFile> {
        let candidate = candidate.as_ref();
        let joined = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            self.canonical.join(candidate)
        };
        // SECURITY: resolve every link hop first; refuse when the target leaves the root.
        let resolved = fs::canonicalize(&joined)?;
        if !self.contains(&resolved) {
            return Err(DetectError::OutsideRoot);
        }
        // SECURITY: never open a FIFO, socket or device (an open on a FIFO can block).
        if !fs::metadata(&resolved)?.is_file() {
            return Err(DetectError::NotRegularFile);
        }
        let file = File::open(&resolved)?;
        // SECURITY: check again on the opened handle (CWE-367): the path may have been
        // swapped for a link or a different file between the check and the open.
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(DetectError::NotRegularFile);
        }
        verify_opened_inside(self, &file, &resolved)?;
        let relative = relative_display(&self.canonical, candidate, &resolved);
        Ok(ConfinedFile {
            file,
            relative,
            len: meta.len(),
        })
    }
}

/// Path to report for a file: the path as asked for when relative and clean, else
/// the resolved path relative to the root. Never absolute (CWE-200).
fn relative_display(root: &Path, asked: &Path, resolved: &Path) -> PathBuf {
    let clean_relative = !asked.is_absolute()
        && asked
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
    if clean_relative {
        return asked.to_path_buf();
    }
    resolved
        .strip_prefix(root)
        .map(Path::to_path_buf)
        .unwrap_or_else(|_| PathBuf::from("<outside>"))
}

/// Confirms that the opened handle really is a file inside the root.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn verify_opened_inside(root: &ApprovedRoot, file: &File, _resolved: &Path) -> Result<()> {
    use std::os::fd::AsRawFd;
    // SECURITY: the kernel's view of what the handle points at (CWE-367).
    let real = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    if root.contains(&real) {
        Ok(())
    } else {
        Err(DetectError::OutsideRoot)
    }
}

/// Confirms that the opened handle really is a file inside the root.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn verify_opened_inside(root: &ApprovedRoot, file: &File, resolved: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    // SECURITY: the resolved path must still be inside the root and name the same
    // inode the handle has open (device + inode identity; CWE-367).
    let again = fs::canonicalize(resolved)?;
    let by_path = fs::metadata(&again)?;
    let by_handle = file.metadata()?;
    if root.contains(&again) && by_path.dev() == by_handle.dev() && by_path.ino() == by_handle.ino()
    {
        Ok(())
    } else {
        Err(DetectError::OutsideRoot)
    }
}

/// Confirms that the opened handle really is a file inside the root.
#[cfg(not(unix))]
fn verify_opened_inside(root: &ApprovedRoot, file: &File, resolved: &Path) -> Result<()> {
    // SECURITY-WARNING: without a handle-to-path call in the standard library, Windows
    // re-resolves the path and compares size and modification time with the handle.
    // A swap that keeps both is not caught; acceptable for read-only header parsing.
    // TODO(security): use GetFinalPathNameByHandleW when a Windows API crate is approved.
    let again = fs::canonicalize(resolved)?;
    let by_path = fs::metadata(&again)?;
    let by_handle = file.metadata()?;
    let same =
        by_path.len() == by_handle.len() && by_path.modified().ok() == by_handle.modified().ok();
    if root.contains(&again) && same {
        Ok(())
    } else {
        Err(DetectError::OutsideRoot)
    }
}

/// Why a scan did not list an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SkipReason {
    /// A link whose target is outside the approved root.
    LinkEscapesRoot,
    /// A link whose target does not exist.
    BrokenLink,
    /// A FIFO, socket or device.
    NotRegularFile,
    /// A folder already visited through another link (loop protection).
    AlreadyVisited,
    /// Deeper than `Limits::max_depth`.
    TooDeep,
    /// The folder holds more than `Limits::max_entries_per_dir` entries.
    TooManyEntries,
    /// The entry could not be read.
    Unreadable,
}

/// A file found by a scan.
#[derive(Debug, Clone, Serialize)]
pub struct ScannedFile {
    /// Path relative to the root, as walked (links keep their own name).
    pub relative: PathBuf,
    /// Size in bytes.
    pub len: u64,
}

/// An entry a scan skipped, with the reason.
#[derive(Debug, Clone, Serialize)]
pub struct SkippedEntry {
    /// Path relative to the root.
    pub relative: PathBuf,
    /// Why it was skipped.
    pub reason: SkipReason,
}

/// Result of [`scan_root`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanReport {
    /// Regular files inside the root, sorted by relative path.
    pub files: Vec<ScannedFile>,
    /// Entries not listed, with reasons.
    pub skipped: Vec<SkippedEntry>,
    /// True when `max_files` stopped the scan.
    pub truncated: bool,
    /// True when `scan_timeout` stopped the scan.
    pub timed_out: bool,
}

/// Lists the regular files under `root`, following links only inside it.
///
/// # Errors
/// I/O errors on the root itself. Errors on entries are reported as skips.
///
/// # Security
/// Iterative walk (no recursion depth from the input), loop protection by canonical
/// folder identity, caps on count, depth, folder size and time (CWE-400, CWE-674),
/// and the link rule on every hop (CWE-59).
/// Cooperative progress hook for [`scan_root_with`]: called once per file
/// listed, with the running file count. Returning `false` stops the walk
/// early; the report is what was gathered so far and carries `truncated`,
/// the same shape a cap stop produces. Used by the `UNX-RUN-20` job runner
/// to report real per-file progress and to cancel a scan between files.
pub type ScanProgressFn<'a> = &'a (dyn Fn(usize) -> bool + Send + Sync);

/// [`scan_root`] with a cooperative progress/cancel hook. All security
/// controls of [`scan_root`] are unchanged; the hook can only stop the walk
/// earlier than the caps would, never widen it.
pub fn scan_root_with(
    root: &ApprovedRoot,
    limits: &Limits,
    progress: ScanProgressFn<'_>,
) -> Result<ScanReport> {
    let started = Instant::now();
    let mut report = ScanReport::default();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    visited.insert(root.canonical.clone());
    let mut stack: Vec<(PathBuf, usize)> = vec![(PathBuf::new(), 0)];

    'walk: while let Some((rel_dir, depth)) = stack.pop() {
        let abs_dir = root.canonical.join(&rel_dir);
        let entries = match fs::read_dir(&abs_dir) {
            Ok(e) => e,
            Err(_) => {
                report.skipped.push(SkippedEntry {
                    relative: rel_dir,
                    reason: SkipReason::Unreadable,
                });
                continue;
            }
        };
        let mut names = Vec::new();
        for entry in entries {
            if names.len() >= limits.max_entries_per_dir {
                report.skipped.push(SkippedEntry {
                    relative: rel_dir.clone(),
                    reason: SkipReason::TooManyEntries,
                });
                break;
            }
            match entry {
                Ok(e) => names.push(e.file_name()),
                Err(_) => continue,
            }
        }
        // Deterministic order (page 04 principle 6).
        names.sort();
        for name in names {
            if started.elapsed() > limits.scan_timeout {
                report.timed_out = true;
                break 'walk;
            }
            let rel = rel_dir.join(&name);
            let abs = root.canonical.join(&rel);
            let Ok(link_meta) = fs::symlink_metadata(&abs) else {
                report.skipped.push(SkippedEntry {
                    relative: rel,
                    reason: SkipReason::Unreadable,
                });
                continue;
            };
            let (real, meta) = if link_meta.file_type().is_symlink() {
                // SECURITY: follow a link only when every hop ends inside the root (CWE-59).
                match fs::canonicalize(&abs) {
                    Ok(real) if root.contains(&real) => match fs::metadata(&real) {
                        Ok(m) => (real, m),
                        Err(_) => {
                            report.skipped.push(SkippedEntry {
                                relative: rel,
                                reason: SkipReason::BrokenLink,
                            });
                            continue;
                        }
                    },
                    Ok(_) => {
                        report.skipped.push(SkippedEntry {
                            relative: rel,
                            reason: SkipReason::LinkEscapesRoot,
                        });
                        continue;
                    }
                    Err(_) => {
                        report.skipped.push(SkippedEntry {
                            relative: rel,
                            reason: SkipReason::BrokenLink,
                        });
                        continue;
                    }
                }
            } else {
                (abs, link_meta)
            };
            if meta.is_dir() {
                if depth + 1 > limits.max_depth {
                    report.skipped.push(SkippedEntry {
                        relative: rel,
                        reason: SkipReason::TooDeep,
                    });
                } else if !visited.insert(fs::canonicalize(&real).unwrap_or(real)) {
                    report.skipped.push(SkippedEntry {
                        relative: rel,
                        reason: SkipReason::AlreadyVisited,
                    });
                } else {
                    stack.push((rel, depth + 1));
                }
            } else if meta.is_file() {
                if report.files.len() >= limits.max_files {
                    report.truncated = true;
                    break 'walk;
                }
                report.files.push(ScannedFile {
                    relative: rel,
                    len: meta.len(),
                });
                // Cooperative cancel/progress (`UNX-RUN-20`): the hook runs
                // after the push, so a false return keeps the report
                // consistent (truncated, like a cap stop).
                if !progress(report.files.len()) {
                    report.truncated = true;
                    break 'walk;
                }
            } else {
                report.skipped.push(SkippedEntry {
                    relative: rel,
                    reason: SkipReason::NotRegularFile,
                });
            }
        }
    }
    report.files.sort_by(|a, b| a.relative.cmp(&b.relative));
    Ok(report)
}

/// Un-hooked scan, exactly as before (`UNX-DET-01`); every existing caller
/// keeps its signature and behavior.
pub fn scan_root(root: &ApprovedRoot, limits: &Limits) -> Result<ScanReport> {
    scan_root_with(root, limits, &|_| true)
}

#[cfg(test)]
#[cfg(test)]
pub(crate) mod tests {
    //! Malicious-layout tests: escaping links, traversal, loops, FIFOs, caps.

    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A temp directory that is removed on drop; shared by tests in other modules.
    pub struct Scratch(pub PathBuf);
    impl Scratch {
        pub(crate) fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "nexus-detect-acq-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn opens_files_inside_and_refuses_traversal() {
        let s = Scratch::new();
        let root_dir = s.0.join("root");
        fs::create_dir_all(root_dir.join("sub")).unwrap();
        fs::write(root_dir.join("sub/a.gguf"), b"GGUF").unwrap();
        fs::write(s.0.join("secret.txt"), b"outside").unwrap();
        let root = ApprovedRoot::new(&root_dir).unwrap();
        let l = Limits::default();

        let f = root.open("sub/a.gguf", &l).unwrap();
        assert_eq!(f.len, 4);
        assert_eq!(f.relative, PathBuf::from("sub/a.gguf"));

        // SECURITY: parent-folder traversal resolves outside the root (CWE-22).
        assert!(matches!(
            root.open("../secret.txt", &l),
            Err(DetectError::OutsideRoot)
        ));
        assert!(matches!(
            root.open("sub/../../secret.txt", &l),
            Err(DetectError::OutsideRoot)
        ));
        assert!(matches!(
            root.open(s.0.join("secret.txt"), &l),
            Err(DetectError::OutsideRoot)
        ));
        assert!(matches!(
            root.open("sub", &l),
            Err(DetectError::NotRegularFile)
        ));
        assert!(ApprovedRoot::new(root_dir.join("sub/a.gguf")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn link_rule_follows_inside_links_only_and_survives_loops() {
        use std::os::unix::fs::symlink;
        let s = Scratch::new();
        let root_dir = s.0.join("cache");
        // Hub cache layout: snapshots/<rev>/file -> ../../blobs/<hash> (inside the root).
        fs::create_dir_all(root_dir.join("blobs")).unwrap();
        fs::create_dir_all(root_dir.join("snapshots/rev1")).unwrap();
        fs::write(root_dir.join("blobs/abc"), b"GGUFxxxx").unwrap();
        symlink(
            "../../blobs/abc",
            root_dir.join("snapshots/rev1/model.gguf"),
        )
        .unwrap();
        // Escaping link to a file and to a folder outside the root.
        fs::write(s.0.join("outside.bin"), b"x").unwrap();
        symlink(s.0.join("outside.bin"), root_dir.join("escape.bin")).unwrap();
        symlink(&s.0, root_dir.join("escape-dir")).unwrap();
        // Loop: a link back to the root.
        symlink(&root_dir, root_dir.join("snapshots/loop")).unwrap();
        // Broken link.
        symlink(root_dir.join("missing"), root_dir.join("broken")).unwrap();

        let root = ApprovedRoot::new(&root_dir).unwrap();
        let l = Limits::default();
        let inside = root.open("snapshots/rev1/model.gguf", &l).unwrap();
        assert_eq!(inside.len, 8);
        assert!(matches!(
            root.open("escape.bin", &l),
            Err(DetectError::OutsideRoot)
        ));

        let scan = scan_root(&root, &l).unwrap();
        let files: Vec<_> = scan.files.iter().map(|f| f.relative.clone()).collect();
        assert!(files.contains(&PathBuf::from("blobs/abc")));
        assert!(files.contains(&PathBuf::from("snapshots/rev1/model.gguf")));
        assert!(!files.iter().any(|f| f.starts_with("escape-dir")));
        let reason = |name: &str| {
            scan.skipped
                .iter()
                .find(|e| e.relative == Path::new(name))
                .map(|e| e.reason)
        };
        assert_eq!(reason("escape.bin"), Some(SkipReason::LinkEscapesRoot));
        assert_eq!(reason("escape-dir"), Some(SkipReason::LinkEscapesRoot));
        assert_eq!(reason("snapshots/loop"), Some(SkipReason::AlreadyVisited));
        assert_eq!(reason("broken"), Some(SkipReason::BrokenLink));
        // SECURITY: no report path is absolute (CWE-200).
        assert!(scan.files.iter().all(|f| f.relative.is_relative()));
        assert!(scan.skipped.iter().all(|f| f.relative.is_relative()));
    }

    #[cfg(unix)]
    #[test]
    fn fifos_are_skipped_and_refused_without_blocking() {
        let s = Scratch::new();
        let fifo = s.0.join("pipe.gguf");
        let status = std::process::Command::new("mkfifo").arg(&fifo).status();
        if !matches!(status, Ok(st) if st.success()) {
            return; // mkfifo unavailable on this machine; nothing to test.
        }
        let root = ApprovedRoot::new(&s.0).unwrap();
        let l = Limits::default();
        assert!(matches!(
            root.open("pipe.gguf", &l),
            Err(DetectError::NotRegularFile)
        ));
        let scan = scan_root(&root, &l).unwrap();
        assert_eq!(scan.skipped[0].reason, SkipReason::NotRegularFile);
    }

    #[test]
    fn caps_stop_the_scan() {
        let s = Scratch::new();
        for i in 0..5 {
            fs::write(s.0.join(format!("f{i}")), b"x").unwrap();
        }
        let mut deep = s.0.clone();
        for i in 0..4 {
            deep = deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&deep).unwrap();
        let root = ApprovedRoot::new(&s.0).unwrap();

        let l = Limits {
            max_files: 3,
            ..Limits::default()
        };
        let scan = scan_root(&root, &l).unwrap();
        assert!(scan.truncated);
        assert_eq!(scan.files.len(), 3);

        let l = Limits {
            max_depth: 2,
            ..Limits::default()
        };
        let scan = scan_root(&root, &l).unwrap();
        assert!(scan.skipped.iter().any(|e| e.reason == SkipReason::TooDeep));

        let l = Limits {
            scan_timeout: Duration::from_secs(0),
            ..Limits::default()
        };
        assert!(scan_root(&root, &l).unwrap().timed_out);
    }
}
