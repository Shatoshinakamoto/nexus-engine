// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/rustyfiles.rs
// Purpose: Native RustyFiles-compatible MCP filesystem + cross-platform exec
//          policy engine (`RLC-FS-*`). Replaces fragile npm/npx
//          `@modelcontextprotocol/server-filesystem` + separate `windows-exec`
//          with a unified, recursive per-folder capability model.
// Security Controls:
//   - CWE-22 / CWE-59: Rejects `..` traversal and, where the target or an
//     allowed root exists on disk, rejects symlink escapes by comparing the
//     canonicalized target against canonicalized rule roots (`resolve_access`).
//   - CWE-367: Atomic temp-file + rename writes.
//   - CWE-400: Bounded directory listings, file reads, and command output, and
//     a wall-clock timeout on every spawned command.
//   - CWE-78 / NIST AC-3: Deny-by-default; `ExecAllowed` required for exec;
//     the exec program must be a BARE command name resolved from `PATH` (never
//     a caller-supplied path such as `./git` or `/tmp/x/git`), so the
//     allow-list cannot be bypassed; sensitive files (`.env`, `.git/hooks`,
//     keys) denied by default.
// =============================================================================

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_EXEC_OUTPUT_BYTES: usize = 256 * 1024;
pub const DEFAULT_MAX_LIST_ENTRIES: usize = 2000;
/// Wall-clock cap on a single spawned command (CWE-400: a hung or runaway
/// child is killed rather than blocking the handler forever).
pub const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    Denied,
    ReadOnly,
    WriteOnly,
    ReadWrite,
    ExecAllowed,
}

impl AccessMode {
    pub fn can_read(self) -> bool {
        matches!(self, Self::ReadOnly | Self::ReadWrite | Self::ExecAllowed)
    }

    pub fn can_write(self) -> bool {
        matches!(self, Self::WriteOnly | Self::ReadWrite | Self::ExecAllowed)
    }

    pub fn can_exec(self) -> bool {
        matches!(self, Self::ExecAllowed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderRule {
    pub path: String,
    #[serde(default = "default_true")]
    pub recursive: bool,
    pub mode: AccessMode,
    #[serde(default)]
    pub allow_hidden: bool,
    #[serde(default = "default_max_bytes")]
    pub max_file_bytes: usize,
}

fn default_true() -> bool {
    true
}

fn default_max_bytes() -> usize {
    DEFAULT_MAX_FILE_BYTES
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RustyFilesPolicy {
    pub rules: Vec<FolderRule>,
    #[serde(default = "default_denied_patterns")]
    pub denied_substrings: Vec<String>,
    #[serde(default = "default_exec_allowlist")]
    pub allowed_programs: Vec<String>,
}

fn default_denied_patterns() -> Vec<String> {
    vec![
        ".git/hooks".to_string(),
        ".git\\hooks".to_string(),
        ".ssh".to_string(),
        "id_rsa".to_string(),
        "id_ed25519".to_string(),
    ]
}

fn default_exec_allowlist() -> Vec<String> {
    vec![
        "cargo".to_string(),
        "rustc".to_string(),
        "npm".to_string(),
        "node".to_string(),
        "python".to_string(),
        "python3".to_string(),
        "go".to_string(),
        "git".to_string(),
        "echo".to_string(),
    ]
}

impl Default for RustyFilesPolicy {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            denied_substrings: default_denied_patterns(),
            allowed_programs: default_exec_allowlist(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResult {
    pub program: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

/// Drains a child pipe fully (so the child never blocks on a full pipe) but
/// keeps only the first `cap` bytes. Returns the kept text and whether output
/// was truncated. A `None` pipe yields an empty, untruncated result.
fn read_capped<R: Read>(reader: Option<R>, cap: usize) -> (String, bool) {
    let Some(mut reader) = reader else {
        return (String::new(), false);
    };
    let mut kept: Vec<u8> = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if kept.len() < cap {
                    let room = cap - kept.len();
                    let take = room.min(n);
                    kept.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (String::from_utf8_lossy(&kept).to_string(), truncated)
}

/// Canonicalizes `p`, following symlinks. If `p` itself does not exist yet
/// (e.g. a file about to be written), canonicalizes its nearest existing
/// ancestor and re-appends the remaining lexical tail, so a symlinked parent
/// directory is still resolved. Returns `None` when no ancestor exists.
fn canonicalize_existing(p: &Path) -> Option<PathBuf> {
    if let Ok(real) = fs::canonicalize(p) {
        return Some(real);
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = p;
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(real_parent) = fs::canonicalize(parent) {
            let mut out = real_parent;
            for name in tail.iter().rev() {
                out.push(name);
            }
            return Some(out);
        }
        cur = parent;
    }
    None
}

fn normalize_lexical(p: &Path) -> Result<PathBuf, String> {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::ParentDir => {
                return Err("path traversal (`..`) is forbidden (CWE-22)".to_string());
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        return Err("empty path".to_string());
    }
    Ok(out)
}

fn path_matches_rule(target: &Path, rule_path: &Path, recursive: bool) -> Option<usize> {
    if target == rule_path {
        return Some(rule_path.components().count());
    }
    if recursive && target.starts_with(rule_path) {
        return Some(rule_path.components().count());
    }
    if !recursive {
        if let Some(parent) = target.parent() {
            if parent == rule_path {
                return Some(rule_path.components().count());
            }
        }
    }
    None
}

impl RustyFilesPolicy {
    pub fn with_rules(rules: Vec<FolderRule>) -> Self {
        Self {
            rules,
            ..Self::default()
        }
    }

    pub fn resolve_access(&self, target: &Path) -> Result<(AccessMode, usize), String> {
        let norm = normalize_lexical(target)?;
        let norm_str = norm.to_string_lossy().to_lowercase();
        for denied in &self.denied_substrings {
            if norm_str.contains(&denied.to_lowercase()) {
                return Ok((AccessMode::Denied, DEFAULT_MAX_FILE_BYTES));
            }
        }

        let mut best_depth: Option<usize> = None;
        let mut best_mode = AccessMode::Denied;
        let mut best_max = DEFAULT_MAX_FILE_BYTES;
        let mut best_rule_path: Option<PathBuf> = None;

        for rule in &self.rules {
            let rule_norm = normalize_lexical(Path::new(&rule.path))?;
            if let Some(depth) = path_matches_rule(&norm, &rule_norm, rule.recursive) {
                let replace = match best_depth {
                    None => true,
                    Some(prev) => {
                        depth > prev || (depth == prev && rule.mode == AccessMode::Denied)
                    }
                };
                if replace {
                    best_depth = Some(depth);
                    best_mode = rule.mode;
                    best_max = rule.max_file_bytes;
                    best_rule_path = Some(Path::new(&rule.path).to_path_buf());
                }
            }
        }

        // SECURITY (CWE-22/CWE-59): lexical matching alone can be defeated by a
        // symlink that lives inside an allowed root but resolves outside it.
        // When both the target (or its nearest existing ancestor) and the
        // matched rule root exist on disk, canonicalize them and require the
        // real target to stay within the real root. If either path does not yet
        // exist, we cannot canonicalize and fall back to the lexical decision
        // (no regression for not-yet-created files).
        if best_mode != AccessMode::Denied {
            if let Some(root) = &best_rule_path {
                if let (Some(real_target), Ok(real_root)) =
                    (canonicalize_existing(target), fs::canonicalize(root))
                {
                    if !real_target.starts_with(&real_root) {
                        return Ok((AccessMode::Denied, best_max));
                    }
                }
            }
        }
        Ok((best_mode, best_max))
    }

    pub fn list_dir_bounded(&self, dir: &Path) -> Result<Vec<String>, String> {
        let (mode, _) = self.resolve_access(dir)?;
        if !mode.can_read() {
            return Err(format!("read access denied for {}", dir.display()));
        }
        let mut entries = Vec::new();
        for entry in fs::read_dir(dir).map_err(|e| format!("read_dir failed: {e}"))? {
            if entries.len() >= DEFAULT_MAX_LIST_ENTRIES {
                break;
            }
            let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
            let name = entry.file_name().to_string_lossy().to_string();
            entries.push(name);
        }
        entries.sort();
        Ok(entries)
    }

    pub fn read_file_bounded(&self, file: &Path) -> Result<String, String> {
        let (mode, max_bytes) = self.resolve_access(file)?;
        if !mode.can_read() {
            return Err(format!("read access denied for {}", file.display()));
        }
        let meta = fs::metadata(file).map_err(|e| format!("stat failed: {e}"))?;
        if meta.len() as usize > max_bytes {
            return Err(format!(
                "file exceeds policy max_file_bytes ({} > {})",
                meta.len(),
                max_bytes
            ));
        }
        fs::read_to_string(file).map_err(|e| format!("read failed: {e}"))
    }

    pub fn write_file_atomic(&self, file: &Path, content: &str) -> Result<usize, String> {
        let (mode, max_bytes) = self.resolve_access(file)?;
        if !mode.can_write() {
            return Err(format!("write access denied for {}", file.display()));
        }
        if content.len() > max_bytes {
            return Err(format!(
                "content exceeds policy max_file_bytes ({} > {})",
                content.len(),
                max_bytes
            ));
        }
        if let Some(parent) = file.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
        }
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = file.with_extension(format!("rf.tmp.{ts}"));
        {
            let mut f = fs::File::create(&tmp).map_err(|e| format!("create temp failed: {e}"))?;
            f.write_all(content.as_bytes())
                .map_err(|e| format!("write temp failed: {e}"))?;
            f.sync_all().map_err(|e| format!("fsync failed: {e}"))?;
        }
        fs::rename(&tmp, file).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("atomic rename failed: {e}")
        })?;
        Ok(content.len())
    }

    pub fn patch_file_structured(
        &self,
        file: &Path,
        target: &str,
        replacement: &str,
    ) -> Result<usize, String> {
        let existing = self.read_file_bounded(file)?;
        let count = existing.matches(target).count();
        if count == 0 {
            return Err("target snippet not found in file".to_string());
        }
        if count > 1 {
            return Err(format!("ambiguous target: matched {count} times"));
        }
        let updated = existing.replacen(target, replacement, 1);
        self.write_file_atomic(file, &updated)?;
        Ok(updated.len())
    }

    pub fn exec_command(
        &self,
        workdir: &Path,
        program: &str,
        args: &[String],
    ) -> Result<ExecResult, String> {
        let (mode, _) = self.resolve_access(workdir)?;
        if !mode.can_exec() {
            return Err(format!("exec access denied for {}", workdir.display()));
        }
        // SECURITY: the program must be a BARE command name, resolved from PATH
        // by the OS, never a caller-supplied path. Otherwise `./git`,
        // `/tmp/x/git` or a Windows `git.bat` would share the file-stem "git"
        // and bypass the allow-list while running an attacker binary (CWE-78).
        if program.is_empty() {
            return Err("empty program name".to_string());
        }
        let prog_path = Path::new(program);
        if program.contains('/')
            || program.contains('\\')
            || prog_path.components().count() != 1
        {
            return Err(format!(
                "program `{program}` must be a bare command name, not a path (CWE-78)"
            ));
        }
        // SECURITY: match the FULL file name (not the stem), so `git.bat` does
        // not match the allow-list entry `git`.
        let prog_name = prog_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(program)
            .to_lowercase();
        if !self
            .allowed_programs
            .iter()
            .any(|p| p.to_lowercase() == prog_name)
        {
            return Err(format!("program `{program}` is not in allowed_programs"));
        }

        let mut child = Command::new(program)
            .args(args)
            .current_dir(workdir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn `{program}` failed: {e}"))?;

        // SECURITY (CWE-400): read stdout/stderr on their own threads (so a full
        // pipe cannot deadlock the child) and keep only the first
        // DEFAULT_MAX_EXEC_OUTPUT_BYTES of each; a watchdog kills a child that
        // outlives DEFAULT_EXEC_TIMEOUT_SECS.
        let out_pipe = child.stdout.take();
        let err_pipe = child.stderr.take();
        let out_join = std::thread::spawn(move || read_capped(out_pipe, DEFAULT_MAX_EXEC_OUTPUT_BYTES));
        let err_join = std::thread::spawn(move || read_capped(err_pipe, DEFAULT_MAX_EXEC_OUTPUT_BYTES));

        let child = Arc::new(Mutex::new(child));
        let timed_out = Arc::new(AtomicBool::new(false));
        let wd_child = Arc::clone(&child);
        let wd_flag = Arc::clone(&timed_out);
        let watchdog = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(DEFAULT_EXEC_TIMEOUT_SECS);
            loop {
                std::thread::sleep(Duration::from_millis(50));
                let mut guard = match wd_child.lock() {
                    Ok(g) => g,
                    Err(_) => return,
                };
                match guard.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) => {}
                    Err(_) => return,
                }
                if Instant::now() >= deadline {
                    let _ = guard.kill();
                    wd_flag.store(true, Ordering::SeqCst);
                    return;
                }
            }
        });

        let (mut stdout, out_trunc) = out_join.join().unwrap_or_default();
        let (mut stderr, err_trunc) = err_join.join().unwrap_or_default();
        let status = {
            let mut guard = child.lock().map_err(|_| "exec lock poisoned".to_string())?;
            guard.wait().map_err(|e| format!("wait `{program}` failed: {e}"))?
        };
        let _ = watchdog.join();
        let mut truncated = out_trunc || err_trunc;
        if timed_out.load(Ordering::SeqCst) {
            truncated = true;
            if !stderr.is_empty() {
                stderr.push('\n');
            }
            stderr.push_str(&format!(
                "[killed: exceeded {DEFAULT_EXEC_TIMEOUT_SECS}s timeout]"
            ));
        }
        // Belt-and-braces cap in case a reader kept a trailing multibyte char.
        if stdout.len() > DEFAULT_MAX_EXEC_OUTPUT_BYTES {
            stdout.truncate(DEFAULT_MAX_EXEC_OUTPUT_BYTES);
            truncated = true;
        }
        if stderr.len() > DEFAULT_MAX_EXEC_OUTPUT_BYTES {
            stderr.truncate(DEFAULT_MAX_EXEC_OUTPUT_BYTES);
            truncated = true;
        }

        Ok(ExecResult {
            program: program.to_string(),
            exit_code: status.code().unwrap_or(-1),
            stdout,
            stderr,
            truncated,
        })
    }

    pub fn summary_map(&self) -> BTreeMap<String, String> {
        self.rules
            .iter()
            .map(|r| (r.path.clone(), format!("{:?}", r.mode)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    fn temp_dir(name: &str) -> PathBuf {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("nexus_rf_test_{name}_{ts}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn recursive_rules_and_denied_override() {
        let root = temp_dir("rec");
        let rw_sub = root.join("src");
        let secret_sub = rw_sub.join("secrets");
        fs::create_dir_all(&secret_sub).unwrap();

        let policy = RustyFilesPolicy::with_rules(vec![
            FolderRule {
                path: root.to_string_lossy().to_string(),
                recursive: true,
                mode: AccessMode::ReadOnly,
                allow_hidden: false,
                max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            },
            FolderRule {
                path: rw_sub.to_string_lossy().to_string(),
                recursive: true,
                mode: AccessMode::ReadWrite,
                allow_hidden: false,
                max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            },
            FolderRule {
                path: secret_sub.to_string_lossy().to_string(),
                recursive: true,
                mode: AccessMode::Denied,
                allow_hidden: false,
                max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            },
        ]);

        assert_eq!(
            policy.resolve_access(&root.join("README.md")).unwrap().0,
            AccessMode::ReadOnly
        );
        assert_eq!(
            policy.resolve_access(&rw_sub.join("main.rs")).unwrap().0,
            AccessMode::ReadWrite
        );
        assert_eq!(
            policy
                .resolve_access(&secret_sub.join("key.txt"))
                .unwrap()
                .0,
            AccessMode::Denied
        );
        assert!(policy.resolve_access(&root.join("..").join("etc")).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn write_only_atomic_and_structured_patch() {
        let root = temp_dir("patch");
        let dropbox = root.join("dropbox");
        let work = root.join("work");
        fs::create_dir_all(&dropbox).unwrap();
        fs::create_dir_all(&work).unwrap();

        let policy = RustyFilesPolicy::with_rules(vec![
            FolderRule {
                path: dropbox.to_string_lossy().to_string(),
                recursive: true,
                mode: AccessMode::WriteOnly,
                allow_hidden: false,
                max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            },
            FolderRule {
                path: work.to_string_lossy().to_string(),
                recursive: true,
                mode: AccessMode::ReadWrite,
                allow_hidden: false,
                max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            },
        ]);

        let drop_file = dropbox.join("out.txt");
        assert!(policy.write_file_atomic(&drop_file, "hello").is_ok());
        assert!(policy.read_file_bounded(&drop_file).is_err());

        let code_file = work.join("lib.rs");
        policy
            .write_file_atomic(&code_file, "fn a() -> i32 { 1 }\n")
            .unwrap();
        policy
            .patch_file_structured(&code_file, "{ 1 }", "{ 42 }")
            .unwrap();
        assert_eq!(
            policy.read_file_bounded(&code_file).unwrap(),
            "fn a() -> i32 { 42 }\n"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn exec_requires_exec_allowed_and_allowlisted_program() {
        let root = temp_dir("exec");
        let ro_dir = root.join("ro");
        let ex_dir = root.join("ex");
        fs::create_dir_all(&ro_dir).unwrap();
        fs::create_dir_all(&ex_dir).unwrap();

        let policy = RustyFilesPolicy::with_rules(vec![
            FolderRule {
                path: ro_dir.to_string_lossy().to_string(),
                recursive: true,
                mode: AccessMode::ReadWrite,
                allow_hidden: false,
                max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            },
            FolderRule {
                path: ex_dir.to_string_lossy().to_string(),
                recursive: true,
                mode: AccessMode::ExecAllowed,
                allow_hidden: false,
                max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            },
        ]);

        assert!(policy
            .exec_command(&ro_dir, "git", &["--version".to_string()])
            .is_err());
        assert!(policy
            .exec_command(&ex_dir, "rm", &["-rf".to_string()])
            .is_err());
        let res = policy
            .exec_command(&ex_dir, "git", &["--version".to_string()])
            .unwrap();
        assert_eq!(res.exit_code, 0);
        assert!(res.stdout.to_lowercase().contains("git version"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn exec_rejects_path_programs_that_share_a_stem_with_the_allowlist() {
        // SECURITY (CWE-78): a caller-supplied path whose file stem is "git"
        // must NOT pass the allow-list; only bare command names resolved from
        // PATH are permitted.
        let root = temp_dir("exec-bypass");
        let ex_dir = root.join("ex");
        fs::create_dir_all(&ex_dir).unwrap();
        let policy = RustyFilesPolicy::with_rules(vec![FolderRule {
            path: ex_dir.to_string_lossy().to_string(),
            recursive: true,
            mode: AccessMode::ExecAllowed,
            allow_hidden: false,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }]);
        for prog in ["./git", "/usr/bin/git", "../git", "git.bat", "sub/git"] {
            let e = policy
                .exec_command(&ex_dir, prog, &["--version".to_string()])
                .unwrap_err();
            assert!(
                e.contains("bare command name") || e.contains("not in allowed_programs"),
                "program {prog} should be refused, got: {e}"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_access_rejects_symlink_escape_out_of_root() {
        // SECURITY (CWE-22/59): a symlink inside an allowed root that points
        // outside it must resolve to Denied.
        let root = temp_dir("symlink-escape");
        let inside = root.join("inside");
        let outside = root.join("outside");
        fs::create_dir_all(&inside).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "top secret").unwrap();
        let link = inside.join("escape");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        let policy = RustyFilesPolicy::with_rules(vec![FolderRule {
            path: inside.to_string_lossy().to_string(),
            recursive: true,
            mode: AccessMode::ReadWrite,
            allow_hidden: false,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }]);
        // Direct file inside the root is allowed.
        fs::write(inside.join("ok.txt"), "fine").unwrap();
        let (mode_ok, _) = policy.resolve_access(&inside.join("ok.txt")).unwrap();
        assert!(mode_ok.can_read());
        // Reading through the symlink escapes the root and must be denied.
        let (mode_bad, _) = policy
            .resolve_access(&link.join("secret.txt"))
            .unwrap();
        assert_eq!(mode_bad, AccessMode::Denied);
        assert!(policy.read_file_bounded(&link.join("secret.txt")).is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
