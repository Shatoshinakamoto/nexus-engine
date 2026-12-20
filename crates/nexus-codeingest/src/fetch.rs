// =============================================================================
// File: crates/nexus-codeingest/src/fetch.rs
// Purpose: fetch a public repository into a scratch folder, learn from it, and ALWAYS delete the scratch folder
//          (success, error or panic): `learn_remote` is the whole "crawl, train, prune" cycle.
// Inputs:  a repository URL (operator-supplied, checked against a host allow-list), limits.
// Trust boundary: the repository content is untrusted data; it is only read as bytes. `git` is the one subprocess,
//          started with hooks, credentials, prompts, system config and non-https protocols all disabled.
// Security controls:
//   - https only, host allow-list (github.com, gitlab.com, codeberg.org, bitbucket.org, plus operator additions);
//     `owner/repo` allow-listed characters, no `..`, no userinfo, no port, no query (CWE-918, CWE-22, CWE-88).
//   - argument vector, never a shell; the URL follows `--` so it cannot be read as an option (CWE-88).
//   - depth-1 single-branch clone, no tags, symlinks off, submodules off; wall-clock timeout kills git (CWE-400).
//   - scratch dir created exclusively with mode 0700 and removed by a drop guard (CWE-377, CWE-459).
// =============================================================================

use crate::ingest::{ingest_dir, Limits, Report};
use crate::store::Store;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const DEFAULT_HOSTS: &[&str] = &["github.com", "gitlab.com", "codeberg.org", "bitbucket.org"];
static COUNTER: AtomicU64 = AtomicU64::new(1);

/// A validated repository location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    pub host: String,
    pub path: String,
    pub clone_url: String,
}

fn seg_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s != "."
        && s != ".."
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// Validates `https://<host>/<owner>/<repo>[.git][/]` (GitLab sub-groups allowed: up to 5 segments).
pub fn parse_remote(url: &str, extra_hosts: &[String]) -> Result<Remote, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or("only https:// repository URLs are accepted")?;
    let (host, path) = rest.split_once('/').ok_or("URL has no repository path")?;
    if host.contains('@') || host.contains(':') || host.is_empty() {
        return Err("URL host may not contain credentials or a port".into());
    }
    let host = host.to_ascii_lowercase();
    if !DEFAULT_HOSTS.contains(&host.as_str())
        && !extra_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host))
    {
        return Err(format!("host '{host}' is not on the allow-list"));
    }
    let path = path.trim_end_matches('/').trim_end_matches(".git");
    let segs: Vec<&str> = path.split('/').collect();
    if segs.len() < 2 || segs.len() > 5 || !segs.iter().all(|s| seg_ok(s)) {
        return Err("repository path must be owner/repo with plain names".into());
    }
    let path = segs.join("/");
    Ok(Remote {
        clone_url: format!("https://{host}/{path}.git"),
        host,
        path,
    })
}

/// A scratch directory that is deleted when dropped.
pub struct Workspace {
    dir: PathBuf,
}

impl Workspace {
    pub fn create(base: &Path) -> Result<Self, String> {
        fs::create_dir_all(base).map_err(|e| format!("cannot create scratch base: {e}"))?;
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!(".codeingest-{}-{n}", std::process::id()));
        fs::create_dir(&dir).map_err(|e| format!("cannot create scratch folder: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self { dir })
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn git(args: &[&str], cwd: Option<&Path>, timeout: Duration) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.args([
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.symlinks=false",
        "-c",
        "credential.helper=",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "-c",
        "submodule.recurse=false",
    ])
    .args(args)
    .env("GIT_TERMINAL_PROMPT", "0")
    .env("GIT_CONFIG_NOSYSTEM", "1")
    .env("GIT_ASKPASS", "true")
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    if let Some(c) = cwd {
        cmd.current_dir(c);
    }
    run_with_timeout(cmd, timeout)
}

fn run_with_timeout(mut cmd: Command, timeout: Duration) -> Result<String, String> {
    let mut child = cmd.spawn().map_err(|e| format!("cannot start git: {e}"))?;
    let t0 = Instant::now();
    loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(st) => {
                let mut out = String::new();
                if let Some(mut so) = child.stdout.take() {
                    use std::io::Read;
                    let _ = so.by_ref().take(64 * 1024).read_to_string(&mut out);
                }
                return if st.success() {
                    Ok(out)
                } else {
                    Err(format!("git exited with {st}"))
                };
            }
            None if t0.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("git timed out".into());
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// Options for a fetch.
#[derive(Debug, Clone)]
pub struct FetchOptions {
    pub extra_hosts: Vec<String>,
    pub timeout: Duration,
    pub limits: Limits,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            extra_hosts: Vec::new(),
            timeout: Duration::from_secs(300),
            limits: Limits::default(),
        }
    }
}

/// Clones `remote` into a fresh workspace under `scratch_base`, learns from it, deletes the workspace, returns the
/// report. The workspace is gone when this returns, whatever the result.
pub fn learn_remote(
    url: &str,
    scratch_base: &Path,
    store: &mut Store,
    opts: &FetchOptions,
) -> Result<Report, String> {
    let remote = parse_remote(url, &opts.extra_hosts)?;
    let ws = Workspace::create(scratch_base)?;
    let repo_dir = ws.path().join("repo");
    let dest = repo_dir.to_string_lossy().into_owned();
    git(
        &[
            "clone",
            "--depth",
            "1",
            "--no-tags",
            "--single-branch",
            "--no-recurse-submodules",
            "--",
            &remote.clone_url,
            &dest,
        ],
        None,
        opts.timeout,
    )?;
    let rev = git(
        &["rev-parse", "HEAD"],
        Some(&repo_dir),
        Duration::from_secs(30),
    )
    .map(|s| s.trim().to_string())?;
    learn_local_clone(
        &repo_dir,
        &format!("https://{}/{}", remote.host, remote.path),
        &rev,
        store,
        &opts.limits,
    )
    // `ws` drops here: the clone is deleted.
}

/// Learns from an already present folder under a source name (used for local trees and tests).
pub fn learn_local_clone(
    dir: &Path,
    source: &str,
    rev: &str,
    store: &mut Store,
    lim: &Limits,
) -> Result<Report, String> {
    ingest_dir(dir, source, rev, store, lim)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation() {
        assert!(parse_remote("https://github.com/rust-lang/rust", &[]).is_ok());
        assert_eq!(
            parse_remote("https://GitHub.com/a/b.git/", &[])
                .unwrap()
                .clone_url,
            "https://github.com/a/b.git"
        );
        for bad in [
            "http://github.com/a/b",
            "https://evil.com/a/b",
            "https://github.com:8080/a/b",
            "https://user:pw@github.com/a/b",
            "https://github.com/a",
            "https://github.com/a/../b",
            "https://github.com/-x/y",
            "https://github.com/a/b?x=1",
            "file:///etc/passwd",
            "https://github.com/a/b c",
        ] {
            assert!(parse_remote(bad, &[]).is_err(), "{bad}");
        }
        assert!(parse_remote("https://git.example.org/a/b", &["git.example.org".into()]).is_ok());
    }

    #[test]
    fn workspace_is_removed_on_drop() {
        let base = std::env::temp_dir().join(format!("ci-ws-{}", std::process::id()));
        let p;
        {
            let ws = Workspace::create(&base).unwrap();
            p = ws.path().to_path_buf();
            fs::write(p.join("x"), b"1").unwrap();
            assert!(p.exists());
        }
        assert!(!p.exists());
        let _ = fs::remove_dir_all(&base);
    }
}
