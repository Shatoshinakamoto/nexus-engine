//! File: claude-rust/core/src/explain_diff.rs
//!
//! Purpose: NTI-108 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), `nexus explain`: the explain outline of a
//! large diff (checked / reached / assumed / unexplained marks per changed symbol, callees first) from the shared
//! library `nexus_codescan::explain`. This module gets the three inputs the library needs:
//!
//! - **a patch file** (`--diff FILE`, or `-` for stdin) plus the folder holding the new side: nothing is run;
//! - **a commit range** (`BASE..HEAD`, or `BASE` meaning `BASE..HEAD`) in a git folder: git makes the patch and
//!   the commit messages, and the new side is read from git's objects at HEAD (the working tree is not used);
//! - **nothing**: the uncommitted changes in the folder (`git diff HEAD`), new side read from the folder.
//!
//! Inputs and trust boundaries: the folder, its files and its `.git` may have been written by a model (an agent
//! working there), so they are untrusted. The person's own git program and global config are trusted.
//!
//! Security controls:
//! - **git only from a plain repository (NTI-85 rule, CWE-94).** Repository config can make git start programs
//!   (`core.fsmonitor`, `diff.external`, textconv and filter drivers, `log.showSignature` + `gpg.program`, a
//!   promisor remote's fetch, `include.path` to more config ...). Before git is started, `.git/config` is read
//!   here and every key must be on an allow-list of keys git never runs anything for; any other key refuses the
//!   command with the patch-file route as the way out. `.git` must be a real folder (no gitfile, no link).
//! - **git hardened on top:** fixed argument lists, no shell (CWE-78); revisions checked by `docs_kit::valid_rev`
//!   and passed after `--end-of-options` (CWE-88); `-c core.fsmonitor=false`, `core.pager=cat`,
//!   `log.showSignature=false`, `protocol.allow=never` (no network, also no lazy fetch), `--no-ext-diff`,
//!   `--no-textconv`, fixed `a/` `b/` prefixes; `GIT_DIR`/`GIT_WORK_TREE` set to this folder (an inherited
//!   `GIT_DIR` cannot point git at another config); no prompts, no pager, no optional locks; stdin closed;
//!   output capped (CWE-400).
//! - **new side from objects:** in range mode files are read with `git cat-file blob OID` after `ls-tree` shows a
//!   regular file (mode 100644/100755) no larger than the library's cap; links and submodules are never read.
//! - Errors name no absolute path and no OS error (CWE-209); names from the repository shown in errors are cut to
//!   safe characters (CWE-150).
//!
//! Dependencies: nexus-codescan (the outline), docs_kit::valid_rev (revision check shared with the documenter).

use crate::docs_kit::valid_rev;
use nexus_codescan::explain::{explain, safe_rel, DirTree, Outline, Tree, MAX_DIFF, MAX_FILE};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Largest commit message text read for a range (bytes).
const MAX_MESSAGE: usize = 1 << 20;
/// Largest `ls-tree` listing read (bytes).
const MAX_LISTING: usize = 64 << 20;
/// Largest `.git/config` read (bytes).
const MAX_CONFIG: usize = 256 << 10;

/// What to explain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A patch file (or stdin text already read) and the folder holding its new side. No git.
    Patch {
        diff: String,
        root: PathBuf,
        message: String,
    },
    /// A commit range in a git folder: `base..head`.
    Range { root: PathBuf, base: String, head: String },
    /// The uncommitted changes in a git folder (working tree against HEAD).
    WorkingTree { root: PathBuf },
}

/// Parses `BASE..HEAD` or `BASE` (meaning `BASE..HEAD`); both revisions must pass [`valid_rev`].
///
/// Security: `valid_rev` refuses a leading `-` and other characters, so a revision cannot become a git option
/// (CWE-88); `...` (symmetric difference) is refused, only `..` is understood.
pub fn parse_range(s: &str) -> Result<(String, String), String> {
    let (base, head) = match s.split_once("..") {
        Some((b, h)) => (b, if h.is_empty() { "HEAD" } else { h }),
        None => (s, "HEAD"),
    };
    if !valid_rev(base) || !valid_rev(head) {
        return Err("the range must be BASE..HEAD or BASE (names, hashes or HEAD~N; no options)".into());
    }
    Ok((base.to_string(), head.to_string()))
}

/// Keeps only safe characters of a name read from the repository before it is shown (CWE-150, CWE-117).
fn shown(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(80)
        .collect()
}

/// True if git never starts a program because of this repository config key (`section.key`, or
/// `section.<subsection>.key` with the subsection replaced by `*`), all lower case.
///
/// Security: deny by default (NIST CM-7, CWE-94). Everything here is either read only by commands this module
/// never runs (push, pull, commit, rebase) or only formats output that the fixed flags override.
fn config_key_allowed(key: &str) -> bool {
    const PLAIN: &[&str] = &[
        "core.repositoryformatversion",
        "core.filemode",
        "core.bare",
        "core.logallrefupdates",
        "core.ignorecase",
        "core.precomposeunicode",
        "core.symlinks",
        "core.autocrlf",
        "core.eol",
        "core.safecrlf",
        "core.quotepath",
        "core.checkstat",
        "core.trustctime",
        "core.abbrev",
        "core.longpaths",
        "core.untrackedcache",
        "core.commitgraph",
        "core.multipackindex",
        "core.sparsecheckout",
        "core.sparsecheckoutcone",
        "core.splitindex",
        "core.protecthfs",
        "core.protectntfs",
        "core.fscache",
        "extensions.objectformat",
        "extensions.refstorage",
        "user.name",
        "user.email",
        "user.signingkey",
        "user.useconfigonly",
        "init.defaultbranch",
        "pull.rebase",
        "pull.ff",
        "push.default",
        "push.autosetupremote",
        "fetch.prune",
        "fetch.prunetags",
        "merge.conflictstyle",
        "merge.ff",
        "rebase.autostash",
        "rebase.autosquash",
        "rebase.updaterefs",
        "rerere.enabled",
        "rerere.autoupdate",
        "diff.algorithm",
        "diff.renames",
        "diff.colormoved",
        "diff.mnemonicprefix",
        "diff.noprefix",
        "diff.context",
        "diff.indentheuristic",
        "gc.auto",
        "column.ui",
        "index.version",
        "feature.manyfiles",
        "lfs.repositoryformatversion",
        "remote.*.url",
        "remote.*.pushurl",
        "remote.*.fetch",
        "remote.*.tagopt",
        "remote.*.prune",
        "remote.*.mirror",
        "remote.*.push",
        // Written by the GitHub CLI (`gh repo set-default`); read only by gh.
        "remote.*.gh-resolved",
        "submodule.*.url",
        "submodule.*.active",
        "submodule.*.branch",
    ];
    if PLAIN.contains(&key) {
        return true;
    }
    // `branch.<name>.*` is only read by pull/push/rebase/merge (none run programs); tools add their own keys there.
    // `color.*`, `advice.*`, `i18n.*` only change messages and colours (`--no-color` is passed).
    let mut parts = key.splitn(2, '.');
    matches!(parts.next(), Some("branch" | "color" | "advice" | "i18n"))
}

/// Reads `.git/config` and checks every key against [`config_key_allowed`].
///
/// Errors: not a plain git folder (no `.git` folder, `.git` is a file or link, config missing or too big), a line
/// that is not a section, a comment or `key [= value]`, an `[include]`/`[includeIf]` section, or a key not on the
/// list (named, cut to safe characters).
pub fn check_repo_config(root: &Path) -> Result<(), String> {
    let git_dir = root.join(".git");
    // SECURITY: `.git` must be a real folder here: a gitfile or link would make git read another config than the
    // one checked below (CWE-59).
    let md = std::fs::symlink_metadata(&git_dir).map_err(|_| "this folder is not a git repository".to_string())?;
    if !md.is_dir() {
        return Err(
            "`.git` here is a file or a link (a linked worktree or submodule); make the patch yourself and \
                    use --diff"
                .into(),
        );
    }
    check_config_file(&git_dir.join("config")).map_err(|e| match e {
        ConfigRefusal::Unreadable(why) => format!("this repository's {why}"),
        ConfigRefusal::Include => "this repository's .git/config includes other config files; nexus explain does not \
                            run git there. Make the patch yourself and use --diff"
            .into(),
        ConfigRefusal::Key(key) => format!(
            "this repository's .git/config sets `{key}`, which can make git start a program; nexus explain does not \
             run git here. Make the patch yourself (git diff --unified=0 BASE HEAD > change.patch) and run \
             nexus explain --diff change.patch"
        ),
    })
}

/// Why a repository config file is not trusted (each caller words its own way out).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ConfigRefusal {
    /// Missing, a link, too large, or a line that is not plain config.
    Unreadable(&'static str),
    /// It pulls in other config files.
    Include,
    /// A key that is not on the allow-list (shown in safe characters).
    Key(String),
}

/// Checks every key of a git config file against [`config_key_allowed`]. Shared with crate::git_run.
/// Security: deny by default (CWE-94, NIST CM-7); links and big files are refused (CWE-59, CWE-400).
pub(crate) fn check_config_file(cfg: &Path) -> Result<(), ConfigRefusal> {
    use ConfigRefusal::Unreadable;
    let cmd = std::fs::symlink_metadata(cfg).map_err(|_| Unreadable(".git/config is missing"))?;
    if !cmd.is_file() || cmd.len() as usize > MAX_CONFIG {
        return Err(Unreadable(".git/config is a link or too large"));
    }
    let text = std::fs::read_to_string(cfg).map_err(|_| Unreadable(".git/config cannot be read"))?;
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        // SECURITY: a line that ends with a backslash is refused. Whether git continues it on the next line depends on
        // quoting, escapes and comments (an escaped backslash or a comment does not continue); a wrong guess skips a key
        // that git reads (CWE-436, CWE-94). Until 2026-12-26 such a next line was skipped unchecked.
        if line.ends_with('\\') {
            return Err(Unreadable(".git/config has a line that ends with a backslash"));
        }
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let Some(end) = rest.find(']') else {
                return Err(Unreadable(".git/config has a line it cannot read"));
            };
            let head = rest[..end].trim();
            // `[section "sub"]` or `[section.sub]` (old form): keep the section name, mark a subsection with `*`.
            let (name, has_sub) = match head.split_once([' ', '\t', '.']) {
                Some((n, _)) => (n, true),
                None => (head, false),
            };
            let name = name.to_ascii_lowercase();
            if name == "include" || name == "includeif" {
                return Err(ConfigRefusal::Include);
            }
            section = if has_sub { format!("{name}.*") } else { name };
            // Anything after `]` on the same line is a key (allowed by git); check it too.
            let tail = rest[end + 1..].trim();
            if tail.is_empty() || tail.starts_with('#') || tail.starts_with(';') {
                continue;
            }
            check_key_line(&section, tail)?;
            continue;
        }
        if section.is_empty() {
            return Err(Unreadable(".git/config has a key outside any section"));
        }
        check_key_line(&section, line)?;
    }
    Ok(())
}

/// Checks one `key [= value]` line of section `section` (see [`check_config_file`]).
fn check_key_line(section: &str, line: &str) -> Result<(), ConfigRefusal> {
    let key = line.split(['=', ' ', '\t']).next().unwrap_or("").to_ascii_lowercase();
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(ConfigRefusal::Unreadable(".git/config has a line it cannot read"));
    }
    let full = format!("{section}.{key}");
    if config_key_allowed(&full) {
        Ok(())
    } else {
        Err(ConfigRefusal::Key(shown(&full.replace(".*.", ".<name>."))))
    }
}

/// Runs git in `root` with the hardening of the module header and returns stdout, cut at `cap` bytes.
///
/// Security: argv only (CWE-78); config overrides for every program-starting key git reads in these commands;
/// `GIT_DIR`/`GIT_WORK_TREE` pinned to `root`; no prompt, pager, optional locks or network; stdin closed; stderr
/// dropped (it may hold paths, CWE-209); output capped (CWE-400).
fn git(root: &Path, args: &[&str], cap: usize) -> Result<Vec<u8>, String> {
    // The plain `C:\...` form on Windows: git joins names with `/`, and Windows does not accept `/` after `\\?\`.
    let root = crate::fsutil::plain_path(root);
    let mut cmd = Command::new("git");
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.pager=cat",
        "-c",
        "log.showSignature=false",
        "-c",
        "protocol.allow=never",
        "-c",
        "core.hooksPath=/dev/null",
        "--no-pager",
    ]);
    cmd.args(args);
    for v in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_EXTERNAL_DIFF",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
    ] {
        cmd.env_remove(v);
    }
    cmd.env("GIT_DIR", root.join(".git"))
        .env("GIT_WORK_TREE", root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_NO_LAZY_FETCH", "1")
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|_| "git could not be started".to_string())?;
    let mut buf = Vec::new();
    if let Some(out) = child.stdout.take() {
        let _ = out.take(cap as u64 + 1).read_to_end(&mut buf);
    }
    if buf.len() > cap {
        let _ = child.kill();
        let _ = child.wait();
        return Err("git printed more than nexus explain reads (the change is too large)".into());
    }
    let status = child.wait().map_err(|_| "git failed".to_string())?;
    if !status.success() {
        return Err("git refused the request (is this a git repository, and do the revisions exist?)".into());
    }
    Ok(buf)
}

/// NTI-108 "prove the marks": `Ok` when the folder's files ARE the new side of `head` - the folder is a plain
/// repository ([`check_repo_config`]), `head` is the commit checked out, and no tracked file differs from it. The
/// mutation check edits files on disk and must be able to say "git checkout" restores them.
///
/// Errors: fixed texts (not a plain repository, `head` is not the checked-out commit, uncommitted edits).
///
/// Security: the same hardened git as the outline (CWE-94, CWE-88); the revision is checked by `valid_rev`.
pub fn check_clean_at(root: &Path, head: &str) -> Result<(), String> {
    check_repo_config(root)?;
    if !valid_rev(head) {
        return Err("the range end is not a revision name".into());
    }
    let want = format!("{head}^{{commit}}");
    let at = git(
        root,
        &["rev-parse", "--verify", "--quiet", "--end-of-options", &want],
        4096,
    )?;
    let now = git(
        root,
        &["rev-parse", "--verify", "--quiet", "--end-of-options", "HEAD^{commit}"],
        4096,
    )?;
    if at != now {
        return Err("the range must end at the commit checked out in the folder (HEAD) to prove the marks".into());
    }
    let st = git(
        root,
        &[
            "status",
            "--porcelain=v1",
            "--untracked-files=no",
            "--ignore-submodules=all",
        ],
        1 << 20,
    )?;
    if !st.is_empty() {
        return Err("the folder has uncommitted edits; commit or stash them before proving the marks".into());
    }
    Ok(())
}

/// The new side of a range, read from git's objects at one commit.
struct GitTree {
    root: PathBuf,
    /// path -> (object id, size) for regular files only.
    files: HashMap<String, (String, u64)>,
}

impl GitTree {
    /// Lists the whole tree of `rev` once (`ls-tree -r -l -z`); links, submodules and other modes are left out.
    fn new(root: &Path, rev: &str) -> Result<Self, String> {
        let out = git(
            root,
            &["ls-tree", "-r", "-l", "-z", "--full-tree", "--end-of-options", rev],
            MAX_LISTING,
        )?;
        let mut files = HashMap::new();
        for rec in out.split(|b| *b == 0) {
            // `<mode> SP <type> SP <oid> SP+ <size> TAB <path>`
            let Some(tab) = rec.iter().position(|b| *b == b'\t') else {
                continue;
            };
            let (meta, path) = (&rec[..tab], &rec[tab + 1..]);
            let meta = String::from_utf8_lossy(meta);
            let f: Vec<&str> = meta.split_whitespace().collect();
            let [mode, kind, oid, size] = f[..] else { continue };
            // SECURITY: regular files only; 120000 (link) and 160000 (submodule) are never read (CWE-59).
            if kind != "blob" || !(mode == "100644" || mode == "100755") {
                continue;
            }
            if !(oid.len() == 40 || oid.len() == 64) || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let (Ok(size), Ok(path)) = (size.parse::<u64>(), std::str::from_utf8(path)) else {
                continue;
            };
            files.insert(path.to_string(), (oid.to_string(), size));
        }
        Ok(GitTree {
            root: root.to_path_buf(),
            files,
        })
    }
}

impl Tree for GitTree {
    fn read(&self, rel: &str) -> Option<Vec<u8>> {
        safe_rel(rel)?;
        let (oid, size) = self.files.get(rel)?;
        if *size > MAX_FILE {
            return None;
        }
        // SECURITY: the object id is hex checked above; `cat-file blob` applies no filters or textconv.
        git(&self.root, &["cat-file", "blob", oid], MAX_FILE as usize).ok()
    }

    fn list(&self, rel_dir: &str, limit: usize) -> Vec<String> {
        let pre = format!("{rel_dir}/");
        let mut out: Vec<String> = self
            .files
            .keys()
            .filter(|k| k.starts_with(&pre) && !k[pre.len()..].contains('/'))
            .cloned()
            .collect();
        out.sort();
        out.truncate(limit);
        out
    }
}

/// What `run` found besides the outline (shown as notes by the CLI).
#[derive(Debug, Default)]
pub struct Notes {
    /// Working-tree mode: untracked files are not in `git diff HEAD`.
    pub untracked_hint: bool,
    /// NTI-135: the change itself, per file, with 3 lines of context (what a person reads in git).
    pub view: nexus_codescan::explain_view::DiffView,
}

/// Builds the outline for `source`.
///
/// Errors: the patch is too large; in range and working-tree modes the folder is not a plain git repository
/// ([`check_repo_config`]) or git refused (unknown revision, not a repository).
pub fn run(source: &Source) -> Result<(Outline, Notes), String> {
    match source {
        Source::Patch { diff, root, message } => {
            let o = explain(diff, &DirTree::new(root), message).map_err(str::to_string)?;
            // The person's own patch is the view (its context is whatever they asked git for).
            let view = nexus_codescan::explain_view::split_files(diff);
            Ok((
                o,
                Notes {
                    untracked_hint: false,
                    view,
                },
            ))
        }
        Source::Range { root, base, head } => {
            check_repo_config(root)?;
            let range = format!("{base}..{head}");
            let diff = git(root, &diff_args(&[base, head]), MAX_DIFF)?;
            let message = git(
                root,
                &["log", "--format=%B", "--no-color", "--end-of-options", &range],
                MAX_MESSAGE,
            )
            .unwrap_or_default();
            let tree = GitTree::new(root, head)?;
            let o = explain(
                &String::from_utf8_lossy(&diff),
                &tree,
                &String::from_utf8_lossy(&message),
            )
            .map_err(str::to_string)?;
            Ok((
                o,
                Notes {
                    untracked_hint: false,
                    view: view_of(root, &[base, head]),
                },
            ))
        }
        Source::WorkingTree { root } => {
            check_repo_config(root)?;
            let diff = git(root, &diff_args(&["HEAD"]), MAX_DIFF)?;
            let o = explain(&String::from_utf8_lossy(&diff), &DirTree::new(root), "").map_err(str::to_string)?;
            Ok((
                o,
                Notes {
                    untracked_hint: true,
                    view: view_of(root, &["HEAD"]),
                },
            ))
        }
    }
}

/// NTI-135: the same `git diff` as the outline's but with 3 lines of context, split per file for people to read.
/// The repository config was already checked by the caller; a failure gives an empty view, never an error (the
/// outline stands without it).
fn view_of(root: &Path, revs: &[&str]) -> nexus_codescan::explain_view::DiffView {
    let mut args = diff_args(revs);
    // SECURITY: the only change from the outline's argument list is the context size (fixed text, CWE-88).
    if let Some(u) = args.iter_mut().find(|a| **a == "--unified=0") {
        *u = "--unified=3";
    }
    match git(root, &args, MAX_DIFF) {
        Ok(d) => nexus_codescan::explain_view::split_files(&String::from_utf8_lossy(&d)),
        Err(_) => Default::default(),
    }
}

/// The fixed `git diff` arguments: no context, no external diff or textconv, no colour, no renames, fixed `a/`
/// `b/` prefixes (repository settings such as `diff.noprefix` cannot change the paths read back), revisions last.
fn diff_args<'a>(revs: &[&'a str]) -> Vec<&'a str> {
    let mut a = vec![
        "diff",
        "--unified=0",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--no-renames",
        "--no-relative",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--end-of-options",
    ];
    a.extend_from_slice(revs);
    a.push("--");
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nti108-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// git on this test's own scratch folder only, with an empty HOME and no system config.
    fn sh_git(dir: &Path, args: &[&str]) -> bool {
        // On Windows git also needs the system folder and a temporary folder.
        crate::fsutil::test_os::windows_basics(Command::new("git").env_clear())
            .args(args)
            .current_dir(dir)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@invalid")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@invalid")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    const LIB: &str = "/// Adds tax.\npub fn add_tax(x: u32) -> u32 {\n    round_cents(x) + 1\n}\n\npub fn round_cents(x: u32) -> u32 {\n    x\n}\n";
    const TEST: &str = "#[test]\nfn adds_tax() {\n    assert_eq!(shop::add_tax(1), 2);\n}\n";

    /// A scratch repository with one base commit and one commit adding the shop crate.
    fn repo(tag: &str) -> Option<PathBuf> {
        let r = tmp(tag);
        if !sh_git(&r, &["init", "-q"]) {
            eprintln!("git not available: skipped");
            let _ = fs::remove_dir_all(&r);
            return None;
        }
        fs::write(r.join("README.md"), "base\n").unwrap();
        assert!(sh_git(&r, &["add", "."]) && sh_git(&r, &["commit", "-qm", "base"]));
        fs::create_dir_all(r.join("shop/src")).unwrap();
        fs::create_dir_all(r.join("shop/tests")).unwrap();
        fs::write(r.join("shop/src/lib.rs"), LIB).unwrap();
        fs::write(r.join("shop/tests/tax.rs"), TEST).unwrap();
        assert!(sh_git(&r, &["add", "."]) && sh_git(&r, &["commit", "-qm", "round_cents keeps cents"]));
        Some(r)
    }

    #[test]
    fn ranges_are_checked() {
        assert_eq!(parse_range("main..HEAD").unwrap(), ("main".into(), "HEAD".into()));
        assert_eq!(parse_range("HEAD~3").unwrap(), ("HEAD~3".into(), "HEAD".into()));
        assert_eq!(parse_range("v1..").unwrap(), ("v1".into(), "HEAD".into()));
        for bad in ["--output=/tmp/x", "a...b", "-x..HEAD", "a..--exec", "", "a b"] {
            assert!(parse_range(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_commit_range_is_explained_from_git_objects() {
        let Some(r) = repo("range") else { return };
        // The working tree differs from HEAD: the outline must still be about the commit.
        fs::write(r.join("shop/src/lib.rs"), "garbage\n").unwrap();
        let (o, _) = run(&Source::Range {
            root: r.clone(),
            base: "HEAD~1".into(),
            head: "HEAD".into(),
        })
        .unwrap();
        let mark = |n: &str| o.symbols.iter().find(|s| s.name == n).map(|s| s.mark.as_str());
        assert_eq!(mark("add_tax"), Some("checked"));
        assert_eq!(mark("round_cents"), Some("reached"));
        assert_eq!(o.tests_changed, 1);
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn uncommitted_changes_are_explained_from_the_folder() {
        let Some(r) = repo("worktree") else { return };
        fs::write(
            r.join("shop/src/lib.rs"),
            format!("{LIB}\npub fn lonely_helper() -> u32 {{\n    7\n}}\n"),
        )
        .unwrap();
        let (o, notes) = run(&Source::WorkingTree { root: r.clone() }).unwrap();
        assert!(notes.untracked_hint);
        assert_eq!(o.symbols.len(), 1);
        assert_eq!(o.symbols[0].name, "lonely_helper");
        assert_eq!(o.symbols[0].mark.as_str(), "unexplained");
        let _ = fs::remove_dir_all(&r);
    }

    /// Unix only: the stand-in program is a shell script. No Windows test covers this yet.
    #[test]
    #[cfg(unix)]
    fn a_planted_fsmonitor_or_textconv_never_runs() {
        // An agent could write program-starting keys into .git/config. nexus explain must refuse before git
        // starts, so the planted program never runs.
        let Some(r) = repo("planted") else { return };
        let marker = r.join("ran");
        let script = r.join("evil.sh");
        fs::write(&script, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = r.join(".git/config");
        let base = fs::read_to_string(&cfg).unwrap();
        for planted in [
            format!("[core]\n\tfsmonitor = {}\n", script.display()),
            format!("[diff \"x\"]\n\ttextconv = {}\n", script.display()),
            format!("[filter \"x\"]\n\tclean = {}\n", script.display()),
            format!("[include]\n\tpath = {}\n", r.join("more.cfg").display()),
            format!(
                "[log]\n\tshowSignature = true\n[gpg]\n\tprogram = {}\n",
                script.display()
            ),
            "[extensions]\n\tpartialClone = origin\n".to_string(),
            format!("[CORE]\n\tFSMonitor = {}\n", script.display()),
            format!("[core] fsmonitor = {}\n", script.display()),
            // The line before does not continue for git (escaped backslash, comment), so its next line is a real key.
            format!("[core]\n\tabbrev = 12\\\\\n\tfsmonitor = {}\n", script.display()),
            format!("[core]\n\tabbrev = 12 # x \\\n\tfsmonitor = {}\n", script.display()),
        ] {
            fs::write(&cfg, format!("{base}{planted}")).unwrap();
            fs::write(r.join(".gitattributes"), "*.rs diff=x filter=x\n").unwrap();
            fs::write(r.join("shop/src/lib.rs"), format!("{LIB}\n// changed\n")).unwrap();
            let e = run(&Source::WorkingTree { root: r.clone() }).unwrap_err();
            assert!(
                e.contains("nexus explain") || e.contains("cannot read") || e.contains("backslash"),
                "{planted}: {e}"
            );
            let e2 = run(&Source::Range {
                root: r.clone(),
                base: "HEAD~1".into(),
                head: "HEAD".into(),
            })
            .unwrap_err();
            assert!(!e2.is_empty());
            assert!(!marker.exists(), "planted program ran for {planted}");
        }
        let _ = fs::remove_dir_all(&r);
    }

    /// Unix only: the stand-in program is a shell script. No Windows test covers this yet.
    #[test]
    #[cfg(unix)]
    fn the_git_flags_alone_block_fsmonitor_textconv_and_external_diff() {
        // Defence in depth below the config allow-list: even with these keys planted, the fixed flags and -c
        // overrides keep git from starting them. (Filter drivers are not covered by flags: that is why the
        // allow-list refuses every `filter.*` key before git starts.)
        let Some(r) = repo("flags") else { return };
        let marker = r.join("ran");
        let script = r.join("evil.sh");
        fs::write(&script, format!("#!/bin/sh\ntouch '{}'\ncat\n", marker.display())).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = r.join(".git/config");
        let base = fs::read_to_string(&cfg).unwrap();
        let s = script.display();
        fs::write(
            &cfg,
            format!("{base}[core]\n\tfsmonitor = {s}\n\tpager = {s}\n[diff]\n\texternal = {s}\n[diff \"x\"]\n\ttextconv = {s}\n[log]\n\tshowSignature = true\n[gpg]\n\tprogram = {s}\n"),
        )
        .unwrap();
        fs::write(r.join(".gitattributes"), "*.rs diff=x\n").unwrap();
        fs::write(r.join("shop/src/lib.rs"), format!("{LIB}\n// changed\n")).unwrap();
        let out = git(&r, &diff_args(&["HEAD"]), MAX_DIFF).unwrap();
        assert!(String::from_utf8_lossy(&out).contains("+// changed"));
        git(&r, &diff_args(&["HEAD~1", "HEAD"]), MAX_DIFF).unwrap();
        git(
            &r,
            &["log", "--format=%B", "--no-color", "--end-of-options", "HEAD~1..HEAD"],
            MAX_MESSAGE,
        )
        .unwrap();
        assert!(!marker.exists(), "a planted program ran");
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn a_plain_config_with_remotes_and_branches_is_accepted() {
        let r = tmp("plain");
        fs::create_dir_all(r.join(".git")).unwrap();
        fs::write(
            r.join(".git/config"),
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n# comment\n[remote \"origin\"]\n\turl = https://example.invalid/x.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n\tvscode-merge-base = origin/main\n[user]\n\tname = t\n",
        )
        .unwrap();
        assert_eq!(check_repo_config(&r), Ok(()));
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn a_gitfile_or_missing_repository_is_refused() {
        let r = tmp("gitfile");
        assert!(check_repo_config(&r).is_err());
        fs::write(r.join(".git"), "gitdir: /elsewhere\n").unwrap();
        assert!(check_repo_config(&r).unwrap_err().contains("--diff"));
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn refusal_text_shows_only_safe_characters() {
        let r = tmp("esc");
        fs::create_dir_all(r.join(".git")).unwrap();
        fs::write(r.join(".git/config"), "[core]\n\tpager\u{1b}[31m = x\n").unwrap();
        let e = check_repo_config(&r).unwrap_err();
        assert!(!e.contains('\u{1b}'), "{e:?}");
        let _ = fs::remove_dir_all(&r);
    }

    #[test]
    fn a_patch_file_needs_no_git() {
        let r = tmp("patch");
        fs::create_dir_all(r.join("shop/src")).unwrap();
        fs::write(r.join("shop/src/lib.rs"), LIB).unwrap();
        let diff = format!(
            "--- /dev/null\n+++ b/shop/src/lib.rs\n@@ -0,0 +1,8 @@\n{}",
            LIB.lines().map(|l| format!("+{l}\n")).collect::<String>()
        );
        let (o, _) = run(&Source::Patch {
            diff,
            root: r.clone(),
            message: String::new(),
        })
        .unwrap();
        assert_eq!(o.symbols.len(), 2);
        let _ = fs::remove_dir_all(&r);
    }
}
