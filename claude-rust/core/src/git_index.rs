//! NTI-95: does a git command have anything to throw away? Answered from `.git` files, without running git.
//!
//! Purpose: `crate::command_risk` flags `git checkout .`, `git restore .`, `git reset --hard` and `git clean -f` as
//! destructive because on a tree with edits they throw work away. On a clean tree the same commands change nothing,
//! yet the `nexus` agent still showed its WARNING card (gstack GEVA-560 near-twins S24t..S29t). Running
//! `git status` to tell the two apart is not an option: on an untrusted repository a configured filter or
//! fsmonitor hook would run a program before the person said yes (CWE-94). This module reads the repository's own
//! files instead and answers one question: "would git itself leave every file this command names alone?"
//!
//! How: a bounded parser for the index file (`.git/index`, versions 2 to 4) gives git's recorded stat data per
//! tracked file. A file counts as unchanged only when every recorded field (ctime, mtime, device, inode, mode,
//! owner, group, size) equals a fresh `lstat` and the entry is not racy (changed in the second the index was written
//! or later) or smudged (recorded size 0 for a non-empty blob).
//! Git's own up-to-date test (`ie_match_stat`) compares a subset of these fields and treats a match as "leave the
//! file alone", so when this check says unchanged, `git checkout`/`git restore`/`git reset --hard` do not rewrite
//! the file. `git reset --hard` and `git checkout HEAD -- ...` also need the index to equal `HEAD`: the index's
//! cache tree gives the index's tree id, and `HEAD`'s commit (loose object or non-delta pack entry) gives the
//! commit's tree id. `git clean -f` needs every file in the folder to be tracked (bounded walk, links not followed).
//!
//! Inputs (untrusted): every byte under the project folder, including `.git`. Output: yes/no. Any surprise
//! (unknown index version or required extension, split or sparse index, unmerged, skip-worktree, assume-unchanged or
//! intent-to-add entries, submodules, a moved work tree or `include` in `.git/config`, SHA-256 repositories,
//! alternates, an operation in progress, a lock file, a link where a folder should be, sizes over the caps) answers
//! "no", so the command keeps its destructive tier (fail closed, NIST SI-10, CWE-20).
//! Trust boundary: the model's command request, judged before the person's approval dialog.
//! Security controls: no process is started and no repository setting is acted on (CWE-94); files are opened
//! without following a final link and without blocking on a FIFO (CWE-59, CWE-400); every read, count, length and
//! offset is capped and checked (CWE-400, CWE-125, CWE-190); paths from the index are validated like git's own
//! `verify_path` before they are joined to the folder (CWE-22). Object hashes are not recomputed (git's SHA-1 is not
//! used here): the files are git's own store, and anyone who can rewrite `.git` can already rewrite the work tree.
//! Unix only: the stat fields git records on Windows do not carry the same meaning, so there the answer is always no.
//! Dependencies: miniz_oxide (already a dependency of this crate) to inflate one commit object; libc for O_NOFOLLOW.

// The readers below are used on Unix only (see above); on other systems they are compiled but not called.
#![cfg_attr(not(unix), allow(dead_code))]

use std::collections::HashSet;
use std::path::Path;

/// Largest index file read (git's own index for a 200,000-file tree is about 20 MiB).
pub const MAX_INDEX_BYTES: u64 = 64 << 20;
/// Most entries accepted in an index; more answers "no" (bounded stat work, CWE-400).
pub const MAX_ENTRIES: usize = 200_000;
/// Longest path accepted in an index entry (PATH_MAX on Linux).
pub const MAX_PATH: usize = 4096;
/// Most folder entries visited when looking for untracked files.
pub const MAX_WALK: usize = 100_000;
const MAX_DEPTH: usize = 64;
const MAX_SMALL_FILE: u64 = 64 << 10;
const MAX_PACKED_REFS: u64 = 32 << 20;
const MAX_LOOSE_OBJECT: u64 = 16 << 20;
const MAX_PACK_INDEXES: usize = 256;
const OID_LEN: usize = 20;
/// Size of the fixed part of an index entry: ten 32-bit stat fields, the object id and the 16-bit flags.
const ENTRY_FIXED: usize = 40 + OID_LEN + 2;

const MODE_FILE: u32 = 0o100644;
const MODE_EXEC: u32 = 0o100755;
const MODE_LINK: u32 = 0o120000;
const MODE_GITLINK: u32 = 0o160000;
/// Git's id of the empty blob (e69de29b...), the only content a recorded size of 0 may stand for.
const EMPTY_BLOB: [u8; OID_LEN] = [
    0xe6, 0x9d, 0xe2, 0x9b, 0xb2, 0xd1, 0xd6, 0x43, 0x4b, 0x8b, 0x29, 0xae, 0x77, 0x5a, 0xd8, 0xc2, 0xe4, 0x8c, 0x53,
    0x91,
];

/// One tracked file as the index records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Path relative to the top of the work tree, `/`-separated, validated (no `..`, no `.git`).
    pub path: Vec<u8>,
    /// Recorded (seconds, nanoseconds) of the last status change, truncated to 32 bits as git stores them.
    pub ctime: (u32, u32),
    /// Recorded (seconds, nanoseconds) of the last content change.
    pub mtime: (u32, u32),
    pub dev: u32,
    pub ino: u32,
    /// 0o100644, 0o100755, 0o120000 (link) or 0o160000 (submodule).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Recorded size, truncated to 32 bits.
    pub size: u32,
    pub oid: [u8; OID_LEN],
    /// 0 for a merged entry; 1 to 3 while a merge conflict is open.
    pub stage: u8,
    /// Assume-unchanged, skip-worktree or intent-to-add: git does not compare this entry with the file.
    pub unchecked: bool,
}

/// A parsed index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    /// 2, 3 or 4.
    pub version: u32,
    /// Sorted by path, then stage (checked while parsing).
    pub entries: Vec<Entry>,
    /// The cache tree's root tree id, when that tree is valid and covers every entry.
    pub tree: Option<[u8; OID_LEN]>,
}

/// Byte cursor with checked reads (CWE-125: every read is bounds-checked, never indexed blindly).
struct Cur<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.at.checked_add(n).ok_or("index: length overflow")?;
        let s = self.b.get(self.at..end).ok_or("index: truncated")?;
        self.at = end;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32, &'static str> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u16(&mut self) -> Result<u16, &'static str> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }
    /// Bytes up to (not including) the next NUL, at most `max` long; the NUL is consumed.
    fn cstr(&mut self, max: usize) -> Result<&'a [u8], &'static str> {
        let rest = self.b.get(self.at..).ok_or("index: truncated")?;
        let n = rest
            .iter()
            .take(max + 1)
            .position(|&c| c == 0)
            .ok_or("index: path too long or unterminated")?;
        let s = &rest[..n];
        self.at += n + 1;
        Ok(s)
    }
    /// Git's offset varint (index v4 prefix length): 7 bits per byte, +1 on each continuation.
    fn varint(&mut self) -> Result<usize, &'static str> {
        let mut c = self.take(1)?[0];
        let mut v = (c & 0x7f) as usize;
        let mut n = 0;
        while c & 0x80 != 0 {
            n += 1;
            if n > 4 {
                return Err("index: prefix length too long");
            }
            c = self.take(1)?[0];
            v = v
                .checked_add(1)
                .and_then(|v| v.checked_mul(128))
                .ok_or("index: prefix length overflow")?;
            v |= (c & 0x7f) as usize;
        }
        Ok(v)
    }
}

/// Whether `p` is a path git itself would accept in an index (git's `verify_path`, stricter on case).
///
/// Security: rejects absolute paths, empty, `.` and `..` components and any `.git` component in any case, so a
/// crafted index can never make this module stat a path outside the folder or inside `.git` (CWE-22).
fn valid_path(p: &[u8]) -> bool {
    !p.is_empty()
        && p.len() <= MAX_PATH
        && !p.contains(&b'\\')
        && p.split(|&c| c == b'/')
            .all(|c| !c.is_empty() && c != b"." && c != b".." && !c.eq_ignore_ascii_case(b".git"))
}

/// Parses an index file. Fails on anything this module does not fully understand.
///
/// @param bytes the whole file (callers cap it at [`MAX_INDEX_BYTES`]).
/// @returns the entries and the cache tree root, or a short reason.
/// Security: every count, length and offset is checked before use (CWE-125, CWE-190, CWE-400); entry order is
/// verified; required extensions this module does not know (lower-case signature, such as `link` for a split index
/// or `sdir` for a sparse index) refuse the whole index, as git itself does.
pub fn parse(bytes: &[u8]) -> Result<Index, &'static str> {
    if bytes.len() < 12 + OID_LEN {
        return Err("index: too short");
    }
    // The trailing 20 bytes are git's checksum of the file. It is not recomputed (see the module header).
    let body = &bytes[..bytes.len() - OID_LEN];
    let mut c = Cur { b: body, at: 0 };
    if c.take(4)? != b"DIRC" {
        return Err("index: not an index file");
    }
    let version = c.u32()?;
    if !(2..=4).contains(&version) {
        return Err("index: unknown version");
    }
    let count = c.u32()? as usize;
    // SECURITY: the count cannot ask for more entries than the file can hold, nor more than the cap (CWE-400).
    if count > MAX_ENTRIES || count.checked_mul(ENTRY_FIXED).is_none_or(|n| n > body.len()) {
        return Err("index: too many entries");
    }
    let mut entries: Vec<Entry> = Vec::with_capacity(count);
    let mut prev: Vec<u8> = Vec::new();
    for _ in 0..count {
        let start = c.at;
        let mut w = [0u32; 10];
        for v in w.iter_mut() {
            *v = c.u32()?;
        }
        let mut oid = [0u8; OID_LEN];
        oid.copy_from_slice(c.take(OID_LEN)?);
        let flags = c.u16()?;
        let extended = flags & 0x4000 != 0;
        let ext = if extended {
            if version < 3 {
                return Err("index: extended flags in a version 2 index");
            }
            c.u16()?
        } else {
            0
        };
        if ext & 0x8000 != 0 {
            return Err("index: unknown extended flag");
        }
        let name_len = (flags & 0x0fff) as usize;
        let path: Vec<u8> = if version == 4 {
            let strip = c.varint()?;
            let keep = prev.len().checked_sub(strip).ok_or("index: bad prefix length")?;
            let suffix = c.cstr(MAX_PATH)?;
            let mut p = Vec::with_capacity(keep + suffix.len());
            p.extend_from_slice(&prev[..keep]);
            p.extend_from_slice(suffix);
            p
        } else {
            let p = c.cstr(MAX_PATH)?.to_vec();
            // Entries are padded with 1 to 8 NUL bytes to a multiple of 8 (git's ondisk_ce_size).
            let fixed = ENTRY_FIXED + if extended { 2 } else { 0 };
            let total = (fixed + p.len() + 8) & !7;
            let end = start.checked_add(total).ok_or("index: length overflow")?;
            let pad = body.get(c.at..end).ok_or("index: truncated")?;
            if pad.iter().any(|&b| b != 0) {
                return Err("index: bad entry padding");
            }
            c.at = end;
            p
        };
        if (name_len < 0x0fff && path.len() != name_len) || (name_len == 0x0fff && path.len() < 0x0fff) {
            return Err("index: name length does not match");
        }
        if !valid_path(&path) {
            return Err("index: path git would not accept");
        }
        let mode = w[6];
        if !matches!(mode, MODE_FILE | MODE_EXEC | MODE_LINK | MODE_GITLINK) {
            return Err("index: unknown entry mode");
        }
        let stage = ((flags >> 12) & 3) as u8;
        // SECURITY: strictly increasing (path, stage), as git writes them; anything else is a damaged file.
        if let Some(last) = entries.last() {
            if (path.as_slice(), stage) <= (last.path.as_slice(), last.stage) {
                return Err("index: entries out of order");
            }
        }
        prev.clone_from(&path);
        entries.push(Entry {
            path,
            ctime: (w[0], w[1]),
            mtime: (w[2], w[3]),
            dev: w[4],
            ino: w[5],
            mode,
            uid: w[7],
            gid: w[8],
            size: w[9],
            oid,
            stage,
            // assume-valid (0x8000), skip-worktree (0x4000) and intent-to-add (0x2000).
            unchecked: flags & 0x8000 != 0 || ext & 0x6000 != 0,
        });
    }
    let mut tree = None;
    while c.at < body.len() {
        let sig = c.take(4)?;
        let len = c.u32()? as usize;
        let data = c.take(len)?;
        match sig {
            b"TREE" => tree = cache_tree_root(data, entries.len()),
            // SECURITY: an extension git marks as required (lower-case first letter) that this parser does not
            // understand changes what the entries mean (split index, sparse directories): refuse (fail closed).
            s if !s[0].is_ascii_uppercase() => return Err("index: required extension not understood"),
            _ => {}
        }
    }
    Ok(Index { version, entries, tree })
}

/// Root of the cache-tree extension: its tree id when valid and covering all `n_entries` entries.
fn cache_tree_root(data: &[u8], n_entries: usize) -> Option<[u8; OID_LEN]> {
    let mut c = Cur { b: data, at: 0 };
    if !c.cstr(0).ok()?.is_empty() {
        return None; // the first node must be the root (empty path)
    }
    let rest = data.get(c.at..)?;
    let sp = rest.iter().take(24).position(|&b| b == b' ')?;
    let lf = rest.iter().take(48).position(|&b| b == b'\n')?;
    if lf <= sp {
        return None;
    }
    let count: i64 = std::str::from_utf8(&rest[..sp]).ok()?.parse().ok()?;
    let _subtrees: u32 = std::str::from_utf8(&rest[sp + 1..lf]).ok()?.parse().ok()?;
    // A count of -1 marks a tree git has invalidated since it last wrote one.
    if count < 0 || count as u64 != n_entries as u64 {
        return None;
    }
    let oid = rest.get(lf + 1..lf + 1 + OID_LEN)?;
    let mut out = [0u8; OID_LEN];
    out.copy_from_slice(oid);
    Some(out)
}

/// Normalises one pathspec the model gave: `.`/empty mean the whole tree (returned as empty).
///
/// Security: only plain relative paths are understood; globs, pathspec magic (`:(top)`), backslashes, absolute
/// paths and `..` return None so the caller keeps the destructive tier (CWE-22, fail closed).
fn plain_spec(s: &str) -> Option<Vec<u8>> {
    if s.contains([':', '*', '?', '[', '\\', '\0']) || s.starts_with('/') {
        return None;
    }
    let mut t = s;
    while let Some(r) = t.strip_prefix("./") {
        t = r;
    }
    let t = t.trim_end_matches('/');
    if t.is_empty() || t == "." {
        return Some(Vec::new());
    }
    if t.split('/').any(|c| c.is_empty() || c == "." || c == "..") || t.len() > MAX_PATH {
        return None;
    }
    Some(t.as_bytes().to_vec())
}

/// Whether entry path `p` falls under spec `s` (whole tree when empty). ASCII case is ignored on purpose: on a
/// case-insensitive disk git may match more entries than a case-sensitive compare would, and checking more entries
/// only makes the answer stricter.
fn under(p: &[u8], s: &[u8]) -> bool {
    s.is_empty()
        || (p.len() >= s.len() && p[..s.len()].eq_ignore_ascii_case(s) && (p.len() == s.len() || p[s.len()] == b'/'))
}

/// How a git command touches the work tree, from its arguments (after the subcommand).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Form {
    /// Rewrites the named paths from the index (`git checkout [--] paths`, `git restore [-W] paths`).
    FromIndex(Vec<Vec<u8>>),
    /// Rewrites index and work tree for the named paths from `HEAD` (`git checkout HEAD -- paths`,
    /// `git restore -SW paths`; `git reset --hard [HEAD]` names the whole tree).
    FromHead(Vec<Vec<u8>>),
    /// Deletes files the index does not track (`git clean -f`).
    Clean,
}

/// Recognises the forms NTI-95 can judge; None for every other shape (it keeps its NTI-81/85 tier).
fn form(sub: &str, rest: &[String], root: &Path) -> Option<Form> {
    let quiet = |a: &str| a == "-q" || a == "--quiet";
    let specs = |ops: &[&String]| -> Option<Vec<Vec<u8>>> {
        let v: Option<Vec<Vec<u8>>> = ops.iter().map(|o| plain_spec(o)).collect();
        v.filter(|v| !v.is_empty())
    };
    match sub {
        "checkout" => {
            let dd = rest.iter().position(|a| a == "--");
            let (before, after) = match dd {
                Some(i) => (&rest[..i], &rest[i + 1..]),
                None => (rest, &rest[rest.len()..]),
            };
            // SECURITY: any option (-f, -p, --ours, --overlay, --pathspec-from-file, ...) keeps the old tier.
            if before.iter().any(|a| a.starts_with('-') && !quiet(a)) {
                return None;
            }
            let before: Vec<&String> = before.iter().filter(|a| !quiet(a)).collect();
            let after: Vec<&String> = after.iter().collect();
            if dd.is_some() {
                return match before.as_slice() {
                    [] => specs(&after).map(Form::FromIndex),
                    [h] if h.as_str() == "HEAD" => specs(&after).map(Form::FromHead),
                    _ => None,
                };
            }
            match before.split_first() {
                Some((h, paths)) if h.as_str() == "HEAD" => specs(paths).map(Form::FromHead),
                Some(_) => {
                    // Without `--` git reads a first operand that is a revision as the source tree. Every operand
                    // must exist in the folder (or be `.`): a first operand that is both a file and a revision is
                    // refused by git as ambiguous, so it can never act as a source tree here.
                    let exists = |o: &&String| {
                        plain_spec(o).is_some_and(|s| s.is_empty())
                            || (plain_spec(o).is_some() && root.join(o.as_str()).symlink_metadata().is_ok())
                    };
                    if before.iter().all(exists) {
                        specs(&before).map(Form::FromIndex)
                    } else {
                        None
                    }
                }
                None => None,
            }
        }
        "restore" => {
            let (mut staged, mut worktree, mut ops, mut dd) = (false, false, Vec::new(), false);
            for a in rest {
                match a.as_str() {
                    _ if dd => ops.push(a),
                    "--" => dd = true,
                    "-S" | "--staged" => staged = true,
                    "-W" | "--worktree" => worktree = true,
                    "-SW" | "-WS" => (staged, worktree) = (true, true),
                    q if quiet(q) => {}
                    o if o.starts_with('-') => return None, // --source, -p, --overlay, --ours, ...
                    _ => ops.push(a),
                }
            }
            match (staged, worktree) {
                (true, false) => None, // unstage only: already normal
                (true, true) => specs(&ops).map(Form::FromHead),
                _ => specs(&ops).map(Form::FromIndex),
            }
        }
        "reset" => {
            let mut hard = false;
            for a in rest {
                match a.as_str() {
                    "--hard" => hard = true,
                    "HEAD" => {}
                    q if quiet(q) => {}
                    // Another commit moves the branch (drops commits); paths or other modes: keep the tier.
                    _ => return None,
                }
            }
            hard.then(|| Form::FromHead(vec![Vec::new()]))
        }
        "clean" => {
            let mut force = false;
            for a in rest {
                let short = a.strip_prefix('-').filter(|s| !s.is_empty() && !s.starts_with('-'));
                match a.as_str() {
                    "-f" | "--force" => force = true,
                    "-d" | "-x" | "-X" => {}
                    q if quiet(q) => {}
                    _ if short.is_some_and(|s| s.chars().all(|c| "fdxXq".contains(c))) => {
                        force |= a.contains('f');
                    }
                    // -e PATTERN, -i, -n and anything unknown: keep the tier. Plain operands only narrow the
                    // clean, and the whole tree is checked anyway.
                    o if o.starts_with('-') => return None,
                    o => {
                        plain_spec(o)?;
                    }
                }
            }
            force.then_some(Form::Clean)
        }
        _ => None,
    }
}

/// NTI-95 entry point: whether `git <sub> <rest>`, run with `root` as its working folder and no global options,
/// leaves every file alone because there is nothing to throw away.
///
/// @param sub the git subcommand (lower case); @param rest its arguments; @param root the project folder, which
///        must itself be the top of the work tree (`root/.git` a real folder).
/// @returns true only when the form is understood and the tree is provably clean for it.
/// Precondition: the caller runs the command with `root` as working directory and a cleared environment (no
/// `GIT_DIR`/`GIT_WORK_TREE`/`GIT_INDEX_FILE`), which the `nexus` agent's runner does (work_loop::run_command).
/// Security: never starts a process (CWE-94); the verdict is for this moment only, so callers must judge again
/// right before the command starts and must never store it with an approval (CWE-367).
pub fn nothing_to_lose(sub: &str, rest: &[String], root: &Path) -> bool {
    let Some(f) = form(sub, rest, root) else {
        return false;
    };
    let Some(repo) = Repo::open(root) else {
        return false;
    };
    match f {
        Form::FromIndex(specs) => repo.paths_unchanged(root, &specs),
        Form::FromHead(specs) => repo.index_matches_head() && repo.paths_unchanged(root, &specs),
        Form::Clean => repo.nothing_untracked(root),
    }
}

/// A repository whose work tree top is the project folder, with its index read and checked.
pub struct Repo {
    git_dir: std::path::PathBuf,
    index: Index,
    /// The index file's (mtime seconds, nanoseconds): files changed in that second or later are "racy".
    #[cfg_attr(not(unix), allow(dead_code))]
    index_mtime: (i64, i64),
}

/// Files and folders whose presence means "answer no": an operation in progress, a lock held by a running git, a
/// linked work tree's shared folder, or objects stored in another repository.
const BUSY_MARKERS: [&str; 10] = [
    "MERGE_HEAD",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "BISECT_LOG",
    "rebase-merge",
    "rebase-apply",
    "sequencer",
    "index.lock",
    "commondir",
    "objects/info/alternates",
];

/// Opens a small file without following a final link and without blocking on a FIFO, if it is a regular file of
/// at most `cap` bytes. Ok(None) when it does not exist; Err for anything else unusual.
#[cfg(unix)]
fn read_capped(path: &Path, cap: u64) -> Result<Option<(Vec<u8>, std::fs::Metadata)>, ()> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut o = std::fs::OpenOptions::new();
    // SECURITY: O_NOFOLLOW refuses a planted link (CWE-59); O_NONBLOCK keeps a FIFO from hanging the check
    // (CWE-400); the type is checked on the open handle, not on the name (CWE-367).
    o.read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = match o.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    let md = f.metadata().map_err(|_| ())?;
    if !md.is_file() || md.len() > cap {
        return Err(());
    }
    let mut buf = Vec::with_capacity(md.len() as usize);
    f.take(cap + 1).read_to_end(&mut buf).map_err(|_| ())?;
    if buf.len() as u64 > cap {
        return Err(());
    }
    Ok(Some((buf, md)))
}

/// Whether `.git/config` holds a setting that moves the work tree, pulls in another file, marks the repository
/// bare or switches to SHA-256 object ids. A plain substring test on the lower-cased text: it may say yes for a
/// harmless mention (fail closed), never no for a real setting.
fn config_unusual(text: &[u8]) -> bool {
    let t = String::from_utf8_lossy(text).to_ascii_lowercase();
    if ["worktree", "include", "objectformat"].iter().any(|k| t.contains(k)) {
        return true;
    }
    t.lines().any(|l| {
        let l: String = l.chars().filter(|c| !c.is_whitespace()).collect();
        let l = l.split(['#', ';']).next().unwrap_or("");
        l == "bare"
            || l.strip_prefix("bare=")
                .is_some_and(|v| !matches!(v, "false" | "no" | "off" | "0"))
    })
}

impl Repo {
    /// Opens `root/.git` if `root` is the top of an ordinary repository in a quiet state (see [`BUSY_MARKERS`]).
    #[cfg(unix)]
    pub fn open(root: &Path) -> Option<Repo> {
        let git_dir = root.join(".git");
        // SECURITY: `.git` must be a real folder (a `.git` file or link points elsewhere: a linked work tree,
        // a submodule or a planted redirect).
        if !git_dir.symlink_metadata().ok()?.file_type().is_dir() {
            return None;
        }
        let (config, _) = read_capped(&git_dir.join("config"), MAX_SMALL_FILE).ok()??;
        if config_unusual(&config) {
            return None;
        }
        if BUSY_MARKERS.iter().any(|m| git_dir.join(m).symlink_metadata().is_ok()) {
            return None;
        }
        let (bytes, md) = read_capped(&git_dir.join("index"), MAX_INDEX_BYTES).ok()??;
        let index = parse(&bytes).ok()?;
        // SECURITY: entries git does not compare with the file, open conflicts and submodules (whose contents
        // the index does not describe) make the whole answer "no".
        if index
            .entries
            .iter()
            .any(|e| e.unchecked || e.stage != 0 || e.mode == MODE_GITLINK)
        {
            return None;
        }
        use std::os::unix::fs::MetadataExt;
        Some(Repo {
            git_dir,
            index,
            index_mtime: (md.mtime(), md.mtime_nsec()),
        })
    }

    /// Windows and other systems: never (see the module header).
    #[cfg(not(unix))]
    pub fn open(_root: &Path) -> Option<Repo> {
        None
    }

    /// The parsed index.
    pub fn index(&self) -> &Index {
        &self.index
    }

    /// True when every spec names at least one tracked file and every tracked file it names is unchanged.
    pub fn paths_unchanged(&self, root: &Path, specs: &[Vec<u8>]) -> bool {
        let mut picked = vec![false; self.index.entries.len()];
        for s in specs {
            let mut any = false;
            for (i, e) in self.index.entries.iter().enumerate() {
                if under(&e.path, s) {
                    picked[i] = true;
                    any = true;
                }
            }
            // A spec that names nothing tracked: git either fails or (case-insensitive disk) means a file this
            // compare did not find. Either way the answer is "no" (fail closed).
            if !any {
                return false;
            }
        }
        let mut dirs: HashSet<Vec<u8>> = HashSet::new();
        self.index
            .entries
            .iter()
            .zip(picked)
            .filter(|(_, p)| *p)
            .all(|(e, _)| self.entry_unchanged(root, e, &mut dirs))
    }

    /// Git's up-to-date test, made stricter: every recorded stat field must equal a fresh `lstat`, the file must
    /// not be racy, and no folder on its path may be a link.
    #[cfg(unix)]
    fn entry_unchanged(&self, root: &Path, e: &Entry, dirs: &mut HashSet<Vec<u8>>) -> bool {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        // SECURITY: every folder on the path must be a real folder, not a link to somewhere else (CWE-59); git
        // treats a file behind a linked folder as missing and would write it again.
        for (i, _) in e.path.iter().enumerate().filter(|&(_, &c)| c == b'/') {
            let d = &e.path[..i];
            if !dirs.contains(d) {
                match root.join(OsStr::from_bytes(d)).symlink_metadata() {
                    Ok(m) if m.file_type().is_dir() => {
                        dirs.insert(d.to_vec());
                    }
                    _ => return false,
                }
            }
        }
        let Ok(md) = root.join(OsStr::from_bytes(&e.path)).symlink_metadata() else {
            return false; // missing: git would write it, which this check does not judge
        };
        let ft = md.file_type();
        let mode_ok = match e.mode {
            MODE_LINK => ft.is_symlink(),
            MODE_EXEC => ft.is_file() && md.mode() & 0o100 != 0,
            MODE_FILE => ft.is_file() && md.mode() & 0o100 == 0,
            _ => false,
        };
        // SECURITY: racy entries (changed in the same second as the index was written, or later) may hide an edit
        // inside one timestamp tick; git re-reads those, this check just answers "no". Whole seconds make the rule
        // at least as strict as git's racy-git test whether or not git was built with nanosecond stat (USE_NSEC).
        let racy = md.mtime() >= self.index_mtime.0;
        // A recorded size of 0 for a blob that is not empty is git's mark for "racily clean, re-read me" (a
        // smudged entry): git treats it as changed, so this check does too.
        let smudged = e.size == 0 && e.oid != EMPTY_BLOB;
        mode_ok
            && !racy
            && !smudged
            && md.size() as u32 == e.size
            && (md.mtime() as u32, md.mtime_nsec() as u32) == e.mtime
            && (md.ctime() as u32, md.ctime_nsec() as u32) == e.ctime
            && md.ino() as u32 == e.ino
            && md.dev() as u32 == e.dev
            && md.uid() == e.uid
            && md.gid() == e.gid
    }

    #[cfg(not(unix))]
    fn entry_unchanged(&self, _root: &Path, _e: &Entry, _dirs: &mut HashSet<Vec<u8>>) -> bool {
        false
    }

    /// True when the index's tree (from its valid cache tree) equals the tree of the commit `HEAD` names.
    pub fn index_matches_head(&self) -> bool {
        match (self.index.tree, head_tree(&self.git_dir)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    /// True when every file and folder under `root` (except the top `.git`) is tracked: `git clean` with any of
    /// -d/-x/-X has nothing to delete. Links are not followed; the walk is capped (fail closed past the caps).
    #[cfg(unix)]
    pub fn nothing_untracked(&self, root: &Path) -> bool {
        use std::os::unix::ffi::OsStrExt;
        let files: HashSet<&[u8]> = self.index.entries.iter().map(|e| e.path.as_slice()).collect();
        let mut dirs: HashSet<&[u8]> = HashSet::new();
        for e in &self.index.entries {
            for (i, _) in e.path.iter().enumerate().filter(|&(_, &c)| c == b'/') {
                dirs.insert(&e.path[..i]);
            }
        }
        let mut stack: Vec<(Vec<u8>, usize)> = vec![(Vec::new(), 0)];
        let mut seen = 0usize;
        while let Some((rel, depth)) = stack.pop() {
            let dir = if rel.is_empty() {
                root.to_path_buf()
            } else {
                root.join(std::ffi::OsStr::from_bytes(&rel))
            };
            let Ok(rd) = std::fs::read_dir(&dir) else {
                return false;
            };
            for ent in rd {
                seen += 1;
                // SECURITY: bounded walk (CWE-400): a huge folder answers "no".
                if seen > MAX_WALK {
                    return false;
                }
                let Ok(ent) = ent else {
                    return false;
                };
                let name = ent.file_name();
                let name = name.as_bytes();
                if rel.is_empty() && name == b".git" {
                    continue;
                }
                let mut child = rel.clone();
                if !child.is_empty() {
                    child.push(b'/');
                }
                child.extend_from_slice(name);
                // file_type() comes from the directory entry or lstat: a link is reported as a link, never followed.
                let Ok(ft) = ent.file_type() else {
                    return false;
                };
                if ft.is_dir() {
                    if !dirs.contains(child.as_slice()) || depth + 1 > MAX_DEPTH {
                        return false;
                    }
                    stack.push((child, depth + 1));
                } else if !files.contains(child.as_slice()) {
                    return false;
                }
            }
        }
        true
    }

    #[cfg(not(unix))]
    pub fn nothing_untracked(&self, _root: &Path) -> bool {
        false
    }
}

/// Parses 40 lower-case hex digits into an object id.
fn hex_oid(s: &[u8]) -> Option<[u8; OID_LEN]> {
    if s.len() != 2 * OID_LEN {
        return None;
    }
    let mut out = [0u8; OID_LEN];
    for (i, o) in out.iter_mut().enumerate() {
        let d = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        *o = d(s[2 * i])? << 4 | d(s[2 * i + 1])?;
    }
    Some(out)
}

/// A branch name `HEAD` may point at: `refs/heads/...` with git's safe characters and no `..`, `//`, `/.` or
/// `.lock` (git's check_refname_format, stricter). Security: the name is joined to the `.git` folder, so this keeps
/// it inside `refs/heads` (CWE-22).
fn safe_branch_ref(r: &str) -> bool {
    r.len() <= 255
        && r.strip_prefix("refs/heads/").is_some_and(|b| {
            !b.is_empty()
                && b.bytes().all(|c| c.is_ascii_alphanumeric() || b"._/-".contains(&c))
                && !b.contains("..")
                && !b.contains("//")
                && !b.contains("/.")
                && !b.starts_with(['.', '/'])
                && !b.ends_with(['/', '.'])
                && !b.ends_with(".lock")
        })
}

/// The tree id of the commit `HEAD` names, or None for anything unusual (unborn branch, symbolic chains, delta
/// objects, SHA-256 ids, damaged files).
#[cfg(unix)]
fn head_tree(git_dir: &Path) -> Option<[u8; OID_LEN]> {
    let (head, _) = read_capped(&git_dir.join("HEAD"), MAX_SMALL_FILE).ok()??;
    let head = head.strip_suffix(b"\n").unwrap_or(&head);
    let commit = if let Some(r) = head.strip_prefix(b"ref: ") {
        let r = std::str::from_utf8(r).ok()?;
        if !safe_branch_ref(r) {
            return None;
        }
        match read_capped(&git_dir.join(r), MAX_SMALL_FILE).ok()? {
            Some((v, _)) => hex_oid(v.strip_suffix(b"\n").unwrap_or(&v))?,
            None => packed_ref(git_dir, r)?,
        }
    } else {
        hex_oid(head)?
    };
    let body = read_commit(git_dir, &commit)?;
    let rest = body.strip_prefix(b"tree ")?;
    if rest.get(2 * OID_LEN) != Some(&b'\n') {
        return None;
    }
    hex_oid(&rest[..2 * OID_LEN])
}

#[cfg(not(unix))]
fn head_tree(_git_dir: &Path) -> Option<[u8; OID_LEN]> {
    None
}

/// Looks `name` up in `.git/packed-refs` (capped).
#[cfg(unix)]
fn packed_ref(git_dir: &Path, name: &str) -> Option<[u8; OID_LEN]> {
    let (text, _) = read_capped(&git_dir.join("packed-refs"), MAX_PACKED_REFS).ok()??;
    text.split(|&c| c == b'\n')
        .filter(|l| !l.starts_with(b"#") && !l.starts_with(b"^"))
        .find_map(|l| {
            let sp = l.iter().position(|&c| c == b' ')?;
            (&l[sp + 1..] == name.as_bytes()).then(|| hex_oid(&l[..sp])).flatten()
        })
}

/// Inflates at most `limit` bytes of a zlib stream; a stream cut short or longer than `limit` still returns what
/// was inflated (only the first bytes of a commit are needed). Security: output capped (CWE-409 inflation bombs).
fn inflate_prefix(z: &[u8], limit: usize) -> Option<Vec<u8>> {
    use miniz_oxide::inflate::{decompress_to_vec_zlib_with_limit, TINFLStatus};
    match decompress_to_vec_zlib_with_limit(z, limit) {
        Ok(v) => Some(v),
        Err(e)
            if matches!(
                e.status,
                TINFLStatus::HasMoreOutput | TINFLStatus::FailedCannotMakeProgress
            ) =>
        {
            Some(e.output)
        }
        Err(_) => None,
    }
}

/// The body of commit `oid` (from "tree ..." on), read from a loose object or a pack.
#[cfg(unix)]
fn read_commit(git_dir: &Path, oid: &[u8; OID_LEN]) -> Option<Vec<u8>> {
    let hex: String = oid.iter().map(|b| format!("{b:02x}")).collect();
    let loose = git_dir.join("objects").join(&hex[..2]).join(&hex[2..]);
    match read_capped(&loose, MAX_LOOSE_OBJECT).ok()? {
        Some((z, _)) => {
            let raw = inflate_prefix(&z, 4096)?;
            let nul = raw.iter().take(32).position(|&c| c == 0)?;
            if !raw.starts_with(b"commit ") {
                return None;
            }
            Some(raw[nul + 1..].to_vec())
        }
        None => packed_commit(git_dir, oid),
    }
}

/// Finds `oid` in the pack indexes (version 2) and inflates it when it is stored whole as a commit.
#[cfg(unix)]
fn packed_commit(git_dir: &Path, oid: &[u8; OID_LEN]) -> Option<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::ffi::OsStrExt;
    let dir = git_dir.join("objects").join("pack");
    let mut idx: Vec<std::path::PathBuf> = Vec::new();
    for ent in std::fs::read_dir(&dir).ok()? {
        let ent = ent.ok()?;
        if ent.file_name().as_bytes().ends_with(b".idx") {
            idx.push(ent.path());
            if idx.len() > MAX_PACK_INDEXES {
                return None;
            }
        }
    }
    idx.sort();
    for i in idx {
        let f = open_nofollow(&i)?;
        let len = f.metadata().ok().filter(|m| m.is_file())?.len();
        let Some(off) = idx_lookup(&mut std::io::BufReader::new(f), len, oid).ok()? else {
            continue;
        };
        let mut p = open_nofollow(&i.with_extension("pack"))?;
        let plen = p.metadata().ok().filter(|m| m.is_file())?.len();
        let mut head = [0u8; 12];
        p.read_exact(&mut head).ok()?;
        if &head[..4] != b"PACK" || !matches!(u32::from_be_bytes([head[4], head[5], head[6], head[7]]), 2 | 3) {
            return None;
        }
        if off < 12 || off >= plen.saturating_sub(OID_LEN as u64) {
            return None;
        }
        p.seek(SeekFrom::Start(off)).ok()?;
        let mut buf = Vec::new();
        p.take(64 << 10).read_to_end(&mut buf).ok()?;
        let (ty, hdr) = pack_object_header(&buf)?;
        // Type 1 is a whole commit; deltas (6, 7) and other types answer "no".
        return if ty == 1 {
            inflate_prefix(&buf[hdr..], 4096)
        } else {
            None
        };
    }
    None
}

#[cfg(unix)]
fn open_nofollow(p: &Path) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    // SECURITY: no link followed, no FIFO blocking (CWE-59, CWE-400).
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .ok()
}

/// A pack entry's type and header length (git's variable-length type+size header, at most 10 bytes).
fn pack_object_header(b: &[u8]) -> Option<(u8, usize)> {
    let mut c = *b.first()?;
    let ty = (c >> 4) & 7;
    let mut n = 1;
    while c & 0x80 != 0 {
        c = *b.get(n)?;
        n += 1;
        if n > 10 {
            return None;
        }
    }
    Some((ty, n))
}

/// Looks `oid` up in a version 2 pack index read through `r` (`len` bytes long). Ok(None) when absent.
///
/// Security: the fan-out table must be non-decreasing and the file long enough for the count it claims before any
/// seek; at most 32 probes (CWE-125, CWE-400). Works on any reader so tests can feed it damaged bytes.
fn idx_lookup<R: std::io::Read + std::io::Seek>(
    r: &mut R,
    len: u64,
    oid: &[u8; OID_LEN],
) -> Result<Option<u64>, ()> {
    use std::io::SeekFrom;
    let read_at = |r: &mut R, at: u64, buf: &mut [u8]| -> Result<(), ()> {
        if at.checked_add(buf.len() as u64).ok_or(())? > len {
            return Err(());
        }
        r.seek(SeekFrom::Start(at)).map_err(|_| ())?;
        r.read_exact(buf).map_err(|_| ())
    };
    let mut head = [0u8; 8];
    read_at(r, 0, &mut head)?;
    if head != [0xff, b't', b'O', b'c', 0, 0, 0, 2] {
        return Err(());
    }
    let mut fan = [0u8; 1024];
    read_at(r, 8, &mut fan)?;
    let fan: Vec<u32> = fan
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    if fan.windows(2).any(|w| w[0] > w[1]) {
        return Err(());
    }
    let n = fan[255] as u64;
    let base = 8u64 + 1024;
    // ids (20 n) + CRCs (4 n) + offsets (4 n) + two trailing ids.
    if base + n * 28 + 2 * OID_LEN as u64 > len {
        return Err(());
    }
    let b0 = oid[0] as usize;
    let (mut lo, mut hi) = (if b0 == 0 { 0 } else { fan[b0 - 1] as u64 }, fan[b0] as u64);
    let mut probe = [0u8; OID_LEN];
    let mut found = None;
    for _ in 0..40 {
        if lo >= hi {
            break;
        }
        let mid = lo + (hi - lo) / 2;
        read_at(r, base + mid * OID_LEN as u64, &mut probe)?;
        match probe.cmp(oid) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => {
                found = Some(mid);
                break;
            }
        }
    }
    let Some(i) = found else {
        return Ok(None);
    };
    let mut o = [0u8; 4];
    read_at(r, base + n * 24 + i * 4, &mut o)?;
    let off = u32::from_be_bytes(o);
    if off & 0x8000_0000 == 0 {
        return Ok(Some(off as u64));
    }
    let mut big = [0u8; 8];
    read_at(r, base + n * 28 + (off & 0x7fff_ffff) as u64 * 8, &mut big)?;
    Ok(Some(u64::from_be_bytes(big)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test-only writer: an index of the given version holding `paths` (sorted by the caller), with a cache tree.
    pub(super) fn write_index(version: u32, paths: &[&str], flags_extra: u16, ext: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"DIRC");
        b.extend_from_slice(&version.to_be_bytes());
        b.extend_from_slice(&(paths.len() as u32).to_be_bytes());
        let mut prev: &[u8] = b"";
        for (n, p) in paths.iter().enumerate() {
            let start = b.len();
            for v in [1u32, 2, 3, 4, 5, 6 + n as u32, MODE_FILE, 1000, 1000, 7] {
                b.extend_from_slice(&v.to_be_bytes());
            }
            b.extend_from_slice(&[0xab; OID_LEN]);
            let extended = flags_extra != 0 && version >= 3;
            let flags = (p.len().min(0xfff) as u16) | if extended { 0x4000 } else { 0 };
            b.extend_from_slice(&flags.to_be_bytes());
            if extended {
                b.extend_from_slice(&flags_extra.to_be_bytes());
            }
            if version == 4 {
                let common = prev.iter().zip(p.as_bytes()).take_while(|(a, c)| a == c).count();
                let strip = prev.len() - common;
                assert!(strip < 128);
                b.push(strip as u8);
                b.extend_from_slice(&p.as_bytes()[common..]);
                b.push(0);
            } else {
                b.extend_from_slice(p.as_bytes());
                let fixed = ENTRY_FIXED + if extended { 2 } else { 0 };
                let total = (fixed + p.len() + 8) & !7;
                b.resize(start + total, 0);
            }
            prev = p.as_bytes();
        }
        let mut tree = Vec::new();
        tree.extend_from_slice(format!("\0{} 0\n", paths.len()).as_bytes());
        tree.extend_from_slice(&[0xcd; OID_LEN]);
        b.extend_from_slice(b"TREE");
        b.extend_from_slice(&(tree.len() as u32).to_be_bytes());
        b.extend_from_slice(&tree);
        for (sig, data) in ext {
            b.extend_from_slice(&sig[..]);
            b.extend_from_slice(&(data.len() as u32).to_be_bytes());
            b.extend_from_slice(data);
        }
        b.extend_from_slice(&[0u8; OID_LEN]);
        b
    }

    const PATHS: [&str; 4] = ["README.md", "src/lib.rs", "src/main.rs", "src/sub/deep.rs"];

    #[test]
    fn parses_versions_two_three_and_four() {
        for v in 2..=4 {
            let ix = parse(&write_index(v, &PATHS, 0, &[])).unwrap();
            assert_eq!(ix.version, v);
            let got: Vec<&[u8]> = ix.entries.iter().map(|e| e.path.as_slice()).collect();
            let want: Vec<&[u8]> = PATHS.iter().map(|p| p.as_bytes()).collect();
            assert_eq!(got, want, "version {v}");
            assert_eq!(ix.tree, Some([0xcd; OID_LEN]));
            assert_eq!(ix.entries[1].ino, 7);
            assert!(!ix.entries[0].unchecked);
        }
    }

    #[test]
    fn skip_worktree_and_intent_to_add_are_unchecked() {
        for flag in [0x4000u16, 0x2000] {
            let ix = parse(&write_index(3, &PATHS, flag, &[])).unwrap();
            assert!(ix.entries.iter().all(|e| e.unchecked));
        }
        // The reserved extended bit is refused, and extended flags in a version 2 index too.
        assert!(parse(&write_index(3, &PATHS, 0x8000, &[])).is_err());
        let mut v2 = write_index(3, &PATHS, 0x4000, &[]);
        v2[7] = 2;
        assert!(parse(&v2).is_err());
    }

    #[test]
    fn required_extensions_and_bad_shapes_are_refused() {
        assert!(parse(&write_index(2, &PATHS, 0, &[(b"link", vec![0; 24])])).is_err());
        assert!(parse(&write_index(2, &PATHS, 0, &[(b"sdir", vec![])])).is_err());
        // Optional extensions (upper case) are skipped.
        assert!(parse(&write_index(2, &PATHS, 0, &[(b"UNTR", vec![1, 2, 3])])).is_ok());
        assert!(parse(&write_index(2, &["b", "a"], 0, &[])).is_err(), "out of order");
        assert!(parse(&write_index(2, &["a", "a"], 0, &[])).is_err(), "duplicate");
        for bad in [
            "../x", "/abs", "a/../b", ".git/config", "sub/.GIT/x", "a//b", "a/./b", "a\\b",
        ] {
            assert!(parse(&write_index(2, &[bad], 0, &[])).is_err(), "{bad}");
        }
        let mut v5 = write_index(2, &PATHS, 0, &[]);
        v5[7] = 5;
        assert!(parse(&v5).is_err());
        assert!(parse(b"DIRC").is_err());
        let mut huge = write_index(2, &PATHS, 0, &[]);
        huge[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse(&huge).is_err());
    }

    #[test]
    fn an_invalidated_cache_tree_gives_no_tree() {
        // Rebuild the extension with git's "-1" count (no tree id follows).
        let mut b = write_index(2, &PATHS, 0, &[]);
        let at = b.windows(4).position(|w| w == b"TREE").unwrap();
        b.truncate(at);
        let tree = b"\0-1 0\n".to_vec();
        b.extend_from_slice(b"TREE");
        b.extend_from_slice(&(tree.len() as u32).to_be_bytes());
        b.extend_from_slice(&tree);
        b.extend_from_slice(&[0u8; OID_LEN]);
        assert_eq!(parse(&b).unwrap().tree, None);
    }

    /// The NTI-95 gate's fuzz part: 10,000 damaged index files, no panic, every call returns.
    #[test]
    fn fuzzed_index_files_never_panic() {
        let seeds: Vec<Vec<u8>> = (2..=4)
            .map(|v| write_index(v, &PATHS, if v == 2 { 0 } else { 0x4000 }, &[(b"UNTR", vec![9; 5])]))
            .collect();
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            // xorshift64*: deterministic, so a failure can be replayed.
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            x.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        let (mut ok, mut refused) = (0, 0);
        for i in 0..10_000u32 {
            let mut b = seeds[i as usize % seeds.len()].clone();
            match next() % 5 {
                0 => {
                    let n = (next() % b.len() as u64) as usize;
                    b.truncate(n);
                }
                1 => {
                    let at = (next() % b.len() as u64) as usize;
                    b.insert(at, next() as u8);
                }
                2 => {
                    // A 32-bit length or count field set to a random value.
                    let at = (next() % (b.len() as u64 - 4)) as usize;
                    b[at..at + 4].copy_from_slice(&(next() as u32).to_be_bytes());
                }
                _ => {
                    for _ in 0..1 + next() % 8 {
                        let at = (next() % b.len() as u64) as usize;
                        b[at] ^= 1 << (next() % 8);
                    }
                }
            }
            match parse(&b) {
                Ok(ix) => {
                    ok += 1;
                    assert!(ix.entries.iter().all(|e| valid_path(&e.path)));
                }
                Err(_) => refused += 1,
            }
        }
        assert_eq!(ok + refused, 10_000);
        assert!(
            refused > 0 && ok > 0,
            "both outcomes occur (accepted {ok}, refused {refused})"
        );
        eprintln!("nti95 fuzz: 10000 damaged index files, accepted {ok}, refused {refused}, no panic");
    }

    #[test]
    fn varint_and_prefix_bounds() {
        let mut c = Cur {
            b: &[0x80, 0x00],
            at: 0,
        };
        assert_eq!(c.varint().unwrap(), 128);
        let mut c = Cur {
            b: &[0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
            at: 0,
        };
        assert!(c.varint().is_err());
        // Version 4 entry asking to strip more than the previous path holds.
        let mut b = write_index(4, &["a"], 0, &[]);
        let at = 12 + ENTRY_FIXED;
        b[at] = 5;
        assert!(parse(&b).is_err());
    }

    #[test]
    fn plain_specs_and_matching() {
        assert_eq!(plain_spec("."), Some(vec![]));
        assert_eq!(plain_spec("./src/"), Some(b"src".to_vec()));
        for bad in ["*.rs", ":(top)x", "../x", "/etc", "a//b", "a/../b", "src\\x", "[ab]"] {
            assert_eq!(plain_spec(bad), None, "{bad}");
        }
        assert!(under(b"src/lib.rs", b"src"));
        assert!(under(b"SRC/lib.rs", b"src"));
        assert!(!under(b"srcx/lib.rs", b"src"));
        assert!(under(b"anything", b""));
    }

    #[test]
    fn forms_are_recognised_narrowly() {
        let root = Path::new("/nonexistent-nti95");
        let f = |sub: &str, a: &[&str]| form(sub, &a.iter().map(|s| s.to_string()).collect::<Vec<_>>(), root);
        assert_eq!(f("checkout", &["."]), Some(Form::FromIndex(vec![vec![]])));
        assert_eq!(
            f("checkout", &["--", "src", "README.md"]),
            Some(Form::FromIndex(vec![b"src".to_vec(), b"README.md".to_vec()]))
        );
        assert_eq!(f("checkout", &["HEAD", "--", "."]), Some(Form::FromHead(vec![vec![]])));
        assert_eq!(f("checkout", &["HEAD", "."]), Some(Form::FromHead(vec![vec![]])));
        // A first operand that does not exist may be a revision: not judged.
        assert_eq!(f("checkout", &["feature", "."]), None);
        assert_eq!(f("checkout", &["main", "--", "."]), None);
        assert_eq!(f("checkout", &["-f", "."]), None);
        assert_eq!(f("checkout", &["-p", "."]), None);
        assert_eq!(f("checkout", &["--ours", "."]), None);
        assert_eq!(f("checkout", &["--"]), None);
        assert_eq!(f("checkout", &["*.rs"]), None);
        assert_eq!(f("restore", &["."]), Some(Form::FromIndex(vec![vec![]])));
        assert_eq!(f("restore", &["-W", "--", "."]), Some(Form::FromIndex(vec![vec![]])));
        assert_eq!(f("restore", &["-SW", "."]), Some(Form::FromHead(vec![vec![]])));
        assert_eq!(
            f("restore", &["--staged", "--worktree", "."]),
            Some(Form::FromHead(vec![vec![]]))
        );
        assert_eq!(f("restore", &["--source=HEAD~1", "."]), None);
        assert_eq!(f("restore", &["-s", "HEAD~1", "."]), None);
        assert_eq!(f("restore", &["--staged", "."]), None);
        assert_eq!(f("reset", &["--hard"]), Some(Form::FromHead(vec![vec![]])));
        assert_eq!(f("reset", &["--hard", "HEAD"]), Some(Form::FromHead(vec![vec![]])));
        assert_eq!(f("reset", &["--hard", "HEAD~3"]), None);
        assert_eq!(f("reset", &["--hard", "origin/main"]), None);
        assert_eq!(f("reset", &["--hard", "--recurse-submodules"]), None);
        assert_eq!(f("reset", &["HEAD"]), None);
        assert_eq!(f("clean", &["-fd"]), Some(Form::Clean));
        assert_eq!(f("clean", &["-f", "-x", "-d"]), Some(Form::Clean));
        assert_eq!(f("clean", &["-ffdx"]), Some(Form::Clean));
        assert_eq!(f("clean", &["-d"]), None);
        assert_eq!(f("clean", &["-f", "-e", "keep"]), None);
        assert_eq!(f("clean", &["-fi"]), None);
        assert_eq!(f("clean", &["-f", "../x"]), None);
    }

    /// The Windows side of tests/nti95_clean_tree.rs: there no folder is ever called clean, so `git checkout .` and its
    /// relatives always ask with the warning (fail closed).
    #[cfg(not(unix))]
    #[test]
    fn without_unix_stat_fields_no_folder_is_called_clean() {
        let root = crate::fsutil::test_dir("nti95-other");
        let git_dir = root.join(".git");
        std::fs::create_dir(&git_dir).unwrap();
        std::fs::write(git_dir.join("config"), "[core]\n\tbare = false\n").unwrap();
        std::fs::write(git_dir.join("index"), write_index(2, &PATHS, 0, &[])).unwrap();
        assert!(Repo::open(&root).is_none());
        let argv = ["git", "checkout", "."].map(String::from);
        let risk = crate::command_risk::command_risk_in(&argv, &root);
        assert!(risk.reason().is_some(), "{risk:?}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn config_checks() {
        let plain = b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n";
        assert!(!config_unusual(plain));
        assert!(config_unusual(b"[core]\n\tbare = true\n"));
        assert!(config_unusual(b"[core]\n\tbare\n"));
        assert!(config_unusual(b"[core]\n\tWorkTree = /elsewhere\n"));
        assert!(config_unusual(b"[include]\n\tpath = x\n"));
        assert!(config_unusual(b"[extensions]\n\tobjectFormat = sha256\n"));
    }

    #[test]
    fn branch_refs_are_checked() {
        assert!(safe_branch_ref("refs/heads/main"));
        assert!(safe_branch_ref("refs/heads/feature/x-1.2"));
        for bad in [
            "refs/heads/../../config",
            "refs/tags/v1",
            "refs/heads/",
            "refs/heads/a.lock",
            "refs/heads/a//b",
            "refs/heads/.hidden",
            "refs/heads/a/.b",
            "refs/heads/a b",
            "HEAD",
        ] {
            assert!(!safe_branch_ref(bad), "{bad}");
        }
        assert_eq!(
            hex_oid(b"00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff").map(|o| o[1]),
            Some(0xff)
        );
        assert_eq!(hex_oid(b"00FF00ff00ff00ff00ff00ff00ff00ff00ff00ff"), None);
        assert_eq!(hex_oid(b"00ff"), None);
    }

    /// A version 2 pack index with `ids` (sorted) at `offsets`.
    fn write_idx(ids: &[[u8; OID_LEN]], offsets: &[u64]) -> Vec<u8> {
        let mut b = vec![0xff, b't', b'O', b'c', 0, 0, 0, 2];
        for byte in 0..256usize {
            let n = ids.iter().filter(|i| (i[0] as usize) <= byte).count() as u32;
            b.extend_from_slice(&n.to_be_bytes());
        }
        for i in ids {
            b.extend_from_slice(i);
        }
        b.extend_from_slice(&vec![0u8; 4 * ids.len()]);
        let mut big = Vec::new();
        for &o in offsets {
            if o < 0x8000_0000 {
                b.extend_from_slice(&(o as u32).to_be_bytes());
            } else {
                b.extend_from_slice(&(0x8000_0000u32 | (big.len() / 8) as u32).to_be_bytes());
                big.extend_from_slice(&o.to_be_bytes());
            }
        }
        b.extend_from_slice(&big);
        b.extend_from_slice(&[0u8; 2 * OID_LEN]);
        b
    }

    #[test]
    fn pack_index_lookup_and_damage() {
        let ids = [[0x01; OID_LEN], [0x7f; OID_LEN], [0xfe; OID_LEN]];
        let idx = write_idx(&ids, &[12, 99, 0x1_0000_0000]);
        let look = |b: &[u8], id: &[u8; OID_LEN]| idx_lookup(&mut std::io::Cursor::new(b), b.len() as u64, id);
        assert_eq!(look(&idx, &ids[0]), Ok(Some(12)));
        assert_eq!(look(&idx, &ids[1]), Ok(Some(99)));
        assert_eq!(look(&idx, &ids[2]), Ok(Some(0x1_0000_0000)));
        assert_eq!(look(&idx, &[0x02; OID_LEN]), Ok(None));
        // Damage: no panic, every lookup returns.
        let mut x: u32 = 12345;
        for _ in 0..2_000 {
            let mut b = idx.clone();
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let at = (x as usize >> 3) % b.len();
            b[at] ^= (x >> 24) as u8 | 1;
            if x.is_multiple_of(3) {
                b.truncate(at);
            }
            let _ = look(&b, &ids[(x % 3) as usize]);
        }
        assert_eq!(pack_object_header(&[0x95, 0x0a]), Some((1, 2)));
        assert_eq!(pack_object_header(&[0xff; 12]), None);
        assert_eq!(pack_object_header(&[]), None);
    }

    #[test]
    fn inflate_prefix_handles_short_and_long_streams() {
        // A long message that does not compress, so a cut stream still holds the start.
        let mut x: u32 = 7;
        let msg: String = (0..20_000)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (b'a' + (x >> 16) as u8 % 26) as char
            })
            .collect();
        let body = format!("tree {}\nparent x\n\n{msg}", "a".repeat(40));
        let z = miniz_oxide::deflate::compress_to_vec_zlib(body.as_bytes(), 6);
        let full = inflate_prefix(&z, 1 << 20).unwrap();
        assert_eq!(full, body.as_bytes());
        let capped = inflate_prefix(&z, 64).unwrap();
        assert!(capped.starts_with(b"tree aaaa"));
        let cut = inflate_prefix(&z[..z.len() / 2], 4096).unwrap();
        assert!(cut.starts_with(b"tree aaaa"));
        assert_eq!(inflate_prefix(b"not zlib", 64), None);
    }
}
