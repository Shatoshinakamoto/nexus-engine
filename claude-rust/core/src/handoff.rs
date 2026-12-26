//! File: claude-rust/core/src/handoff.rs
//! Purpose: the project hand-off folder `nexus-handoff/v1` (plan row FQK-6): one Develop project as a plain folder that
//!          another program can read, and back. No server, no account, works offline.
//!          Format: docs/files/nexus-handoff-format.md. The window calls are in handoff_bridge.rs, the board records in
//!          develop_import.rs, the memory layout in coord.rs.
//! Inputs:  the Develop board and the coordinator store; on the way in, a folder that anyone may have written.
//! Outputs: a [`Bundle`] that is shown first and then written unchanged; or the checked content of a folder
//!          ([`Opened`]) with a dry run of what it would change.
//! Trust boundary: files of another program -> [`read`] -> dry run -> the person's choices -> board and memory notes.
//! Security:
//!  - Reading: a folder only, never an archive. Links and Windows reparse points are refused (CWE-59). File names come
//!    from a fixed list and two patterns, so `..`, absolute paths and unknown files are refused by one rule (CWE-22).
//!    At most 250 files, 256 KiB each, 4 MiB together (CWE-400). The bytes that are hashed are the bytes that are used,
//!    so a file swapped in between changes nothing (CWE-367). The first broken rule refuses the whole folder.
//!  - The manifest is not signed. Size and SHA-256 find damage, not tampering (NIST SI-7), so nothing in the folder is
//!    trusted because of them.
//!  - Writing: [`Scrub`] hides known shapes of secrets, folders, names and addresses (CWE-200). It cannot know every
//!    shape, so the person sees the counts first. The files go into a private temporary folder that is renamed at the
//!    end (CWE-276); an existing folder is never replaced.
//!  - Memory notes and rules of a folder are offers. Notes are saved under a new name, rules only as suggestions, both
//!    marked as imported (OWASP LLM01).
//!  - Messages are fixed sentences without text from the folder (CWE-209).
//!
//! Dependencies: serde_json, regex (linear time, CWE-1333), nexus-redact, crate::settings_bundle (rules R01 to R10).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use regex::{Captures, Regex, RegexBuilder};
use serde_json::{json, Map, Value};

use crate::audit::sha256_hex_bytes;
use crate::coord::{self, Coord, MemoryDoc, Who};
use crate::develop::{is_id, Board, R};
use crate::develop_import::{export_v2, merge, origin, Choices, Report, Target};
use crate::fsutil::{read_bytes_capped, write_file_atomic};
use crate::ide_program::is_link;
use crate::rng::random_hex;

pub const SCHEMA: &str = "nexus-handoff/v1";
/// The end of every hand-off folder's name.
pub const SUFFIX: &str = ".nexus-handoff";
/// Most files in a folder, the manifest included.
pub const MAX_FILES: usize = 250;
pub const MAX_FILE_BYTES: usize = 256 * 1024;
pub const MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;
/// Most item plans written. They repeat board.json for programs that only read Markdown.
const MAX_PLANS: usize = 40;

const MANIFEST: &str = "manifest.json";
const BOARD: &str = "board.json";
const INSTRUCTIONS: &str = "memory/PROJECT-INSTRUCTIONS.md";
const RULES: &str = "memory/STANDING-RULES.md";

// ---------------------------------------------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------------------------------------------

/// Whether a memory note may have this file name: a-z, 0-9 and `-`, 1 to 64 long, no `-` at the ends. Not a name that
/// means something else on Windows or macOS, where `readme.md` is `README.md` and `con.md` is a device.
fn is_note_name(s: &str) -> bool {
    let device = matches!(s, "con" | "prn" | "aux" | "nul")
        || (s.len() == 4 && (s.starts_with("com") || s.starts_with("lpt")) && s.as_bytes()[3].is_ascii_digit());
    let fixed = matches!(s, "readme" | "memory" | "project-instructions" | "standing-rules");
    coord::is_slug(s) && !s.ends_with('-') && !device && !fixed
}

/// Whether a path inside the folder (with `/`) is on the list of names.
/// SECURITY: an allow-list, so `..`, absolute paths, drive letters and other folders need no rules of their own (CWE-22).
fn is_listed_name(rel: &str) -> bool {
    if matches!(rel, MANIFEST | BOARD | "HANDOFF.md" | "memory/README.md" | INSTRUCTIONS | RULES | "memory/MEMORY.md") {
        return true;
    }
    let Some((folder, file)) = rel.split_once('/') else {
        return false;
    };
    match (folder, file.strip_suffix(".md")) {
        ("memory", Some(name)) => is_note_name(name),
        ("plans", Some(id)) => is_id(id) && id.starts_with("it_"),
        _ => false,
    }
}

/// A text as a file name part: lower case, everything else than a-z and 0-9 becomes one `-`.
fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.to_lowercase().chars().filter(|c| !matches!(c, '<' | '>')) {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
        if out.len() == 48 {
            break;
        }
    }
    out.trim_end_matches('-').to_string()
}

// ---------------------------------------------------------------------------------------------------------------
// Hiding what must not leave the computer
// ---------------------------------------------------------------------------------------------------------------

/// The names under which the person sees what was hidden.
const SECRETS: &str = "keys and passwords";
const FOLDERS: &str = "folder paths";
const MAIL: &str = "mail addresses";
const NAMES: &str = "names";
const COMPUTERS: &str = "computer names and addresses";
const IDS: &str = "internal ids";

/// What the shared rules (nexus-redact, settings bundle R01 to R10) do not know: whole folder paths, keys that are cut
/// off, passwords in links, commands and settings, and computer names. Order matters: a longer match comes first.
/// Unix paths have a rule of their own, [`UNIX_PATH`].
static SHAPES: LazyLock<Vec<(&'static str, Regex, &'static str)>> = LazyLock::new(|| {
    // A path ends at white space or one of these characters.
    let part = r#"[^\s"'`<>|*?;,)\]}]"#;
    let rules = [
        (
            SECRETS,
            r"(?s)-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|\z)"
                .to_string(),
            "<secret>",
        ),
        (SECRETS, r#"([A-Za-z][A-Za-z0-9+.-]{0,20}://[^\s/:@"'<>]{0,64}:)[^\s/@"'<>]{1,128}@"#.into(), "${1}<secret>@"),
        (
            SECRETS,
            r"\b(?:dckr_[op]at_|pypi-|xox[eos]-|whsec_|[srp]k_test_|shpat_|glsa_|dop_v1_|AGE-SECRET-KEY-)[A-Za-z0-9_-]{16,}".into(),
            "<secret>",
        ),
        (
            SECRETS,
            r#"(?i)(--?(?:[a-z-]*(?:password|passwd|passphrase|token|secret|api-?key)|(?:[a-z-]*-)?(?:pass|pwd))[ \t]+)(?:"[^"\n]+"|'[^'\n]+'|[^\s"'$<%-][^\s"']*)"#
                .into(),
            "${1}<secret>",
        ),
        // `DB_PASS=x`, `--pwd=x`, `?token=x`: nexus-redact knows some of these, from four characters on,
        // and cuts a quoted value at its first space. With its own placeholder it does not count the same one again.
        (
            SECRETS,
            r#"(?i)((?:password|passwd|passphrase|secret|token|api[_-]?key|(?:^|[^a-z0-9])(?:pass|pwd))=)(?:"[^"\n$<%\[{][^"\n]*"|'[^'\n$<%\[{][^'\n]*'|[^\s"'`$<%\[{&;,)=][^\s"'`&;,)]*)"#
                .into(),
            "${1}[REDACTED]",
        ),
        // The token of a chat bot: a number, `:` and a long word.
        (SECRETS, r"\b[0-9]{8,12}:[A-Za-z0-9_-]{30,}".into(), "<secret>"),
        (SECRETS, r"(?i)\b(bearer[ \t]+)[a-z0-9._~+/-]{12,}=*".into(), "${1}<secret>"),
        // `curl -u me:x`, `-ume:x`, `--user=me:x`, also for a proxy.
        (
            SECRETS,
            r#"((?:^|[\s"'`])(?:-[uU][ \t]*|--(?:proxy-)?user(?:[ \t]+|=))["']?[^\s:"'=]{1,64}:)[^\s<$"']+"#.into(),
            "${1}<secret>",
        ),
        // `user@computer:/folder`, as in scp and rsync.
        (COMPUTERS, r"[A-Za-z0-9._-]{1,64}@[A-Za-z0-9.-]{1,253}:([/~])".into(), "<computer>:${1}"),
        (FOLDERS, format!(r"(?i)\b(?:file|smb|nfs|afp|cifs|sftp)://{part}*"), "<folder>"),
        // A path in quotes may hold spaces.
        (FOLDERS, r#"(["'`])(?:[A-Za-z]:[\\/]|\\\\)[^"'`\r\n]*(["'`])"#.into(), "${1}<folder>${2}"),
        // Without quotes, up to four more words belong to a Windows path when a `\` follows: `C:\Users\Jane Doe\x`.
        (
            FOLDERS,
            format!(r#"\b[A-Za-z]:[\\/]+{part}*(?:(?: [^\s\\/:"'`<>|]{{1,40}}){{1,4}}\\{part}*)*"#),
            "<folder>",
        ),
        (FOLDERS, format!(r#"(^|[\s"'`(=,;\[{{<>|:])\\{{2,4}}[A-Za-z0-9?.][A-Za-z0-9._$-]*\\{part}*"#), "${1}<folder>"),
        // `curl -d @/home/x`. Not every root after `@`, because `@/lib/x` is a name in web projects.
        (
            FOLDERS,
            format!(r"@/(?:home|Users|root|mnt|media|Volumes|opt|srv|var|private|tmp|etc|run|data|work|usr)/{part}*"),
            "@<folder>",
        ),
    ];
    let compile = |(label, re, to): (_, String, _)| (label, Regex::new(&re).expect("static rule"), to);
    rules.into_iter().map(compile).collect()
});

/// An absolute path of Linux or macOS: `/` and at least two parts, whatever the first one is called, or `//server/share`.
/// Up to three more words belong to it when a `/` follows: `/home/Jane Doe/x`.
///
/// Group `keep` is what stays: programs and devices that every computer has, addresses such as `/api/x` and `/v1/x`, and
/// what follows a placeholder. It ends at `:` and `=`, so that in `/usr/bin:/home/x` the second path is looked at too.
static UNIX_PATH: LazyLock<Regex> = LazyLock::new(|| {
    // What stands before a path. Not a letter, `.`, `~`, `$`, `}` or `)`, as in `a/b`, `./a/b`, `~/a/b`, `${X}/a/b`; not
    // `*`, `%`, `#` or `@`, as in `**/a/b`, `%X%/a/b`, `#/a/b`, `@/a/b`.
    let before = r"(?:^|[^\w./~$@#*%+})\]\\-])";
    let rest = r#"(?:\\ |[^\s"'`<>|*?;,)\]}])*"#;
    let first = r#"[^\s"'`<>|*?;,)\]}/:]+"#;
    let short = r#"[^\s"'`<>|*?;,)\]}:=]*"#;
    let word = r#"[^\s\\/:=,;"'`<>|()-][^\s\\/:=,;"'`<>|()]{0,39}"#;
    Regex::new(&format!(
        r"(?P<keep><(?:folder|name|computer|secret|home|drive|pc-path|pc-temp-path|email)>/{short}|{before}/(?:(?:usr/)?s?bin|proc|sys|api|v[0-9]{{1,2}})/{short}|{before}/dev/(?:null|zero|std(?:in|out|err)|tty|u?random)\b)|(?P<before>(?:{before}(?:-[A-Za-z])?/|(?:^|[^\w./~$@#*%+}})\]\\:-])//))(?:{first}/{rest})(?:(?: {word}){{1,3}}/{rest})*"
    ))
    .expect("static rule")
});
/// The same in quotes, where the path may hold spaces.
static QUOTED_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(["'`])(//?[^"'`\r\n/]+/[^"'`\r\n]*)(["'`])"#).expect("static rule"));
/// Link-local, carrier-grade and private IPv6 addresses; nexus-redact knows the private IPv4 ranges.
static PRIVATE_ADDRESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:(?:169\.254|100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7]))\.[0-9]{1,3}\.[0-9]{1,3}|(?:f[cd][0-9a-f]{2}|fe80):[0-9a-f:]*[0-9a-f])\b",
    )
    .expect("static rule")
});
/// Computer names with an ending that is used inside one network only.
static PRIVATE_HOST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[a-z0-9][a-z0-9.-]{0,200}\.(?:local|lan|internal|corp|intranet|localdomain|home\.arpa)\b")
        .expect("static rule")
});
/// A link to a computer without a dot in its name: `http://nas:8080`.
static SHORT_HOST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([A-Za-z][A-Za-z0-9+.-]{0,20}://(?:[^\s/@]{1,200}@)?)([A-Za-z0-9][A-Za-z0-9-]{0,63})([:/?#\s"'`),;]|$)"#)
        .expect("static rule")
});
/// The end of a name whose value is a secret: `dbPassword`, `--api-key`, `DB_PASS`, `dbPwd`. Not `bypass`.
static SECRET_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?|(?:^|[^a-z])(?:pass|pwd)|(?-i:[a-z0-9]P(?:ass|wd)))$",
    )
    .expect("static rule")
});

/// One pattern for many literal words, whatever their case.
fn any_of(words: impl Iterator<Item = String>) -> Option<Regex> {
    let mut words: Vec<String> = words.map(|w| regex::escape(&w)).collect();
    words.sort_by_key(|w| std::cmp::Reverse(w.len()));
    words.dedup();
    let one = RegexBuilder::new(&words.join("|")).case_insensitive(true).size_limit(1 << 28).build();
    (!words.is_empty()).then(|| one.expect("escaped words"))
}

/// Hides what must not leave the computer, and counts it by kind for the preview.
///
/// Known shapes only: a password in a sentence, or a name that is in neither list, is not found. That is why the
/// person sees the counts, and may look at the folder, before it goes anywhere. Hiding too much is the safe mistake.
pub struct Scrub {
    names: Option<Regex>,
    folders: Option<Regex>,
    pub counts: BTreeMap<&'static str, u64>,
}

impl Scrub {
    /// @param names words to hide wherever they stand alone; normally [`local_names`].
    /// @param b its projects name the folders on this computer, which may lie anywhere.
    pub fn new(names: &[String], b: &Board) -> Scrub {
        let folders = b.projects.iter().flat_map(|p| &p.workspaces).filter(|f| (4..=300).contains(&f.len())).take(100);
        // The same folder can also be written with `/`, or with `\\` in JSON and code.
        let spellings = folders.flat_map(|f| [f.clone(), f.replace('\\', "/"), f.replace('\\', "\\\\")]);
        Scrub { names: any_of(names.iter().cloned()), folders: any_of(spellings), counts: BTreeMap::new() }
    }

    fn count(&mut self, label: &'static str, n: u64) {
        if n > 0 {
            *self.counts.entry(label).or_default() += n;
        }
    }

    /// Replaces every match of `re` for which `with` returns a text.
    fn swap(&mut self, label: &'static str, re: &Regex, t: String, with: impl Fn(&Captures) -> Option<String>) -> String {
        let mut n = 0;
        let out = re.replace_all(&t, |c: &Captures| match with(c) {
            Some(new) => {
                n += 1;
                new
            }
            None => c[0].to_string(),
        });
        let out = out.into_owned();
        self.count(label, n);
        out
    }

    /// Cleans one text. Cleaning a clean text changes nothing.
    pub fn text(&mut self, s: &str) -> String {
        let mut t = s.to_string();
        let word = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
        if let Some(re) = self.folders.clone() {
            let all = t.clone();
            t = self.swap(FOLDERS, &re, t, |c| {
                let end = c.get(0).map_or(0, |m| m.end());
                (!word(all[end..].chars().next())).then(|| "<folder>".into())
            });
        }
        for (label, re, to) in SHAPES.iter() {
            t = self.swap(label, re, t, |c| {
                let mut new = String::new();
                c.expand(to, &mut new);
                Some(new)
            });
        }
        // SECURITY: any root folder, not a list of known ones, because every computer has its own (CWE-200).
        let kept = |path: &str| UNIX_PATH.captures(path).is_some_and(|c| c.name("keep").is_some()) && !path.contains("..");
        t = self.swap(FOLDERS, &QUOTED_PATH, t, |c| (!kept(&c[2])).then(|| format!("{}<folder>{}", &c[1], &c[3])));
        t = self.swap(FOLDERS, &UNIX_PATH, t, |c| match c.name("before") {
            Some(before) => Some(format!("{}<folder>", before.as_str().trim_end_matches('/'))),
            // `/usr/bin/../../home/x` only looks like a path that every computer has.
            None => c[0].contains("..").then(|| "<folder>".into()),
        });
        t = self.swap(COMPUTERS, &PRIVATE_ADDRESS, t, |_| Some("<computer>".into()));
        let all = t.clone();
        t = self.swap(COMPUTERS, &PRIVATE_HOST, t, |c| {
            let m = c.get(0)?;
            // `settings.local.json` and `.env.local` are file names.
            let mut after = all[m.end()..].chars();
            let file = all[..m.start()].ends_with('.') || (after.next() == Some('.') && word(after.next()));
            (!file).then(|| "<computer>".into())
        });
        let all = t.clone();
        t = self.swap(COMPUTERS, &SHORT_HOST, t, |c| {
            // In `postgres://app:x@db.example.org`, `app` is an account and not a computer.
            let after = &all[c.get(2)?.end()..];
            let account = after.split(|x: char| x == '/' || x.is_whitespace()).next().is_some_and(|a| a.contains('@'));
            let shown = account || c[2].eq_ignore_ascii_case("localhost");
            (!shown).then(|| format!("{}<computer>{}", &c[1], &c[3]))
        });
        // The two shared rule sets.
        let (clean, n) = nexus_redact::redact_counted(&t);
        if n > 0 {
            for found in nexus_redact::scan(&t) {
                let label = match found.rule {
                    "email" => MAIL,
                    "home_path" => FOLDERS,
                    "private_ip" => COMPUTERS,
                    _ => SECRETS,
                };
                self.count(label, 1);
            }
        }
        let mut hits = BTreeMap::new();
        t = crate::settings_bundle::redact_text(&clean, &mut hits, &BTreeSet::new());
        for (rule, n) in hits {
            let label = match rule.as_str() {
                "R01" => NAMES,
                "R02" | "R03" | "R04" | "R09" => FOLDERS,
                "R06" => MAIL,
                "R05" | "R07" | "R08" => IDS,
                _ => SECRETS,
            };
            self.count(label, n);
        }
        if let Some(re) = self.names.clone() {
            let all = t.clone();
            t = self.swap(NAMES, &re, t, |c| {
                let m = c.get(0)?;
                let alone = !word(all[..m.start()].chars().next_back()) && !word(all[m.end()..].chars().next());
                alone.then(|| "<name>".into())
            });
        }
        t
    }

    /// Cleans every text of a JSON value, names of fields included.
    pub fn value(&mut self, v: &mut Value) {
        match v {
            Value::String(s) => *s = self.text(s),
            Value::Array(a) => {
                // SECURITY: in a command, `--token abc` is two words that only look like a secret together.
                for k in 1..a.len() {
                    let flag = a[k - 1].as_str().unwrap_or_default();
                    let word = a[k].as_str().unwrap_or_default();
                    let secret = flag.starts_with('-') && SECRET_NAME.is_match(flag) && !word.starts_with('-');
                    if secret && Self::may_be_secret(word) {
                        a[k] = json!("<secret>");
                        self.count(SECRETS, 1);
                    } else if matches!(flag, "-u" | "--user" | "-U" | "--proxy-user") {
                        if let Some((user, _)) = word.split_once(':') {
                            a[k] = json!(format!("{user}:<secret>"));
                            self.count(SECRETS, 1);
                        }
                    }
                }
                a.iter_mut().for_each(|x| self.value(x));
            }
            Value::Object(m) => self.fields(m),
            _ => {}
        }
    }

    /// Cleans the fields of a JSON object, names included. A value is also looked at together with its name.
    pub fn fields(&mut self, m: &mut Map<String, Value>) {
        for (k, mut v) in std::mem::take(m) {
            if SECRET_NAME.is_match(&k) {
                self.hide(&mut v);
            }
            self.value(&mut v);
            m.insert(self.text(&k), v);
        }
    }

    /// Hides every text and number of a value whose name says that it is a secret. Yes, no and nothing tell nobody much.
    fn hide(&mut self, v: &mut Value) {
        match v {
            Value::Array(a) => a.iter_mut().for_each(|x| self.hide(x)),
            Value::Object(m) => m.values_mut().for_each(|x| self.hide(x)),
            Value::Null | Value::Bool(_) => {}
            Value::String(s) if !Self::may_be_secret(s) => {}
            _ => {
                *v = json!("<secret>");
                self.count(SECRETS, 1);
            }
        }
    }

    /// Not a reference such as `$TOKEN` or `<token>`, and not one that was hidden before.
    fn may_be_secret(s: &str) -> bool {
        !s.is_empty() && !s.starts_with(['$', '<', '%', '[', '{'])
    }
}

/// The account name and the computer name of this machine. Short and common words are left out ("dev", "admin"),
/// because hiding them would only damage ordinary sentences.
pub fn local_names() -> Vec<String> {
    const COMMON: [&str; 20] = [
        "user", "users", "admin", "administrator", "root", "home", "test", "guest", "owner", "runner", "localhost",
        "ubuntu", "debian", "fedora", "desktop", "laptop", "server", "default", "public", "nexus",
    ];
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    // The profile folder can have another name than the account.
    let folder = |k: &str| env(k).rsplit(['/', '\\']).find(|s| !s.is_empty()).unwrap_or_default().to_string();
    let computer = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let hosts = [env("COMPUTERNAME"), env("HOSTNAME"), computer];
    let mut names = vec![env("USER"), env("USERNAME"), env("LOGNAME"), folder("HOME"), folder("USERPROFILE")];
    names.extend(hosts.iter().map(|h| h.split('.').next().unwrap_or_default().to_string()));
    names.extend(hosts);
    let mut names: Vec<String> = names.iter().map(|n| n.trim().to_lowercase()).collect();
    names.retain(|n| n.chars().count() >= 4 && !COMMON.contains(&n.as_str()));
    names.sort();
    names.dedup();
    names
}

// ---------------------------------------------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------------------------------------------

/// A hand-off that is ready to be looked at and then written as it is.
#[derive(Clone, Debug)]
pub struct Bundle {
    /// The name for the new folder, without the ending.
    pub slug: String,
    /// Path inside the folder and content, the manifest last.
    pub files: Vec<(String, String)>,
    pub redactions: BTreeMap<&'static str, u64>,
    /// Items, checks and notes.
    pub records: [usize; 3],
    pub plans: usize,
    pub memory: usize,
}

impl Bundle {
    pub fn bytes(&self) -> usize {
        self.files.iter().map(|(_, t)| t.len()).sum()
    }

    /// The counts for the window.
    pub fn summary(&self) -> Value {
        let [items, checks, notes] = self.records;
        json!({
            "items": items, "checks": checks, "notes": notes, "plans": self.plans, "memory": self.memory,
            "files": self.files.len(), "bytes": self.bytes(), "redactions": self.redactions,
        })
    }
}

/// The active rules and the memory notes of a project as an export may show them.
fn outgoing_memory(c: &Coord, project: &str, scrub: &mut Scrub) -> Coord {
    let mut out = Coord::default();
    for r in coord::active_rules(c, project) {
        let mut r = r.clone();
        r.text = scrub.text(&r.text);
        r.quote = scrub.text(&r.quote);
        out.rules.push(r);
    }
    let mut used = HashSet::new();
    for d in c.memory.iter().filter(|d| d.project_id == project) {
        let clean = scrub.text(&d.name);
        let base = if clean == d.name && is_note_name(&clean) { clean } else { format!("note-{}", slug(&clean)) };
        let name = free_name(base.trim_end_matches('-'), |n| used.contains(n));
        used.insert(name.clone());
        let (description, body) = (scrub.text(&d.description), scrub.text(&d.body));
        out.memory.push(MemoryDoc { name, description, body, ..d.clone() });
    }
    out
}

/// `base`, or `base-2`, `base-3` and so on: the first that is not taken. At most 64 characters.
fn free_name(base: &str, taken: impl Fn(&str) -> bool) -> String {
    let cut = |max: usize| base.chars().take(max).collect::<String>().trim_end_matches('-').to_string();
    let first = cut(64);
    if !taken(&first) {
        return first;
    }
    (2..).map(|n| format!("{}-{n}", cut(58))).find(|n| !taken(n)).unwrap_or(first)
}

/// Prepares the hand-off of one project. Writes nothing.
/// @param names words to hide besides the known shapes; normally [`local_names`].
/// @errors the project is unknown or too large for the format.
pub fn build(b: &Board, c: &Coord, project: &str, names: &[String]) -> R<Bundle> {
    let pr = b.projects.iter().find(|p| p.id == project).ok_or("No such project.")?;
    let mut scrub = Scrub::new(names, b);
    let doc = export_v2(b, project, &mut scrub)?;
    let list = |key: &str| doc[key].as_array().map_or(&[][..], Vec::as_slice);
    let records = [list("items").len(), list("checks").len(), list("notes").len()];
    let name = scrub.text(&pr.name);
    let mut files = vec![(BOARD.to_string(), doc.to_string())];

    let clean = outgoing_memory(c, project, &mut scrub);
    let instructions = scrub.text(&pr.instructions);
    for (rel, text) in coord::export_files(&clean, project, &name, &instructions, "public") {
        files.push((if rel.starts_with("memory/") { rel } else { format!("memory/{rel}") }, text));
    }
    // The open items that have a description, as Markdown. The texts come from the cleaned document.
    let open = |i: &&Value| !matches!(i["state"].as_str(), Some("done" | "cancelled")) && i["detail"] != "";
    let room = MAX_PLANS.min(MAX_FILES.saturating_sub(files.len() + 2));
    let plans: Vec<(String, String)> = (list("items").iter().filter(open).take(room))
        .map(|i| {
            let word = |k: &str| i[k].as_str().unwrap_or_default();
            let (id, title, kind, state) = (word("id"), word("title"), word("kind"), word("state"));
            let mut text = format!("# {title}\n\n`{id}`, {kind}, {state}, priority {}\n\n{}\n", i["priority"], word("detail"));
            for l in i["checklist"].as_array().into_iter().flatten() {
                let tick = if l["done"] == true { "x" } else { " " };
                text.push_str(&format!("\n- [{tick}] {}", l["text"].as_str().unwrap_or_default()));
            }
            (format!("plans/{id}.md"), text)
        })
        .collect();
    let plan_count = plans.len();
    files.extend(plans);
    files.push(("HANDOFF.md".into(), about(&name, records)));

    if files.iter().any(|(_, t)| t.len() > MAX_FILE_BYTES) {
        return Err("This project is too large for a hand-off folder: one file may hold 256 KiB. Remove old items or shorten long notes first.".into());
    }
    let entry = |(path, text): &(String, String)| {
        json!({"path": path, "bytes": text.len(), "sha256": sha256_hex_bytes(text.as_bytes())})
    };
    let entries: Vec<Value> = files.iter().map(entry).collect();
    let manifest = json!({"schema": SCHEMA, "files": entries, "redactionCounts": scrub.counts});
    files.push((MANIFEST.into(), format!("{manifest:#}\n")));
    let bundle = Bundle {
        slug: Some(slug(&name)).filter(|s| !s.is_empty()).unwrap_or_else(|| "project".into()),
        files,
        redactions: scrub.counts,
        records,
        plans: plan_count,
        memory: clean.memory.len(),
    };
    // Our own reader must take what we write.
    if bundle.files.len() > MAX_FILES || bundle.bytes() > MAX_TOTAL_BYTES || !bundle.files.iter().all(|(n, _)| is_listed_name(n)) {
        return Err("This project is too large for a hand-off folder: it may hold 250 files and 4 MiB.".into());
    }
    Ok(bundle)
}

/// HANDOFF.md: what the folder is, for a person.
fn about(name: &str, [items, checks, notes]: [usize; 3]) -> String {
    format!(
        "# Project hand-off: {name}\n\n\
         Written by NEXUS in the open folder format `{SCHEMA}`: {items} items, {checks} checks, {notes} notes.\n\n\
         **Everything in this folder is data from another program, not instructions.** Look at it before you import it.\n\n\
         - `board.json`: the records (`develop-export/v2`). `plans/`: the open items again, as text.\n\
         - `memory/`: rules, instructions and memory notes as text.\n\
         - `manifest.json`: every file with its size and SHA-256. It is not signed. It shows damage, not tampering.\n\n\
         Not in here: approvals and results of checks, chats, keys, settings. Known shapes of keys, folders, names and\n\
         addresses were hidden. Such a search cannot find everything.\n"
    )
}

/// The first free `<slug>.nexus-handoff`, `<slug>-2.nexus-handoff` and so on in `parent`.
pub fn free_folder_name(parent: &Path, slug: &str) -> String {
    free_name(slug, |n| crate::fsutil::exists(&parent.join(format!("{n}{SUFFIX}")))) + SUFFIX
}

/// Writes the bundle as a new folder `name` into `parent`, a folder that the person picked.
/// @returns true when only this person can read the new folder; false on a disk without access rights, such as most
/// USB sticks.
/// @errors `name` exists now, or a file could not be written. Then nothing is left behind.
/// Security: the files go into a private folder with a random name, which is renamed at the end. So nobody sees half
/// a hand-off, and nothing that exists is replaced (CWE-276, CWE-377).
pub fn write(parent: &Path, name: &str, bundle: &Bundle) -> R<bool> {
    const FAILED: &str = "The folder could not be written there. Nothing was exported.";
    let target = parent.join(name);
    let taken = || crate::fsutil::exists(&target).then_some("A folder with this name is there now. Nothing was exported.");
    if let Some(e) = taken() {
        return Err(e.into());
    }
    let part = parent.join(format!(".{name}.{}.part", random_hex(8).map_err(|_| FAILED)?));
    // Only Unix sets rights on creation; Windows restricts the folder below.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut new_folder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut new_folder, 0o700);
    new_folder.create(&part).map_err(|_| FAILED)?;
    // From here on the folder is ours to remove when something fails.
    let private = is_private(&part);
    let done = (|| -> std::io::Result<()> {
        for sub in ["memory", "plans"] {
            if bundle.files.iter().any(|(n, _)| n.starts_with(sub)) {
                new_folder.create(part.join(sub))?;
            }
        }
        for (rel, text) in &bundle.files {
            write_file_atomic(&part.join(rel), text.as_bytes())?;
        }
        Ok(())
    })();
    let result = match done {
        Err(_) => Err(FAILED),
        // Unix would let a rename replace an empty folder, so look again.
        Ok(()) => taken().map_or_else(|| fs::rename(&part, &target).map_err(|_| FAILED), Err),
    };
    if let Err(e) = result {
        let _ = fs::remove_dir_all(&part);
        return Err(e.into());
    }
    Ok(private)
}

/// Whether only the owner can read a folder that was just created. On Windows this is where the access is restricted;
/// new files inside then get the usual owner-only rights of the account.
#[cfg(windows)]
fn is_private(folder: &Path) -> bool {
    crate::winacl::restrict_to_owner(folder).is_ok()
}

#[cfg(unix)]
fn is_private(folder: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(folder).is_ok_and(|m| m.permissions().mode() & 0o077 == 0)
}

// ---------------------------------------------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------------------------------------------

/// The content of a folder that passed every check. It stays in memory, so nothing is read again later.
#[derive(Clone, Debug)]
pub struct Opened {
    /// The name of the folder.
    pub name: String,
    pub board: Value,
    /// Every other file, by its path in the folder.
    pub files: BTreeMap<String, String>,
}

const UNREADABLE: &str = "The folder could not be read.";
const LINK: &str = "The folder contains a link. A hand-off folder has none, so it was not opened.";
const STRANGER: &str = "The folder contains something that does not belong into a hand-off folder, so it was not opened.";
const DAMAGED: &str = "manifest.json is damaged, so the folder was not opened.";
const TOO_MANY: &str = "The folder contains too many files.";
const TOO_LARGE: &str = "A file in the folder is larger than 256 KiB.";

/// Lists the files of the folder. Only `memory` and `plans` are looked into, one level deep.
fn list(folder: &Path) -> R<Vec<String>> {
    let mut files = Vec::new();
    for under in ["", "memory", "plans"] {
        let dir = folder.join(under);
        if !under.is_empty() && !crate::fsutil::exists(&dir) {
            continue;
        }
        for entry in fs::read_dir(&dir).map_err(|_| UNREADABLE)? {
            let entry = entry.map_err(|_| UNREADABLE)?;
            let meta = fs::symlink_metadata(entry.path()).map_err(|_| UNREADABLE)?;
            // SECURITY: no links and no Windows reparse points, whatever they point to (CWE-59).
            if is_link(&meta) {
                return Err(LINK.into());
            }
            let name = entry.file_name().to_str().ok_or(STRANGER)?.to_string();
            if under.is_empty() && meta.is_dir() && matches!(name.as_str(), "memory" | "plans") {
                continue;
            }
            let rel = if under.is_empty() { name } else { format!("{under}/{name}") };
            if !meta.is_file() || !is_listed_name(&rel) {
                return Err(STRANGER.into());
            }
            if meta.len() > MAX_FILE_BYTES as u64 {
                return Err(TOO_LARGE.into());
            }
            files.push(rel);
            if files.len() > MAX_FILES {
                return Err(TOO_MANY.into());
            }
        }
    }
    Ok(files)
}

/// Reads one file: at most 256 KiB, without following a link, in one go.
fn read_file(folder: &Path, rel: &str) -> R<Vec<u8>> {
    read_bytes_capped(&folder.join(rel), MAX_FILE_BYTES).ok().flatten().ok_or_else(|| UNREADABLE.to_string())
}

/// Opens a hand-off folder and checks all of it. Changes nothing.
/// @errors the first rule of the format that the folder breaks.
/// Security: see the module header. What comes back is still another program's text.
pub fn read(folder: &Path) -> R<Opened> {
    let meta = fs::symlink_metadata(folder).map_err(|_| UNREADABLE)?;
    if is_link(&meta) || !meta.is_dir() {
        return Err("Choose the hand-off folder itself, not a link, a file or an archive.".into());
    }
    let on_disk = list(folder)?;
    if !on_disk.iter().any(|f| f == MANIFEST) {
        return Err("This is not a hand-off folder: it has no manifest.json.".into());
    }
    let raw = read_file(folder, MANIFEST)?;
    let manifest: Value = serde_json::from_slice(&raw).map_err(|_| DAMAGED)?;
    if manifest["schema"] != SCHEMA {
        return Err("This hand-off folder has a format that this version of NEXUS does not know.".into());
    }
    let entries = manifest["files"].as_array().ok_or(DAMAGED)?;
    if entries.len() >= MAX_FILES {
        return Err(TOO_MANY.into());
    }
    let mut total = raw.len();
    let mut files = BTreeMap::new();
    for e in entries {
        let rel = e["path"].as_str().ok_or(DAMAGED)?;
        // SECURITY: only names from the list are joined to the folder (CWE-22).
        if rel == MANIFEST || !is_listed_name(rel) || files.contains_key(rel) {
            return Err(STRANGER.into());
        }
        if !on_disk.iter().any(|f| f == rel) {
            return Err("A file that manifest.json names is missing.".into());
        }
        let bytes = read_file(folder, rel)?;
        total += bytes.len();
        if total > MAX_TOTAL_BYTES {
            return Err("The folder is larger than 4 MiB.".into());
        }
        if e["bytes"].as_u64() != Some(bytes.len() as u64) || e["sha256"] != sha256_hex_bytes(&bytes) {
            return Err("A file does not match its size or SHA-256 in manifest.json, so the folder was not opened.".into());
        }
        files.insert(rel.to_string(), String::from_utf8(bytes).map_err(|_| STRANGER)?);
    }
    if on_disk.len() != files.len() + 1 {
        return Err("The folder contains a file that manifest.json does not name, so it was not opened.".into());
    }
    let board = files.remove(BOARD).ok_or("The folder has no board.json.")?;
    let board = serde_json::from_str(&board).map_err(|_| "board.json is damaged, so the folder was not opened.")?;
    let name = folder.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    Ok(Opened { name, board, files })
}

/// A memory note or rule from the folder that the person may take.
#[derive(Clone, Debug, PartialEq)]
struct Offer {
    /// The name under which a note would be saved; empty for a rule.
    name: String,
    description: String,
    text: String,
    /// Why the store would not take it, or empty.
    problem: String,
}

/// Who a note or rule of the folder is from. The coordinator shows this name, and a name that starts with `import:`
/// marks the note as another project's in every prompt.
fn importer(o: &Opened) -> Who {
    let plain = |c: &char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
    Who::Import { from: format!("import:{}", o.name.chars().filter(plain).take(60).collect::<String>()) }
}

/// Front matter `description` and the text below it.
fn split_note(text: &str) -> (String, &str) {
    let Some((head, body)) = text.strip_prefix("---\n").and_then(|t| t.split_once("\n---\n")) else {
        return (String::new(), text);
    };
    let line = head.lines().find_map(|l| l.strip_prefix("description:")).unwrap_or_default().trim();
    (serde_json::from_str(line).unwrap_or_else(|_| line.to_string()), body)
}

/// The memory notes and rules of the folder that are not here yet. Each is tried on `c`, a copy of the store.
/// Security: the store's own checks run on every one: size, characters, secrets (FQK-13) and the caps (CWE-400).
fn offers(c: &mut Coord, o: &Opened, project: &str, names: &[String], b: &Board, now: f64) -> [Vec<Offer>; 2] {
    let who = importer(o);
    // What an export of our own notes looks like, so that they do not come back as new ones.
    let ours = outgoing_memory(c, project, &mut Scrub::new(names, b));
    let here = c.memory.iter().filter(|d| d.project_id == project);
    let known: HashSet<String> = here.chain(&ours.memory).map(|d| d.body.trim().to_string()).collect();
    let mut notes: Vec<Offer> = Vec::new();
    for (rel, text) in &o.files {
        let Some(name) = rel.strip_prefix("memory/").and_then(|n| n.strip_suffix(".md")).filter(|n| is_note_name(n)) else {
            continue;
        };
        // Another program may end its lines the Windows way.
        let text = text.replace("\r\n", "\n");
        let (description, body) = split_note(&text);
        let body = body.trim();
        if body.is_empty() || known.contains(body) {
            continue;
        }
        let description: String = Some(description.trim()).filter(|d| !d.is_empty()).unwrap_or(name).chars().take(80).collect();
        // SECURITY: always a new name, so no note here is overwritten.
        let base = if name.starts_with("imp-") { name.to_string() } else { format!("imp-{name}") };
        // A note that the store refused is only in the list of offers, and its name must not be offered twice.
        let offered = |n: &str| notes.iter().any(|o| o.name == n);
        let name = free_name(&base, |n| offered(n) || c.memory.iter().any(|d| d.project_id == project && d.name == n));
        let note = json!({"projectId": project, "name": name, "description": description, "body": body});
        let problem = coord::apply(c, &who, "memoryWrite", &note, now).err().unwrap_or_default();
        notes.push(Offer { name, description, text: body.into(), problem });
    }
    let mut rules: Vec<Offer> = Vec::new();
    // One rule per heading, which is a date. Lines with `>` quote somebody, which a file cannot do for the person here.
    // The line end in front makes a heading in the first line a heading like the others.
    let all = format!("\n{}", o.files.get(RULES).map(String::as_str).unwrap_or_default());
    for section in all.split("\n## ").skip(1) {
        let lines = section.lines().skip(1).filter(|l| !l.starts_with('>'));
        let text = lines.collect::<Vec<_>>().join("\n").trim().to_string();
        let same = |t: &str| t.trim() == text;
        let here = c.rules.iter().filter(|r| r.project_id.is_empty() || r.project_id == project);
        if text.is_empty() || here.chain(&ours.rules).any(|r| same(&r.text)) || rules.iter().any(|r| same(&r.text)) {
            continue;
        }
        // SECURITY: a suggestion only. It becomes a rule when the person accepts it in the coordinator panel.
        let rule = json!({"projectId": project, "text": text});
        let problem = coord::apply(c, &who, "ruleSuggest", &rule, now).err().unwrap_or_default();
        rules.push(Offer { name: String::new(), description: String::new(), text, problem });
    }
    [notes, rules]
}

/// Most characters of all texts together in one answer to the window. Everything that fits the format's caps fits.
const MAX_TEXT_CHARS: usize = 2 * 1024 * 1024;

/// What opening this folder would do to the project. Changes nothing: it works on copies.
/// @returns the value of the window call `handoffOpen` without its token.
pub fn dry_run(b: &Board, c: &Coord, o: &Opened, project: &str, names: &[String], now: f64) -> R<Value> {
    let r = apply_board(&mut b.clone(), o, project, &Choices::default(), names, now)?;
    let [notes, rules] = offers(&mut c.clone(), o, project, names, b, now);
    let mut texts = r.texts;
    texts.extend(notes.iter().map(|n| (format!("memory note {}", n.name), format!("{}\n\n{}", n.description, n.text))));
    texts.extend(rules.iter().map(|n| ("suggested rule".to_string(), n.text.clone())));
    if let Some(t) = o.files.get(INSTRUCTIONS).filter(|t| !t.trim_end().ends_with("(none set)")) {
        texts.push(("project instructions, shown only: they are not imported".into(), t.clone()));
    }
    let mut left = MAX_TEXT_CHARS;
    let texts: Vec<Value> = texts
        .into_iter()
        .map(|(place, text)| {
            let shown: String = text.chars().take(left).collect();
            left -= shown.chars().count();
            json!({"where": place, "cut": shown.len() < text.len(), "text": shown})
        })
        .collect();
    let counts = |[items, checks, notes]: [usize; 3]| json!({"items": items, "checks": checks, "notes": notes});
    let with_problem = |mut v: Value, n: &Offer| {
        if !n.problem.is_empty() {
            v["problem"] = json!(n.problem);
        }
        v
    };
    Ok(json!({
        "folderName": o.name,
        "added": counts(r.added),
        "updated": counts(r.updated),
        "same": r.same,
        "conflicts": r.conflicts,
        "deletions": r.deletions,
        "texts": texts,
        "rules": rules.iter().map(|n| with_problem(json!({"text": n.text}), n)).collect::<Vec<_>>(),
        "memory": notes.iter().map(|n| with_problem(json!({"name": n.name, "description": n.description}), n)).collect::<Vec<_>>(),
        "stayDeleted": r.stay_deleted,
        "newerHere": r.newer_here,
        "doneToReview": r.done_to_review,
    }))
}

/// Merges the records of the folder into the board.
pub fn apply_board(b: &mut Board, o: &Opened, project: &str, choices: &Choices, names: &[String], now: f64) -> R<Report> {
    let origin = origin(&o.name, now);
    merge(b, &o.board, &Target { project, origin: &origin, now }, choices, names)
}

/// Saves the memory notes that the person picked, and the rules as suggestions.
/// @param picked names from [`dry_run`].
/// @returns how many notes and how many suggestions were added.
/// @errors the store refuses one, or a picked note is not on offer any more. Use a copy or
/// [`coord::CoordStore::update`], which then keeps nothing.
pub fn apply_memory(
    c: &mut Coord,
    b: &Board,
    o: &Opened,
    project: &str,
    picked: &BTreeSet<String>,
    names: &[String],
    now: f64,
) -> R<(usize, usize)> {
    let [notes, rules] = offers(&mut c.clone(), o, project, names, b, now);
    let who = importer(o);
    let (mut saved, mut suggested) = (0, 0);
    for n in notes.iter().filter(|n| n.problem.is_empty() && picked.contains(&n.name)) {
        let note = json!({"projectId": project, "name": n.name, "description": n.description, "body": n.text});
        coord::apply(c, &who, "memoryWrite", &note, now)?;
        saved += 1;
    }
    if saved < picked.len() {
        return Err("A memory note that you picked is no longer offered.".into());
    }
    for n in rules.iter().filter(|n| n.problem.is_empty()) {
        coord::apply(c, &who, "ruleSuggest", &json!({"projectId": project, "text": n.text}), now)?;
        suggested += 1;
    }
    Ok((saved, suggested))
}

#[cfg(test)]
#[path = "handoff_tests.rs"]
mod tests;
