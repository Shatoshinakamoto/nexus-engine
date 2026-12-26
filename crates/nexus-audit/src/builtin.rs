//! File: crates/nexus-audit/src/builtin.rs
//!
//! Purpose: checks that need no installed tool, so that every project type gets a real first result: line rules in
//! 25+ languages, pipelines, containers, ELF hardening, kernel configuration and kernel patches.
//! Inputs: files of the project (untrusted). Outputs: findings, and what was left out because of a cap.
//! Security: reads regular files only, through [`crate::profile::read_text`] (no links, CWE-59); linear-time regexes
//! (CWE-1333); every file, line and count is capped (CWE-400); binary parsing checks each offset (CWE-125).
//! Honest limits: these are text rules. They point at places to check and prove nothing on their own.
//! Dependencies: regex, the catalogue.

use crate::catalog::{compiled_rules, ext_matches};
use crate::parse::{finding, Finding};
use crate::profile::{read_text, Profile};
use regex::Regex;
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::LazyLock;

/// Largest file the line rules read; larger ones are data, not source.
const MAX_FILE: u64 = 2 * 1024 * 1024;
const MAX_LINE: usize = 2000;
/// Findings kept per rule, so that one noisy rule cannot hide the others.
pub const PER_RULE: usize = 200;
const MAX_ELF: usize = 2000;
const MAX_ELF_BYTES: u64 = 256 * 1024 * 1024;

/// Result of one built-in check.
#[derive(Debug, Default)]
pub struct Checked {
    pub findings: Vec<Finding>,
    /// Files that were read.
    pub files: usize,
    /// What was left out.
    pub notes: Vec<String>,
}

/// Runs the built-in check `id`; `None` when there is no such check.
pub fn run(id: &str, p: &Profile) -> Option<Checked> {
    Some(match id {
        "nx-rules" => rules(p),
        "nx-ci" => ci(p),
        "nx-container" => container(p),
        "nx-elf" => elf(p),
        "nx-kconfig" => kconfig(p),
        "nx-patch" => patches(p),
        _ => return None,
    })
}

/// A line that is only a comment in the common languages. Block-comment bodies that start with `*` count too.
fn is_comment(rel: &str, line: &str) -> bool {
    let t = line.trim_start();
    let c_like = !matches!(
        rel.rsplit('.').next(),
        Some("py" | "sh" | "bash" | "rb" | "yml" | "yaml" | "tf" | "service")
    );
    (c_like && (t.starts_with("//") || t.starts_with("/*") || t.starts_with("* ") || t == "*"))
        || (!c_like && t.starts_with('#'))
        || (rel.ends_with("Dockerfile") && t.starts_with('#'))
}

fn rules(p: &Profile) -> Checked {
    let mut out = Checked::default();
    let mut per_rule: BTreeMap<&str, usize> = BTreeMap::new();
    let mut large = 0usize;
    for f in &p.files {
        let active: Vec<_> = compiled_rules()
            .iter()
            .filter(|r| ext_matches(&r.rule.exts, &f.rel))
            .collect();
        // The two rules for every file (keys) are not worth reading large data files for.
        if active.is_empty() {
            continue;
        }
        if f.size > MAX_FILE {
            large += 1;
            continue;
        }
        let Some(text) = read_text(&p.root, &f.rel, MAX_FILE) else {
            continue;
        };
        out.files += 1;
        // Most files match nothing: ask each rule once for the whole text before going line by line.
        for r in active
            .into_iter()
            .filter(|r| r.pattern.is_match(&text) || r.pattern.as_str().contains('^'))
        {
            for (i, line) in text.lines().enumerate() {
                if line.len() > MAX_LINE || !r.pattern.is_match(line) || is_comment(&f.rel, line) {
                    continue;
                }
                if r.unless.as_ref().is_some_and(|u| u.is_match(line)) {
                    continue;
                }
                let n = per_rule.entry(&r.rule.id).or_insert(0);
                *n += 1;
                if *n <= PER_RULE {
                    let q = &r.rule;
                    out.findings.push(finding(
                        "nx-rules",
                        &q.id,
                        &q.level,
                        &q.message,
                        &f.rel,
                        i as u64 + 1,
                        &q.cwe,
                    ));
                }
            }
        }
    }
    for (rule, n) in per_rule.iter().filter(|(_, n)| **n > PER_RULE) {
        out.notes.push(format!(
            "{rule}: {n} places, the first {PER_RULE} are listed"
        ));
    }
    if large > 0 {
        out.notes
            .push(format!("{large} files over 2 MB were not read"));
    }
    out
}

fn re(s: &str) -> Regex {
    Regex::new(s).expect("constant pattern")
}

static USES: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*-?\s*uses:\s*['\x22]?([^\s'\x22#]+)"));
static SHA40: LazyLock<Regex> = LazyLock::new(|| re(r"@([0-9a-f]{40}|sha256:[0-9a-f]{64})$"));
static UNTRUSTED: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"\$\{\{[^}]*github\.(head_ref|event\.(issue\.(title|body)|pull_request\.(title|body|head\.(ref|label|repo\.default_branch))|comment\.body|review\.body|discussion\.(title|body)|pages|commits|head_commit\.(message|author)))[^}]*\}\}",
    )
});

/// GitHub Actions workflows.
fn ci(p: &Profile) -> Checked {
    let mut out = Checked::default();
    for f in p.files.iter().filter(|f| {
        crate::catalog::name_matches(".github/workflows/*", &f.rel)
            || f.rel.ends_with("action.yml")
            || f.rel.ends_with("action.yaml")
    }) {
        let Some(text) = read_text(&p.root, &f.rel, MAX_FILE) else {
            continue;
        };
        out.files += 1;
        let mut add = |rule: &str, lvl: &str, msg: &str, line: usize, cwe: &str| {
            out.findings
                .push(finding("nx-ci", rule, lvl, msg, &f.rel, line as u64, cwe));
        };
        let from_outside = text.contains("pull_request_target") || text.contains("workflow_run");
        // `run: |` blocks: the script is everything indented deeper than the key.
        let mut script_indent: Option<usize> = None;
        for (i, l) in text.lines().enumerate() {
            let n = i + 1;
            let indent = l.len() - l.trim_start().len();
            let t = l.trim_start().trim_start_matches("- ");
            if script_indent.is_some_and(|s| !l.trim().is_empty() && indent <= s) {
                script_indent = None;
            }
            let in_run = t.starts_with("run:") || script_indent.is_some();
            if t.starts_with("run:") {
                script_indent = Some(indent);
            }
            if l.trim_start().starts_with('#') {
                continue;
            }
            if in_run && UNTRUSTED.is_match(l) {
                add(
                    "script-injection",
                    "error",
                    "Text from outside is pasted into a script. Pass it through env instead.",
                    n,
                    "CWE-94",
                );
            }
            if let Some(u) = USES.captures(l).map(|c| c[1].to_string()) {
                if !u.starts_with("./") && !SHA40.is_match(&u) {
                    add(
                        "unpinned-action",
                        "warning",
                        "This action is not pinned to a commit, so its code can change.",
                        n,
                        "CWE-829",
                    );
                }
            }
            if t.starts_with("permissions:") && t.contains("write-all") {
                add(
                    "write-all",
                    "error",
                    "The token of this workflow may change everything.",
                    n,
                    "CWE-732",
                );
            }
            if from_outside && t.starts_with("ref:") && l.contains("head.") {
                add(
                    "untrusted-checkout",
                    "error",
                    "Code from outside is checked out in a run that can read secrets.",
                    n,
                    "CWE-829",
                );
            }
        }
        if f.rel.contains("workflows/") && !text.contains("permissions:") {
            add(
                "no-permissions",
                "warning",
                "No permissions block: the token gets the repository's default rights.",
                1,
                "CWE-732",
            );
        }
    }
    out
}

static FROM: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?"));
static SECRET_ENV: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)^\s*(ENV|ARG)\s+\w*(password|secret|token|api_?key)\w*[ =]\s*\S{6,}")
});

/// Dockerfiles and compose files.
fn container(p: &Profile) -> Checked {
    let mut out = Checked::default();
    for f in &p.files {
        let base = f.rel.rsplit('/').next().unwrap_or(&f.rel);
        let docker = base == "Dockerfile"
            || base == "Containerfile"
            || base.starts_with("Dockerfile.")
            || base.ends_with(".dockerfile");
        let compose = matches!(
            base,
            "docker-compose.yml" | "docker-compose.yaml" | "compose.yml" | "compose.yaml"
        );
        if !docker && !compose {
            continue;
        }
        let Some(text) = read_text(&p.root, &f.rel, MAX_FILE) else {
            continue;
        };
        out.files += 1;
        let mut add = |rule: &str, lvl: &str, msg: &str, line: usize, cwe: &str| {
            out.findings.push(finding(
                "nx-container",
                rule,
                lvl,
                msg,
                &f.rel,
                line as u64,
                cwe,
            ));
        };
        if docker {
            let (mut stages, mut user, mut last_from): (Vec<String>, Option<String>, usize) =
                (vec![], None, 1);
            for (i, l) in text.lines().enumerate() {
                if let Some(c) = FROM.captures(l) {
                    let image = c[1].to_string();
                    let own = stages.contains(&image.to_ascii_lowercase())
                        || image == "scratch"
                        || image.contains('$');
                    if !own && !image.contains("@sha256:") {
                        add(
                            "unpinned-image",
                            "warning",
                            "The base image is not pinned by digest.",
                            i + 1,
                            "CWE-829",
                        );
                    }
                    if let Some(n) = c.get(2) {
                        stages.push(n.as_str().to_ascii_lowercase());
                    }
                    user = None;
                    last_from = i + 1;
                } else if let Some(u) = l.trim_start().strip_prefix("USER ") {
                    user = Some(u.trim().to_string());
                }
                if SECRET_ENV.is_match(l) && !l.contains('$') {
                    add(
                        "secret-in-image",
                        "error",
                        "A secret in ENV or ARG stays in the image.",
                        i + 1,
                        "CWE-798",
                    );
                }
            }
            let root = user
                .as_deref()
                .map(|u| u.split(':').next().unwrap_or(""))
                .is_none_or(|u| u == "root" || u == "0");
            if root {
                add(
                    "root-user",
                    "warning",
                    "The container runs as root: no USER in the last stage.",
                    last_from,
                    "CWE-250",
                );
            }
        } else {
            for (i, l) in text
                .lines()
                .enumerate()
                .filter(|(_, l)| !l.trim_start().starts_with('#'))
            {
                let t = l.trim_start();
                if t.starts_with("privileged:") && t.contains("true") {
                    add(
                        "privileged",
                        "error",
                        "A privileged container can take over its host.",
                        i + 1,
                        "CWE-250",
                    );
                }
                if l.contains("/var/run/docker.sock") || l.contains("/run/podman/podman.sock") {
                    add(
                        "engine-socket",
                        "error",
                        "Whoever reaches the engine socket controls the host.",
                        i + 1,
                        "CWE-250",
                    );
                }
                if (t.starts_with("network_mode:")
                    || t.starts_with("pid:")
                    || t.starts_with("ipc:"))
                    && t.contains("host")
                {
                    add(
                        "host-namespace",
                        "warning",
                        "The container shares a namespace with its host.",
                        i + 1,
                        "CWE-668",
                    );
                }
            }
        }
    }
    out
}

/// What an ELF file says about its own hardening.
#[derive(Debug, Default, PartialEq)]
pub struct ElfFacts {
    pub executable: bool,
    pub pie: bool,
    pub nx_stack: bool,
    pub relro: bool,
    pub bind_now: bool,
    pub canary: bool,
    pub writable_code: bool,
    pub stripped_of_needed: bool,
}

/// Reads ELF headers, 32 and 64 bit, both byte orders. `None` for anything that is not a sound program or library.
pub fn elf_facts(b: &[u8]) -> Option<ElfFacts> {
    if b.get(..4)? != b"\x7fELF" {
        return None;
    }
    let (wide, big) = (b.get(4)? == &2, b.get(5)? == &2);
    let num = |at: usize, len: usize| -> Option<u64> {
        // SECURITY: every read is bounds-checked; a damaged file gives None (CWE-125).
        let s = b.get(at..at.checked_add(len)?)?;
        let fold = |acc: u64, x: &u8| (acc << 8) | u64::from(*x);
        Some(if big {
            s.iter().fold(0, fold)
        } else {
            s.iter().rev().fold(0, fold)
        })
    };
    let word = if wide { 8 } else { 4 };
    let kind = num(16, 2)?;
    if kind != 2 && kind != 3 {
        return None; // object files and core dumps have no final layout
    }
    let phoff = num(if wide { 32 } else { 28 }, word)? as usize;
    let (phsize, phnum) = (
        num(if wide { 54 } else { 42 }, 2)? as usize,
        num(if wide { 56 } else { 44 }, 2)? as usize,
    );
    let mut f = ElfFacts {
        nx_stack: false,
        ..Default::default()
    };
    let (mut interp, mut dynamic) = (false, None);
    for i in 0..phnum.min(512) {
        let at = phoff.checked_add(i.checked_mul(phsize)?)?;
        let ty = num(at, 4)?;
        let flags = num(at.checked_add(if wide { 4 } else { 24 })?, 4)?;
        match ty {
            1 if flags & 3 == 3 => f.writable_code = true,
            2 => {
                let off = num(at.checked_add(if wide { 8 } else { 4 })?, word)? as usize;
                let size = num(at.checked_add(if wide { 32 } else { 16 })?, word)? as usize;
                dynamic = Some((off, size));
            }
            3 => interp = true,
            0x6474_e551 => f.nx_stack = flags & 1 == 0,
            0x6474_e552 => f.relro = true,
            _ => {}
        }
    }
    let mut pie_flag = false;
    if let Some((off, size)) = dynamic {
        for i in 0..(size / (2 * word)).min(4096) {
            let at = off.checked_add(i * 2 * word)?;
            let (Some(tag), Some(val)) = (num(at, word), num(at + word, word)) else {
                break;
            };
            match tag {
                0 => break,
                24 => f.bind_now = true,
                30 if val & 8 != 0 => f.bind_now = true,
                0x6fff_fffb => {
                    f.bind_now |= val & 1 != 0;
                    pie_flag = val & 0x0800_0000 != 0;
                }
                _ => {}
            }
        }
    }
    f.executable = kind == 2 || interp || pie_flag;
    f.pie = kind == 3;
    f.canary = b.windows(16).any(|w| w == b"__stack_chk_fail");
    f.stripped_of_needed = dynamic.is_none();
    Some(f)
}

fn elf(p: &Profile) -> Checked {
    let mut out = Checked::default();
    let mut too_large = 0;
    for f in p.files.iter().filter(|f| f.size > 64) {
        let path = p.root.join(&f.rel);
        let mut magic = [0u8; 4];
        let is_elf = std::fs::File::open(&path).is_ok_and(|mut h| h.read_exact(&mut magic).is_ok())
            && &magic == b"\x7fELF";
        // Kernel modules are relocatable objects and have their own checks in the kernel laboratory.
        if !is_elf || f.rel.ends_with(".ko") || f.rel.ends_with(".o") {
            continue;
        }
        if f.size > MAX_ELF_BYTES || out.files >= MAX_ELF {
            too_large += 1;
            continue;
        }
        let Some(facts) = std::fs::read(&path).ok().and_then(|b| elf_facts(&b)) else {
            continue;
        };
        out.files += 1;
        let mut add = |rule: &str, lvl: &str, msg: &str, cwe: &str| {
            out.findings
                .push(finding("nx-elf", rule, lvl, msg, &f.rel, 0, cwe))
        };
        if !facts.nx_stack {
            add(
                "executable-stack",
                "error",
                "The stack is executable.",
                "CWE-1119",
            );
        }
        if facts.writable_code {
            add(
                "writable-code",
                "error",
                "Code pages are writable.",
                "CWE-1119",
            );
        }
        if facts.executable && !facts.pie {
            add(
                "no-pie",
                "warning",
                "The program loads at a fixed address (no PIE).",
                "CWE-1119",
            );
        }
        if !facts.relro {
            add(
                "no-relro",
                "warning",
                "Relocation tables stay writable (no RELRO).",
                "CWE-1119",
            );
        } else if facts.executable && !facts.bind_now && !facts.stripped_of_needed {
            add(
                "partial-relro",
                "note",
                "RELRO is partial: link with -z now.",
                "CWE-1119",
            );
        }
        if !facts.canary {
            add(
                "no-canary",
                "note",
                "No stack protector was found. Expected for Go and most Rust code, not for C.",
                "CWE-121",
            );
        }
    }
    if too_large > 0 {
        out.notes.push(format!(
            "{too_large} ELF files were left out (size or count limit)"
        ));
    }
    out
}

/// Options that a hardened general-purpose kernel sets, with the reason. Source of the names: the kernel's own
/// Documentation/security/self-protection.rst and the Kernel Self-Protection Project's recommended settings.
const KCONFIG: &[(&str, bool, &str)] = &[
    (
        "STACKPROTECTOR_STRONG",
        true,
        "stack overflows are not detected",
    ),
    ("STRICT_KERNEL_RWX", true, "kernel code pages stay writable"),
    (
        "RANDOMIZE_BASE",
        true,
        "the kernel loads at a fixed address",
    ),
    (
        "HARDENED_USERCOPY",
        true,
        "copies to and from user memory are not bounds-checked",
    ),
    (
        "FORTIFY_SOURCE",
        true,
        "string and memory copies are not bounds-checked",
    ),
    ("SLAB_FREELIST_RANDOM", true, "heap order is predictable"),
    (
        "SLAB_FREELIST_HARDENED",
        true,
        "heap metadata is not protected",
    ),
    (
        "INIT_ON_ALLOC_DEFAULT_ON",
        true,
        "new memory may hold old data",
    ),
    ("VMAP_STACK", true, "stack overflows can reach other memory"),
    (
        "BUG_ON_DATA_CORRUPTION",
        true,
        "a damaged list only prints a warning",
    ),
    (
        "DEVMEM",
        false,
        "physical memory can be opened from user space",
    ),
    (
        "DEVKMEM",
        false,
        "kernel memory can be opened from user space",
    ),
    (
        "PROC_KCORE",
        false,
        "kernel memory can be read through /proc/kcore",
    ),
    ("COMPAT_BRK", false, "the heap address is not random"),
    (
        "LEGACY_TIOCSTI",
        false,
        "a program can type into another terminal",
    ),
];

fn kconfig(p: &Profile) -> Checked {
    let mut out = Checked::default();
    for f in &p.files {
        let base = f.rel.rsplit('/').next().unwrap_or(&f.rel);
        if !(base == ".config"
            || base == "config"
            || base.starts_with("config-")
            || base.ends_with("_defconfig"))
        {
            continue;
        }
        let Some(text) = read_text(&p.root, &f.rel, MAX_FILE) else {
            continue;
        };
        // Only complete configurations: a defconfig lists just the differences, so a missing line says nothing.
        if !text.contains("CONFIG_CC_VERSION_TEXT") && !text.contains("Linux/") {
            continue;
        }
        out.files += 1;
        for (name, want, why) in KCONFIG {
            let on = text.lines().any(|l| l == format!("CONFIG_{name}=y"));
            if on != *want {
                let verb = if *want { "is off" } else { "is on" };
                out.findings.push(finding(
                    "nx-kconfig",
                    name,
                    "warning",
                    &format!("CONFIG_{name} {verb}: {why}."),
                    &f.rel,
                    0,
                    "CWE-1188",
                ));
            }
        }
    }
    out
}

/// Rules for lines a kernel patch adds (`true`) or removes (`false`).
type PatchRule = (
    &'static str,
    bool,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);
const PATCH: &[PatchRule] = &[
    (
        "removed-permission-check",
        false,
        r"\b(ns_capable|capable|file_ns_capable|inode_permission|security_\w+|uid_eq|perfmon_capable|bpf_capable)\s*\(",
        "error",
        "CWE-862",
        "A permission check is removed. Show where it is made now.",
    ),
    (
        "removed-bounds-check",
        false,
        r"\b(access_ok|check_(add|mul|sub)_overflow|array_index_nospec|size_(add|mul)|min_t|clamp(_t)?)\s*\(",
        "warning",
        "CWE-787",
        "A bounds check is removed.",
    ),
    (
        "removed-lock",
        false,
        r"\b(mutex_lock|spin_lock\w*|rcu_read_lock|down_(read|write)|lockdep_assert_\w+|refcount_inc_not_zero|get_task_struct|sock_hold)\s*\(",
        "warning",
        "CWE-667",
        "A lock or reference is removed. Show what protects the object now.",
    ),
    (
        "removed-error-check",
        false,
        r"^\s*if\s*\((IS_ERR|!\w+|\w+\s*<\s*0|unlikely)",
        "note",
        "CWE-252",
        "An error check is removed.",
    ),
    (
        "multiplied-allocation",
        true,
        r"\b(kmalloc|kzalloc|kvmalloc|kvzalloc|vmalloc|vzalloc)\s*\([^,;]*[\w)\]]\s*\*\s*[\w(]",
        "warning",
        "CWE-190",
        "The size is multiplied and can overflow: use kmalloc_array, kcalloc or struct_size.",
    ),
    (
        "unbounded-string",
        true,
        r"\b(strcpy|strcat|sprintf|vsprintf|strncpy)\s*\(",
        "warning",
        "CWE-120",
        "Use strscpy, scnprintf or sysfs_emit.",
    ),
    (
        "unchecked-user-copy",
        true,
        r"^\s*(__)?copy_(from|to)_user\s*\(|^\s*(__)?(get|put)_user\s*\(",
        "error",
        "CWE-252",
        "The result of a user copy is ignored.",
    ),
    (
        "raw-user-copy",
        true,
        r"\b(__copy_(from|to)_user\w*|__get_user|__put_user|raw_copy_\w+)\s*\(",
        "warning",
        "CWE-822",
        "The double-underscore form skips access_ok.",
    ),
    (
        "address-leak",
        true,
        r"%px|\bkallsyms_lookup\w*\s*\(",
        "warning",
        "CWE-200",
        "A real kernel address can reach user space.",
    ),
    (
        "crash-on-input",
        true,
        r"\b(BUG_ON|BUG|panic)\s*\(",
        "warning",
        "CWE-617",
        "New BUG or panic: return an error, so input cannot stop the machine.",
    ),
    (
        "new-user-entry",
        true,
        r"\bSYSCALL_DEFINE\d\s*\(|\.(unlocked_ioctl|compat_ioctl|mmap|write_iter|proc_ioctl)\s*=|\b_IO(R|W|WR)?\s*\(",
        "note",
        "CWE-749",
        "New entry from user space: check permissions, sizes and fuzz it.",
    ),
    (
        "new-netlink-policy",
        true,
        r"\bNLA_(BINARY|UNSPEC|STRING)\b",
        "note",
        "CWE-20",
        "Give this attribute an exact or largest length.",
    ),
    (
        "world-writable",
        true,
        r"\b(0?666|0?222|0?777|S_IWUGO|S_IWOTH)\b",
        "warning",
        "CWE-732",
        "Everyone may write this file.",
    ),
    (
        "old-refcount",
        true,
        r"\batomic_(inc|dec_and_test|set)\s*\(\s*&?[\w>.\-]*(ref|count|users|usage)\w*",
        "note",
        "CWE-911",
        "Use refcount_t for object lifetimes: it stops overflow.",
    ),
    (
        "integer-parse",
        true,
        r"\bsimple_strto(u?ll?)\s*\(",
        "note",
        "CWE-190",
        "simple_strto* ignores overflow: use kstrto*.",
    ),
    (
        "executable-memory",
        true,
        r"\bset_memory_x\s*\(|\bPAGE_KERNEL_EXEC\b|\bset_memory_rw\s*\(",
        "error",
        "CWE-1119",
        "Memory becomes executable or code becomes writable.",
    ),
    (
        "disabled-mitigation",
        true,
        r"\b__(no_sanitize\w*|nocfi|noendbr)\b|\bunsafe_memcpy\s*\(|\bSLAB_NO_MERGE\b",
        "note",
        "CWE-693",
        "A protection is switched off here. The commit message should say why.",
    ),
];

static PATCH_RULES: LazyLock<Vec<(PatchRule, Regex)>> =
    LazyLock::new(|| PATCH.iter().map(|r| (*r, re(r.2))).collect());
static TAG: LazyLock<Regex> = LazyLock::new(|| re(r"(?m)^Signed-off-by: .+ <.+@.+>"));

/// Reviews the text of one kernel patch. `rel` is the patch file's name in the findings.
pub fn review_patch(rel: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |rule: &str, lvl: &str, msg: String, line: usize, cwe: &str| {
        if out.len() < 1000 {
            out.push(finding("nx-patch", rule, lvl, &msg, rel, line as u64, cwe));
        }
    };
    if text.starts_with("From ") && !TAG.is_match(text) {
        add(
            "no-sign-off",
            "note",
            "The patch has no Signed-off-by line; maintainers cannot take it.".into(),
            1,
            "",
        );
    }
    let (mut file, mut in_hunk) = (String::new(), false);
    // Lines added again elsewhere in the same patch were moved, not removed.
    let added: std::collections::HashSet<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix('+'))
        .filter(|l| !l.starts_with("++"))
        .map(str::trim)
        .collect();
    // First argument of copy_from_user calls seen in this hunk, to spot a second read of the same user memory.
    let mut user_reads: Vec<String> = Vec::new();
    static SOURCE: LazyLock<Regex> = LazyLock::new(|| re(r"copy_from_user\s*\([^,]+,\s*([^,]+),"));
    for (i, l) in text.lines().enumerate() {
        if let Some(f) = l.strip_prefix("+++ ") {
            file = f
                .split('\t')
                .next()
                .unwrap_or(f)
                .trim_start_matches("b/")
                .to_string();
            in_hunk = false;
            continue;
        }
        if l.starts_with("@@") {
            in_hunk = true;
            user_reads.clear();
            continue;
        }
        if !in_hunk || l.starts_with("---") || l.starts_with("diff ") {
            continue;
        }
        let is_code = [".c", ".h", ".S", ".rs"].iter().any(|e| file.ends_with(e));
        let plus = l.starts_with('+');
        let Some(body) = l.strip_prefix(['+', '-']) else {
            continue;
        };
        let t = body.trim();
        if !is_code || t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') {
            continue;
        }
        for ((rule, on_added, _, lvl, cwe, msg), re) in PATCH_RULES.iter() {
            if *on_added == plus && re.is_match(body) && (plus || !added.contains(t)) {
                add(rule, lvl, format!("{file}: {msg}"), i + 1, cwe);
                break; // one finding per line: the table lists the most serious rules first
            }
        }
        if plus {
            if let Some(c) = SOURCE.captures(body) {
                let from: String = c[1].chars().filter(|c| !c.is_whitespace()).collect();
                if user_reads.contains(&from) {
                    add(
                        "double-fetch",
                        "warning",
                        format!(
                            "{file}: the same user memory is read twice; it can change in between."
                        ),
                        i + 1,
                        "CWE-367",
                    );
                }
                user_reads.push(from);
            }
        }
    }
    out
}

fn patches(p: &Profile) -> Checked {
    let mut out = Checked::default();
    if !p.has("kernel-patch") {
        return out;
    }
    for f in p
        .files
        .iter()
        .filter(|f| f.rel.ends_with(".patch") || f.rel.ends_with(".diff"))
        .take(2000)
    {
        if let Some(text) = read_text(&p.root, &f.rel, 8 * MAX_FILE) {
            out.files += 1;
            out.findings.extend(review_patch(&f.rel, &text));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "From abc Mon Sep 17 00:00:00 2001\nSubject: [PATCH] x\n\nSigned-off-by: A B <a@example.org>\n---\ndiff --git a/drivers/x.c b/drivers/x.c\n--- a/drivers/x.c\n+++ b/drivers/x.c\n@@ -1,9 +1,9 @@\n";

    fn rules_of(body: &str) -> Vec<String> {
        review_patch("a.patch", &format!("{HEAD}{body}"))
            .into_iter()
            .map(|f| f.rule)
            .collect()
    }

    #[test]
    fn patch_review_finds_removed_checks_and_new_risks() {
        assert_eq!(
            rules_of("-\tif (!capable(CAP_SYS_ADMIN))\n-\t\treturn -EPERM;\n+\tpr_info(\"hi\");\n"),
            ["removed-permission-check"]
        );
        // Moved, not removed: quiet.
        assert!(rules_of(
            "-\tif (!capable(CAP_SYS_ADMIN))\n+\tfoo();\n+\tif (!capable(CAP_SYS_ADMIN))\n"
        )
        .is_empty());
        assert_eq!(
            rules_of("+\tbuf = kmalloc(n * sizeof(*buf), GFP_KERNEL);\n"),
            ["multiplied-allocation"]
        );
        assert_eq!(
            rules_of("+\tcopy_from_user(&a, arg, sizeof(a));\n"),
            ["unchecked-user-copy"]
        );
        assert!(rules_of("+\tif (copy_from_user(&a, arg, sizeof(a)))\n").is_empty());
        assert_eq!(
            rules_of("+\tif (copy_from_user(&a, arg, 4))\n+\tif (copy_from_user(b, arg, a))\n"),
            ["double-fetch"]
        );
        assert!(rules_of("+/* capable() strcpy( */\n \tstrcpy(a, b);\n").is_empty());
        let unsigned = review_patch("a.patch", "From abc\nSubject: x\n---\n");
        assert_eq!(unsigned[0].rule, "no-sign-off");
    }

    #[test]
    fn elf_reader_survives_damaged_files() {
        assert_eq!(elf_facts(b"MZ"), None);
        let mut b = vec![0u8; 64];
        b[..6].copy_from_slice(b"\x7fELF\x02\x01");
        b[16] = 3;
        b[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        b[54] = 56;
        b[56] = 9;
        assert_eq!(elf_facts(&b), None, "an offset past the end is refused");
        #[cfg(target_os = "linux")]
        if let Ok(own) = std::fs::read("/proc/self/exe") {
            let f = elf_facts(&own).expect("the test program is ELF");
            assert!(f.executable && f.pie && f.nx_stack && f.relro, "{f:?}");
        }
    }
}
