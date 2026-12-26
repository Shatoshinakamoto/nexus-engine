//! File: crates/nexus-audit/src/kernel.rs
//!
//! Purpose: the kernel laboratory: copies a Linux tree, applies patches, runs checkpatch, compiles the touched files
//! with extra warnings and sparse, builds the kernel with its sanitizers and boots it in QEMU, where the person's own
//! test programs run. Reports from the serial console become findings.
//! Inputs: a kernel tree, patches, a configuration, optional C test programs (all untrusted). Outputs: findings and
//! logs under `<out>/kernel`.
//! Security: compiling a tree runs its Makefiles and tools, and booting runs all of it, so both need a person's
//! approval (NIST AC-3). Everything runs in bubblewrap without a network; the kernel runs in an emulator that is itself
//! inside bubblewrap, with no network card, no disk and no shared folder, and with QEMU's own system-call filter
//! (NIST SC-39, SC-7; CWE-693). The person's tree is mounted read-only: patches go into a private copy.
//! Honest limits: x86-64 only; a clean boot shows that the tests found nothing, not that the patch is safe.
//! Dependencies: bwrap, cp, patch, perl, make, gcc and binutils, flex, bison, bc, libelf, qemu-system-x86_64; sparse
//! is optional. They are programs of the computer; nothing is downloaded.

use crate::parse::{self, finding, Finding};
use crate::plan::KernelOptions;
use crate::sandbox::{self, find_program, Available, Backend, Job, Limits, Outcome, OUT, SRC};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Order of the steps.
pub const STEPS: &[&str] = &[
    "kernel-apply",
    "kernel-checkpatch",
    "kernel-warnings",
    "kernel-build",
    "kernel-boot",
];

const MAX_PATCHES: usize = 500;
const MAX_TESTS: usize = 64;
const PATCHES: &str = "/work/patches";
const TESTS: &str = "/work/tests";

/// What a kernel needs to boot from memory and talk on a serial line, on top of `tinyconfig`.
const BOOT_CONFIG: &str = "64BIT PRINTK PRINTK_TIME TTY SERIAL_8250 SERIAL_8250_CONSOLE BLK_DEV_INITRD BINFMT_ELF PROC_FS SYSFS \
DEVTMPFS SHMEM TMPFS MULTIUSER FUTEX EPOLL POSIX_TIMERS BUG DEBUG_KERNEL DEBUG_BUGVERBOSE KALLSYMS PANIC_ON_OOPS DEBUG_FS";
/// Detectors: memory errors, undefined behaviour, locking, sleeping in the wrong place, damaged lists.
const SANITIZERS: &str = "SLUB_DEBUG SLUB_DEBUG_ON KASAN KASAN_GENERIC UBSAN UBSAN_BOUNDS UBSAN_SHIFT PROVE_LOCKING DEBUG_ATOMIC_SLEEP \
DEBUG_LIST DEBUG_OBJECTS DEBUG_OBJECTS_FREE HARDENED_USERCOPY FORTIFY_SOURCE STACKPROTECTOR STACKPROTECTOR_STRONG VMAP_STACK \
KASAN_VMALLOC SCHED_STACK_END_CHECK";

static CONFIG_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^CONFIG_[A-Z0-9_]{1,80}=(y|n|m|[0-9]{1,12}|0x[0-9a-fA-F]{1,16}|"[A-Za-z0-9 _./=,-]{0,200}")$"#).expect("constant")
});

/// Checks the person's settings.
pub fn check_options(k: &KernelOptions) -> Result<(), String> {
    if !(256..=65_536).contains(&k.vm_memory_mb) || !(10..=7200).contains(&k.boot_timeout_s) {
        return Err("virtual machine: memory 256-65536 MB, boot time 10-7200 s".into());
    }
    if k.config_lines.len() > 500 || k.vm_tests.len() > MAX_TESTS || k.patches.len() > MAX_PATCHES {
        return Err("too many kernel options, tests or patches".into());
    }
    // SECURITY: a strict form, so a line cannot add Makefile or shell text to .config (CWE-74).
    if let Some(bad) = k.config_lines.iter().find(|l| !CONFIG_LINE.is_match(l)) {
        return Err(format!(
            "not a kernel option line: {}",
            crate::clean(bad, 100)
        ));
    }
    Ok(())
}

/// Whether step `id` can run here.
pub fn readiness(
    id: &str,
    have_tree: bool,
    k: Option<&KernelOptions>,
    have: &Available,
) -> Result<(), String> {
    let Some(k) = k else {
        return Err("the kernel laboratory was not asked for (--kernel)".into());
    };
    if !have_tree {
        return Err("needs the kernel source tree the patches belong to (--kernel-tree)".into());
    }
    if !have.bubblewrap {
        return Err("needs bubblewrap".into());
    }
    if cfg!(not(all(target_os = "linux", target_arch = "x86_64"))) {
        return Err("the kernel laboratory runs on 64-bit x86 Linux only".into());
    }
    if id == "kernel-checkpatch" && k.patches.is_empty() {
        return Err("there are no patches to check".into());
    }
    let programs: &[&str] = match id {
        "kernel-apply" => &["cp", "patch"],
        "kernel-checkpatch" => &["perl"],
        "kernel-boot" => &["make", "gcc", "flex", "bison", "bc", "qemu-system-x86_64"],
        _ => &["make", "gcc", "flex", "bison", "bc"],
    };
    match programs.iter().find(|p| find_program(p).is_none()) {
        Some(p) => Err(format!("{p} is not installed")),
        None => Ok(()),
    }
}

/// The patches in the order they are applied: files as given, folders by name.
pub fn list_patches(given: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    for g in given {
        let g = fs::canonicalize(g)
            .map_err(|_| format!("cannot read {}", crate::clean(&g.to_string_lossy(), 200)))?;
        if g.is_file() {
            out.push(g);
            continue;
        }
        let mut inside: Vec<PathBuf> = fs::read_dir(&g)
            .map_err(|e| e.to_string())?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "patch" || x == "diff"))
            .filter(|p| fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
            // `git format-patch` numbers the cover letter 0000; it changes nothing.
            .filter(|p| {
                !p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("0000-"))
            })
            .collect();
        inside.sort();
        out.extend(inside);
    }
    if out.len() > MAX_PATCHES {
        return Err(format!("more than {MAX_PATCHES} patches"));
    }
    Ok(out)
}

/// Files a patch changes, from its `+++` lines.
pub fn touched_files(patch: &str) -> BTreeSet<String> {
    patch
        .lines()
        .filter_map(|l| l.strip_prefix("+++ "))
        .filter_map(|l| l.split('\t').next())
        .filter_map(|l| l.trim().strip_prefix("b/"))
        .filter(|f| !f.split('/').any(|c| c == ".." || c.is_empty()) && f.len() < 300)
        .filter(|f| {
            f.chars()
                .all(|c| c.is_ascii_alphanumeric() || "/._-+,".contains(c))
        })
        .map(str::to_string)
        .collect()
}

/// Result of one laboratory step.
#[derive(Debug, Default)]
pub struct LabResult {
    pub ok: bool,
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
}

/// The laboratory of one run.
pub struct Lab<'a> {
    have: &'a Available,
    k: KernelOptions,
    tree: PathBuf,
    dir: PathBuf,
    limits: Limits,
    patches: Vec<PathBuf>,
    touched: BTreeSet<String>,
    configured: bool,
}

impl<'a> Lab<'a> {
    /// `target` is the audited folder, `out` the run's folder.
    pub fn new(
        have: &'a Available,
        k: &KernelOptions,
        target: &Path,
        out: &Path,
        limits: Limits,
    ) -> Result<Lab<'a>, String> {
        let tree = fs::canonicalize(k.tree.as_deref().unwrap_or(target))
            .map_err(|_| "cannot read the kernel tree")?;
        let make = crate::profile::read_text(&tree, "Makefile", 65_536).unwrap_or_default();
        if !make.contains("PATCHLEVEL") || !tree.join("Kbuild").is_file() {
            return Err("this folder is not a Linux kernel source tree".into());
        }
        let dir = out.join("kernel");
        fs::create_dir_all(dir.join("logs")).map_err(|e| e.to_string())?;
        let patches = list_patches(&k.patches)?;
        let mut touched = BTreeSet::new();
        for p in &patches {
            touched.extend(touched_files(&String::from_utf8_lossy(
                &fs::read(p).map_err(|e| e.to_string())?,
            )));
        }
        Ok(Lab {
            have,
            k: k.clone(),
            tree,
            dir,
            limits,
            patches,
            touched,
            configured: false,
        })
    }

    fn patch_name(i: usize) -> String {
        format!("{PATCHES}/{:04}.patch", i + 1)
    }

    fn exec(
        &self,
        log: &str,
        argv: Vec<String>,
        cwd: &str,
        extra: impl FnOnce(&mut Job),
    ) -> Result<Outcome, String> {
        let program =
            find_program(&argv[0]).ok_or_else(|| format!("{} is not installed", argv[0]))?;
        let mut argv = argv;
        argv[0] = program.to_string_lossy().into_owned();
        let mut read_only = vec![(self.tree.clone(), SRC.to_string())];
        read_only.extend(
            self.patches
                .iter()
                .enumerate()
                .map(|(i, p)| (p.clone(), Self::patch_name(i))),
        );
        let env = [
            ("KBUILD_BUILD_USER", "audit"),
            ("KBUILD_BUILD_HOST", "audit"),
            ("KBUILD_BUILD_TIMESTAMP", "2000-01-01"),
        ];
        let mut job = Job {
            argv,
            env: env
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<BTreeMap<_, _>>(),
            read_only,
            out: self.dir.clone(),
            cwd: cwd.into(),
            image: None,
            limits: self.limits,
            kvm: false,
            local_network: false,
        };
        extra(&mut job);
        let r = sandbox::run(self.have, Backend::Bubblewrap, &job)?;
        let mut text = r.stdout.clone();
        text.extend_from_slice(&r.stderr);
        fs::write(self.dir.join("logs").join(format!("{log}.txt")), text)
            .map_err(|e| e.to_string())?;
        Ok(r)
    }

    fn make(&self, log: &str, targets: &[String]) -> Result<Outcome, String> {
        let mut argv = vec![
            "make".to_string(),
            format!("O={OUT}/build"),
            format!("-j{}", self.limits.cpus),
        ];
        argv.extend(targets.iter().cloned());
        self.exec(log, argv, &format!("{OUT}/tree"), |_| {})
    }

    /// Runs one step.
    pub fn step(&mut self, id: &str) -> Result<LabResult, String> {
        match id {
            "kernel-apply" => self.apply(),
            _ if !self.dir.join("tree/Makefile").is_file() => {
                Err("the patched tree is missing: kernel-apply did not finish".into())
            }
            "kernel-checkpatch" => self.checkpatch(),
            "kernel-warnings" => self.warnings(),
            "kernel-build" => self.build(),
            "kernel-boot" => self.boot(),
            _ => Err("unknown laboratory step".into()),
        }
    }

    fn apply(&mut self) -> Result<LabResult, String> {
        // A fresh private copy, without the history: the person's tree stays as it is.
        for d in ["tree", "build"] {
            let _ = fs::remove_dir_all(self.dir.join(d));
            fs::create_dir_all(self.dir.join(d)).map_err(|e| e.to_string())?;
        }
        let mut argv = vec![
            "cp".to_string(),
            "-a".into(),
            "--no-preserve=ownership".into(),
            "--reflink=auto".into(),
            "--".into(),
        ];
        let names = fs::read_dir(&self.tree)
            .map_err(|e| e.to_string())?
            .flatten();
        argv.extend(
            names
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n != ".git")
                .map(|n| format!("{SRC}/{n}")),
        );
        argv.push(format!("{OUT}/tree/"));
        if self.exec("copy", argv, "/tmp", |_| {})?.exit != Some(0) {
            return Err("the tree could not be copied; see kernel/logs/copy.txt".into());
        }
        let mut res = LabResult {
            ok: true,
            ..Default::default()
        };
        for (i, p) in self.patches.iter().enumerate() {
            let name = p
                .file_name()
                .map(|n| crate::clean(&n.to_string_lossy(), 200))
                .unwrap_or_default();
            let args = [
                "patch",
                "-p1",
                "--batch",
                "--forward",
                "--no-backup-if-mismatch",
                "-i",
                &Self::patch_name(i),
            ];
            let r = self.exec(
                &format!("patch-{:04}", i + 1),
                args.map(String::from).to_vec(),
                &format!("{OUT}/tree"),
                |_| {},
            )?;
            let text = String::from_utf8_lossy(&r.stdout).to_string();
            if r.exit != Some(0) {
                res.ok = false;
                let why = text
                    .lines()
                    .find(|l| {
                        l.contains("FAILED") || l.contains("can't find") || l.contains("Reversed")
                    })
                    .unwrap_or("see the log");
                res.findings.push(finding(
                    "kernel-apply",
                    "does-not-apply",
                    "error",
                    &format!("This patch does not apply: {why}"),
                    &name,
                    0,
                    "",
                ));
                res.notes.push("Later patches were not tried.".into());
                break;
            }
            if text.contains("with fuzz") {
                res.findings.push(finding(
                    "kernel-apply",
                    "applies-with-fuzz",
                    "note",
                    "This patch applies only loosely; rebase it on this tree.",
                    &name,
                    0,
                    "",
                ));
            }
        }
        res.notes.push(format!(
            "{} patches, {} files changed",
            self.patches.len(),
            self.touched.len()
        ));
        Ok(res)
    }

    fn checkpatch(&self) -> Result<LabResult, String> {
        static LINE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^\S*?(\d{4})\.patch:(\d+): (ERROR|WARNING|CHECK):([A-Z0-9_]+): (.+)$")
                .expect("constant")
        });
        let mut argv: Vec<String> = [
            "perl",
            "scripts/checkpatch.pl",
            "--terse",
            "--show-types",
            "--no-summary",
            "--",
        ]
        .map(String::from)
        .to_vec();
        argv.extend((0..self.patches.len()).map(Self::patch_name));
        let r = self.exec("checkpatch", argv, &format!("{OUT}/tree"), |_| {})?;
        // Exit 1 means "found something"; anything else is a failure.
        if !matches!(r.exit, Some(0 | 1)) {
            return Err("checkpatch did not finish; see kernel/logs/checkpatch.txt".into());
        }
        let text = String::from_utf8_lossy(&r.stdout).to_string();
        let findings = text
            .lines()
            .filter_map(|l| LINE.captures(l))
            .take(parse::MAX_FINDINGS)
            .map(|c| {
                let patch = c[1]
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| self.patches.get(n.wrapping_sub(1)));
                let name = patch
                    .and_then(|p| p.file_name())
                    .map(|n| crate::clean(&n.to_string_lossy(), 200))
                    .unwrap_or_default();
                let lvl = match &c[3] {
                    "ERROR" => "error",
                    "WARNING" => "warning",
                    _ => "note",
                };
                finding(
                    "kernel-checkpatch",
                    &c[4],
                    lvl,
                    &c[5],
                    &name,
                    c[2].parse().unwrap_or(0),
                    "",
                )
            });
        Ok(LabResult {
            ok: true,
            findings: findings.collect(),
            notes: vec![],
        })
    }

    fn configure(&mut self) -> Result<Vec<String>, String> {
        if self.configured {
            return Ok(vec![]);
        }
        let config = self.dir.join("build/.config");
        let base = match self.k.config.as_str() {
            "tiny" => Some("tinyconfig"),
            "default" => Some("defconfig"),
            _ => None,
        };
        if let Some(b) = base {
            if self.make("config", &[b.to_string()])?.exit != Some(0) {
                return Err("the base configuration failed; see kernel/logs/config.txt".into());
            }
        } else {
            let text =
                fs::read(&self.k.config).map_err(|_| "cannot read the configuration file")?;
            fs::write(&config, text).map_err(|e| e.to_string())?;
        }
        let mut lines: Vec<String> = BOOT_CONFIG
            .split_whitespace()
            .map(|c| format!("CONFIG_{c}=y"))
            .collect();
        if self.k.sanitizers {
            lines.extend(
                SANITIZERS
                    .split_whitespace()
                    .map(|c| format!("CONFIG_{c}=y")),
            );
        }
        // Report undefined behaviour instead of stopping at it; the tiny heap excludes the memory checker.
        lines.extend([
            "CONFIG_UBSAN_TRAP=n".to_string(),
            "CONFIG_SLUB_TINY=n".into(),
        ]);
        lines.extend(self.k.config_lines.iter().cloned());
        let mut text = fs::read_to_string(&config).map_err(|e| e.to_string())?;
        text.push('\n');
        text.push_str(&lines.join("\n"));
        text.push('\n');
        fs::write(&config, text).map_err(|e| e.to_string())?;
        if self.make("olddefconfig", &["olddefconfig".into()])?.exit != Some(0) {
            return Err("the configuration failed; see kernel/logs/olddefconfig.txt".into());
        }
        // Kconfig drops options silently when something they need is off. Say which.
        let result = fs::read_to_string(&config).map_err(|e| e.to_string())?;
        let set: BTreeSet<&str> = result.lines().collect();
        let missing: Vec<&str> = lines
            .iter()
            .filter(|l| !l.ends_with("=n") && !set.contains(l.as_str()))
            .map(|l| l.split('=').next().unwrap_or(l))
            .collect();
        let _ = fs::copy(&config, self.dir.join("logs/kernel-config.txt"));
        self.configured = true;
        Ok(if missing.is_empty() {
            vec![]
        } else {
            vec![format!(
                "this kernel did not accept: {}",
                missing.join(", ")
            )]
        })
    }

    /// Compiler and sparse output that is about a file the patches change (or any file when there are no patches).
    fn about_the_change(&self, tool: &str, text: &str) -> Vec<Finding> {
        let tree = format!("{OUT}/tree/");
        let text = text.replace(&tree, "").replace("../tree/", "");
        parse::gcc(tool, &text)
            .into_iter()
            .filter(|f| {
                self.touched.is_empty() || self.touched.contains(&f.path) || f.level == "error"
            })
            .collect()
    }

    fn warnings(&mut self) -> Result<LabResult, String> {
        let mut notes = self.configure()?;
        let objects: Vec<String> = self
            .touched
            .iter()
            .filter(|f| f.ends_with(".c") && self.dir.join("tree").join(f).is_file())
            // Host tools and samples are not kernel objects.
            .filter(|f| {
                !["tools/", "scripts/", "samples/", "Documentation/"]
                    .iter()
                    .any(|d| f.starts_with(d))
            })
            .map(|f| format!("{}.o", f.trim_end_matches(".c")))
            .collect();
        if objects.is_empty() {
            notes.push("the patches change no C file of the kernel".into());
            return Ok(LabResult {
                ok: true,
                findings: vec![],
                notes,
            });
        }
        let mut args: Vec<String> = vec!["-k".into(), "W=1".into()];
        if find_program("sparse").is_some() {
            args.extend(["C=2".to_string(), "CHECK=sparse".into()]);
        } else {
            notes.push("sparse is not installed, so only compiler warnings were looked at".into());
        }
        args.extend(objects.iter().cloned());
        let r = self.make("warnings", &args)?;
        let findings =
            self.about_the_change("kernel-warnings", &String::from_utf8_lossy(&r.stderr));
        let built = objects
            .iter()
            .filter(|o| self.dir.join("build").join(o).is_file())
            .count();
        notes.push(format!(
            "{built} of {} changed files compiled",
            objects.len()
        ));
        Ok(LabResult {
            ok: r.exit == Some(0),
            findings,
            notes,
        })
    }

    fn build(&mut self) -> Result<LabResult, String> {
        let mut notes = self.configure()?;
        let r = self.make("build", &["bzImage".into()])?;
        let mut findings =
            self.about_the_change("kernel-build", &String::from_utf8_lossy(&r.stderr));
        // A clean boot without the memory checker says much less. That must be visible in the result.
        let config =
            fs::read_to_string(self.dir.join("logs/kernel-config.txt")).unwrap_or_default();
        if self.k.sanitizers && !config.lines().any(|l| l == "CONFIG_KASAN=y") {
            findings.push(finding(
                "kernel-build",
                "no-memory-checker",
                "warning",
                "This configuration leaves out KASAN, so memory errors stay unseen.",
                "",
                0,
                "",
            ));
        }
        let ok = r.exit == Some(0) && self.image().is_file();
        if !ok && findings.is_empty() {
            let why = if r.timed_out {
                "it took longer than the time limit"
            } else {
                "see kernel/logs/build.txt"
            };
            findings.push(finding(
                "kernel-build",
                "build-failed",
                "error",
                &format!("The kernel does not build: {why}"),
                "",
                0,
                "",
            ));
        }
        // A changed file that the configuration leaves out was not tested by the boot. That must not look like a pass.
        let unused: Vec<&str> = self
            .touched
            .iter()
            .filter(|f| f.ends_with(".c") && !self.linked(f))
            .map(String::as_str)
            .take(20)
            .collect();
        if ok && !unused.is_empty() {
            findings.push(finding(
                "kernel-build",
                "changed-file-not-in-kernel",
                "warning",
                &format!("Not part of this kernel, so the boot does not test it: {}. Add its option with --kconfig-line.", unused.join(", ")),
                "",
                0,
                "",
            ));
        }
        notes.push(format!("built in {} s", r.ms / 1000));
        Ok(LabResult {
            ok,
            findings,
            notes,
        })
    }

    fn image(&self) -> PathBuf {
        self.dir.join("build/arch/x86/boot/bzImage")
    }

    /// Whether the object of a source file went into vmlinux: its folder's built-in.a lists it.
    fn linked(&self, source: &str) -> bool {
        let object = format!("{}.o", source.trim_end_matches(".c"));
        let (dir, name) = object.rsplit_once('/').unwrap_or(("", &object));
        let cmd = self.dir.join("build").join(dir).join(".built-in.a.cmd");
        let listed = fs::read_to_string(cmd)
            .is_ok_and(|t| t.split([' ', ';']).any(|w| w == name || w == object));
        // Composite objects (foo-y := a.o b.o) are linked through foo.o; then the compiled file is the best sign.
        listed
            || (self.dir.join("build").join(&object).is_file()
                && !self
                    .dir
                    .join("build")
                    .join(dir)
                    .join(".built-in.a.cmd")
                    .is_file())
            || self.in_composite(dir, name)
    }

    fn in_composite(&self, dir: &str, name: &str) -> bool {
        let Ok(rd) = fs::read_dir(self.dir.join("build").join(dir)) else {
            return false;
        };
        rd.flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".o.cmd"))
            .filter_map(|e| fs::read_to_string(e.path()).ok())
            .any(|t| {
                t.lines().next().is_some_and(|l| {
                    l.contains(" -r ") && l.split(' ').any(|w| w.rsplit('/').next() == Some(name))
                })
            })
    }

    fn boot(&mut self) -> Result<LabResult, String> {
        if !self.image().is_file() {
            return Err("there is no built kernel: kernel-build did not finish".into());
        }
        let work = self.dir.join("vm");
        fs::create_dir_all(&work).map_err(|e| e.to_string())?;
        fs::write(work.join("init.c"), include_str!("init.c")).map_err(|e| e.to_string())?;
        let cc = |log: &str, from: String, to: String, tests: &[PathBuf]| -> Result<bool, String> {
            let argv = [
                "gcc", "-static", "-O1", "-Wall", "-pthread", "-o", &to, &from,
            ]
            .map(String::from)
            .to_vec();
            let r = self.exec(log, argv, OUT, |j| {
                j.read_only.extend(
                    tests
                        .iter()
                        .enumerate()
                        .map(|(i, t)| (t.clone(), format!("{TESTS}/{i:02}.c"))),
                );
            })?;
            Ok(r.exit == Some(0))
        };
        if !cc(
            "vm-init",
            format!("{OUT}/vm/init.c"),
            format!("{OUT}/vm/init"),
            &[],
        )? {
            return Err("the start program did not compile; static C library missing? see kernel/logs/vm-init.txt".into());
        }
        let tests: Vec<PathBuf> = self
            .k
            .vm_tests
            .iter()
            .map(|t| fs::canonicalize(t).map_err(|_| "cannot read a test program".to_string()))
            .collect::<Result<_, _>>()?;
        let mut files = vec![(
            "init".to_string(),
            fs::read(work.join("init")).map_err(|e| e.to_string())?,
        )];
        let mut names = Vec::new();
        for (i, t) in tests.iter().enumerate() {
            let stem: String = t
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let stem: String = stem
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || "-_".contains(*c))
                .take(60)
                .collect();
            let name = format!("{i:02}-{stem}");
            if !cc(
                &format!("vm-test-{i:02}"),
                format!("{TESTS}/{i:02}.c"),
                format!("{OUT}/vm/{name}"),
                &tests,
            )? {
                return Err(format!(
                    "test {name} did not compile; see kernel/logs/vm-test-{i:02}.txt"
                ));
            }
            files.push((
                format!("tests/{name}"),
                fs::read(work.join(&name)).map_err(|e| e.to_string())?,
            ));
            names.push(name);
        }
        fs::write(work.join("start.cpio"), cpio(&files)).map_err(|e| e.to_string())?;
        // Hardware help is used only when this person may open the device; otherwise the processor is emulated.
        let kvm = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok();
        let argv: Vec<String> = [
            "qemu-system-x86_64",
            "-nodefaults",
            "-no-user-config",
            "-display",
            "none",
            "-monitor",
            "none",
            "-serial",
            "stdio",
            // SECURITY: no network card, no disk, no shared folder, and QEMU gives up rights it does not need.
            "-nic",
            "none",
            "-sandbox",
            "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
            "-no-reboot",
            "-smp",
            "2",
            "-accel",
            if kvm { "kvm" } else { "tcg" },
            "-cpu",
            if kvm { "host" } else { "max" },
            "-m",
            &self.k.vm_memory_mb.to_string(),
            "-kernel",
            &format!("{OUT}/build/arch/x86/boot/bzImage"),
            "-initrd",
            &format!("{OUT}/vm/start.cpio"),
            "-append",
            "console=ttyS0 panic=-1 oops=panic loglevel=7 kasan_multi_shot",
        ]
        .map(String::from)
        .to_vec();
        let first = self.start_machine("boot", &argv, kvm)?;
        let (mut findings, done) = read_serial(&first.0, &names);
        let mut notes = vec![format!(
            "ran {} s with {}",
            first.1,
            if kvm {
                "hardware help"
            } else {
                "an emulated processor"
            }
        )];
        notes.extend(first.2);
        // Control run: the same kernel without the patches. What it reports too is not the patches' doing.
        if !self.patches.is_empty() && findings.iter().any(|f| f.level == "error") {
            match self.control_run(&argv, kvm) {
                Ok(serial) => {
                    let before: BTreeSet<String> = read_serial(&serial, &names).0.iter().map(same_report).collect();
                    let mut old = 0;
                    for f in findings.iter_mut().filter(|f| before.contains(&same_report(f))) {
                        f.level = "note".into();
                        f.message = format!("Also without the patches: {}", f.message);
                        old += 1;
                    }
                    notes.push(format!("control run without the patches: {old} of {} reports are older than the patches", findings.len()));
                }
                Err(e) => notes.push(format!("the control run without the patches failed ({e}), so older faults are not told apart")),
            }
        }
        let ok = done && !findings.iter().any(|f| f.level == "error");
        Ok(LabResult {
            ok,
            findings,
            notes,
        })
    }

    /// Starts the virtual machine once. Returns the serial text, the seconds and notes.
    fn start_machine(
        &self,
        log: &str,
        argv: &[String],
        kvm: bool,
    ) -> Result<(String, u64, Vec<String>), String> {
        let memory = u64::from(self.k.vm_memory_mb) + 8192;
        let r = self.exec(log, argv.to_vec(), "/tmp", |j| {
            j.kvm = kvm;
            j.limits = Limits {
                timeout_s: self.k.boot_timeout_s,
                memory_mb: memory,
                ..j.limits
            };
        })?;
        let serial = String::from_utf8_lossy(&r.stdout).to_string();
        if serial.trim().is_empty() {
            let why = crate::clean(&String::from_utf8_lossy(&r.stderr), 300);
            return Err(format!("the machine printed nothing: {why}"));
        }
        let notes = if r.timed_out {
            vec!["the machine was stopped at the time limit".into()]
        } else {
            vec![]
        };
        Ok((serial, r.ms / 1000, notes))
    }

    /// Takes the patches off the private copy, builds only what changed, boots, and leaves the copy unpatched: this is
    /// the last use of the tree.
    fn control_run(&self, argv: &[String], kvm: bool) -> Result<String, String> {
        for i in (0..self.patches.len()).rev() {
            let args = [
                "patch",
                "-R",
                "-p1",
                "--batch",
                "--no-backup-if-mismatch",
                "-i",
                &Self::patch_name(i),
            ];
            let r = self.exec(
                &format!("control-unpatch-{:04}", i + 1),
                args.map(String::from).to_vec(),
                &format!("{OUT}/tree"),
                |_| {},
            )?;
            if r.exit != Some(0) {
                return Err("a patch could not be taken off".into());
            }
        }
        if self.make("control-build", &["bzImage".into()])?.exit != Some(0) {
            return Err("the unpatched kernel does not build".into());
        }
        Ok(self.start_machine("control-boot", argv, kvm)?.0)
    }
}

/// A report without its numbers and addresses, to recognise it in another boot.
fn same_report(f: &Finding) -> String {
    let text = f.message.split(" (line ").next().unwrap_or(&f.message);
    let mut out = format!("{}:", f.rule);
    for word in text.split_whitespace() {
        let digits = word.chars().filter(char::is_ascii_digit).count();
        // Process numbers, addresses, offsets and line numbers differ from boot to boot; function names do not.
        out.push_str(if digits == 0 {
            word
        } else {
            word.split(['+', ':'])
                .next()
                .filter(|w| w.contains('_'))
                .unwrap_or("#")
        });
        out.push(' ');
    }
    out
}
/// Reads the serial console: kernel reports, KUnit results and our test markers. The second value says whether the
/// start program reached its end.
pub fn read_serial(serial: &str, tests: &[String]) -> (Vec<Finding>, bool) {
    // (text in the line, rule, level, CWE)
    const REPORTS: &[(&str, &str, &str, &str)] = &[
        (
            "BUG: KASAN: use-after-free",
            "kasan-use-after-free",
            "error",
            "CWE-416",
        ),
        (
            "BUG: KASAN: slab-use-after-free",
            "kasan-use-after-free",
            "error",
            "CWE-416",
        ),
        (
            "BUG: KASAN: double-free",
            "kasan-double-free",
            "error",
            "CWE-415",
        ),
        (
            "BUG: KASAN: null-ptr-deref",
            "kasan-null-pointer",
            "error",
            "CWE-476",
        ),
        ("BUG: KASAN:", "kasan-out-of-bounds", "error", "CWE-119"),
        ("KASAN: ", "kasan-other", "error", "CWE-119"),
        (
            "UBSAN: array-index-out-of-bounds",
            "ubsan-bounds",
            "error",
            "CWE-129",
        ),
        (
            "UBSAN: shift-out-of-bounds",
            "ubsan-shift",
            "error",
            "CWE-1335",
        ),
        ("UBSAN:", "ubsan", "error", "CWE-758"),
        (
            "WARNING: possible circular locking",
            "lockdep-circular",
            "error",
            "CWE-833",
        ),
        (
            "WARNING: possible recursive locking",
            "lockdep-recursive",
            "error",
            "CWE-833",
        ),
        (
            "WARNING: inconsistent lock state",
            "lockdep-irq",
            "error",
            "CWE-667",
        ),
        (
            "BUG: sleeping function called",
            "sleep-in-atomic",
            "error",
            "CWE-667",
        ),
        ("usercopy: Kernel memory", "usercopy", "error", "CWE-787"),
        (
            "BUG: kernel NULL pointer dereference",
            "null-pointer",
            "error",
            "CWE-476",
        ),
        ("list_add corruption", "list-corruption", "error", "CWE-119"),
        ("list_del corruption", "list-corruption", "error", "CWE-119"),
        ("refcount_t:", "refcount", "error", "CWE-911"),
        (
            "general protection fault",
            "protection-fault",
            "error",
            "CWE-822",
        ),
        ("BUG: unable to handle", "page-fault", "error", "CWE-822"),
        ("kernel BUG at", "kernel-bug", "error", "CWE-617"),
        ("blocked for more than", "hung-task", "error", "CWE-833"),
        ("rcu: INFO:", "rcu-stall", "error", "CWE-835"),
        ("WARNING: ", "kernel-warning", "error", "CWE-617"),
        ("Kernel panic", "panic", "error", "CWE-617"),
    ];
    static STAMP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(<\d+>)?\[\s*\d+\.\d+\](\[\s*[TC]\d+\])?\s?").expect("constant")
    });
    static KTAP: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*not ok \d+ ?-? ?(\S.*)$").expect("constant"));
    static TEST: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"NEXUS-TEST (\S+) (exit=(\d+)|signal=(\d+)|timeout)").expect("constant")
    });
    let mut out: Vec<Finding> = Vec::new();
    let mut ended: BTreeSet<String> = BTreeSet::new();
    let (mut done, mut userspace) = (false, false);
    for (i, raw) in serial.lines().enumerate() {
        let l = STAMP.replace(raw.trim_end(), "").into_owned();
        let line = i as u64 + 1;
        done |= l.contains("NEXUS-AUDIT-DONE");
        userspace |= l.contains("NEXUS-AUDIT-USERSPACE");
        let mut push = |rule: &str, lvl: &str, msg: &str, cwe: &str| {
            if out.len() < 500 {
                let mut f = finding("kernel-boot", rule, lvl, msg, "", 0, cwe);
                f.message = format!("{} (line {line} of kernel/logs/boot.txt)", f.message);
                out.push(f);
            }
        };
        if let Some(c) = TEST.captures(&l) {
            ended.insert(c[1].to_string());
            if c.get(3).is_none_or(|n| n.as_str() != "0") {
                push(
                    "vm-test-failed",
                    "error",
                    &format!("Test {} ended with {}", &c[1], &c[2]),
                    "",
                );
            }
        } else if let Some(c) = KTAP.captures(&l) {
            push(
                "kunit-failed",
                "error",
                &format!("Kernel test failed: {}", &c[1]),
                "",
            );
        } else if let Some((_, rule, lvl, cwe)) = REPORTS.iter().find(|(t, ..)| l.contains(t)) {
            push(rule, lvl, &l, cwe);
        }
    }
    if !userspace {
        out.push(finding(
            "kernel-boot",
            "no-user-space",
            "error",
            "The kernel did not reach user space.",
            "",
            0,
            "",
        ));
    } else if !done {
        out.push(finding(
            "kernel-boot",
            "stopped-early",
            "error",
            "The machine stopped before all tests ended.",
            "",
            0,
            "",
        ));
    }
    // SECURITY: a test without a result is a failure, never silence (fail closed, CWE-636).
    for t in tests.iter().filter(|t| !ended.contains(*t)) {
        out.push(finding(
            "kernel-boot",
            "vm-test-missing",
            "error",
            &format!("Test {t} has no result."),
            "",
            0,
            "",
        ));
    }
    (out, done)
}

/// A start-up image in the kernel's `newc` cpio format. Folders are created for files below them.
pub fn cpio(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut ino = 1u32;
    let mut entry = |name: &str, mode: u32, data: &[u8]| {
        let h = [
            ino,
            mode,
            0,
            0,
            1,
            0,
            data.len() as u32,
            0,
            0,
            0,
            0,
            name.len() as u32 + 1,
            0,
        ];
        ino += 1;
        out.extend_from_slice(b"070701");
        for v in h {
            out.extend_from_slice(format!("{v:08X}").as_bytes());
        }
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        out.resize(out.len().next_multiple_of(4), 0);
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(4), 0);
    };
    let dirs: BTreeSet<&str> = files
        .iter()
        .filter_map(|(n, _)| n.rsplit_once('/').map(|(d, _)| d))
        .collect();
    for d in dirs {
        entry(d, 0o040_755, &[]);
    }
    for (name, data) in files {
        entry(name, 0o100_755, data);
    }
    entry("TRAILER!!!", 0, &[]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn option_lines_cannot_carry_other_text() {
        let mut k = KernelOptions {
            config_lines: vec!["CONFIG_KUNIT=y".into(), "CONFIG_CMDLINE=\"a b\"".into()],
            ..Default::default()
        };
        check_options(&k).unwrap();
        for bad in [
            "CONFIG_X=y\nCONFIG_Y=y",
            "CONFIG_X=$(shell id)",
            "X=y",
            "CONFIG_X=\"a\";id",
        ] {
            k.config_lines = vec![bad.into()];
            assert!(check_options(&k).is_err(), "{bad}");
        }
    }

    #[test]
    fn touched_files_refuse_paths_outside_the_tree() {
        let t = touched_files("+++ b/mm/slub.c\t2020\n+++ b/../../etc/passwd\n+++ /dev/null\n+++ b/a b.c\n+++ b//x.c\n");
        assert_eq!(t.into_iter().collect::<Vec<_>>(), ["mm/slub.c"]);
    }

    #[test]
    fn serial_reports_become_findings_and_silence_is_a_failure() {
        let good = "[    0.1] Linux version 6\nNEXUS-AUDIT-USERSPACE\nNEXUS-TEST 00-a exit=0\nNEXUS-AUDIT-DONE\n";
        assert_eq!(read_serial(good, &["00-a".into()]), (vec![], true));
        let bad = "[    1.5][   T1] BUG: KASAN: slab-use-after-free in foo+0x1/0x2\n[ 2.0] UBSAN: array-index-out-of-bounds in x.c:1:2\n    not ok 3 my_case\nNEXUS-AUDIT-USERSPACE\nNEXUS-TEST 00-a signal=11\n";
        let (f, done) = read_serial(bad, &["00-a".into(), "01-b".into()]);
        let rules: Vec<&str> = f.iter().map(|x| x.rule.as_str()).collect();
        assert_eq!(
            rules,
            [
                "kasan-use-after-free",
                "ubsan-bounds",
                "kunit-failed",
                "vm-test-failed",
                "stopped-early",
                "vm-test-missing"
            ]
        );
        assert!(!done && f[0].cwe == "CWE-416");
        assert_eq!(read_serial("", &[]).0[0].rule, "no-user-space");
    }

    #[test]
    fn the_same_report_is_recognised_in_another_boot() {
        let f = |m: &str| {
            same_report(&finding(
                "kernel-boot",
                "kernel-warning",
                "error",
                m,
                "",
                0,
                "",
            ))
        };
        let a = f("WARNING: CPU: 0 PID: 5 at lib/kobject.c:219 kobject_add_internal+0x30/0x1d5 (line 131 of x)");
        assert_eq!(a, f("WARNING: CPU: 1 PID: 77 at lib/kobject.c:221 kobject_add_internal+0x34/0x1d9 (line 9 of x)"));
        assert_ne!(a, f("WARNING: CPU: 0 PID: 5 at lib/kobject.c:219 other_function+0x30/0x1d5 (line 131 of x)"));
    }

    #[test]
    fn start_image_has_the_newc_layout() {
        let c = cpio(&[("init".into(), vec![1, 2, 3]), ("tests/a".into(), vec![4])]);
        assert_eq!(c.len() % 4, 0);
        assert!(c.starts_with(b"070701"));
        assert_eq!(c.windows(6).filter(|w| w == b"070701").count(), 4); // folder, two files, trailer
        assert!(c.windows(10).any(|w| w == b"TRAILER!!!"));
    }
}
