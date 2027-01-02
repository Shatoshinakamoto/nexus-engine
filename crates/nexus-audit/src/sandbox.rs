//! File: crates/nexus-audit/src/sandbox.rs
//!
//! Purpose: runs one program inside an isolation backend: bubblewrap (Linux, programs installed on this computer) or
//! Podman / Docker (any system, an image pinned by digest). There is no "run it directly" backend.
//! Inputs: a [`Job`] whose program and arguments come from the audit catalogue. Outputs: an [`Outcome`] with capped
//! output.
//! Security: no network, no environment of ours, no home folder, project mounted read-only, one writable output
//! folder, all capabilities dropped, no new privileges, limits on time, processor time, address space, file size and
//! output (CWE-250, CWE-400, CWE-522, CWE-78; NIST AC-6, SC-7, SC-39; CIS Docker 5.x). Argument lists, never a shell.
//! Honest limits: bubblewrap and containers share the host's kernel; code that attacks the kernel belongs in the
//! virtual machine of [`crate::kernel`].
//! Dependencies: std; the programs `bwrap`, `prlimit` (optional), `podman`, `docker`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Folder names inside the sandbox.
pub const SRC: &str = "/work/src";
pub const OUT: &str = "/work/out";
pub const DB: &str = "/work/db";
pub const RULES: &str = "/work/rules";

/// Largest captured output per stream.
pub const MAX_OUTPUT: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    Bubblewrap,
    Podman,
    Docker,
}

impl Backend {
    pub fn program(self) -> &'static str {
        match self {
            Backend::Bubblewrap => "bwrap",
            Backend::Podman => "podman",
            Backend::Docker => "docker",
        }
    }
}

/// Limits of one run.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
pub struct Limits {
    pub timeout_s: u64,
    pub memory_mb: u64,
    pub cpus: u32,
    /// Largest single file the program may write.
    pub file_mb: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            timeout_s: 900,
            memory_mb: 8192,
            cpus: 4,
            file_mb: 2048,
        }
    }
}

/// One program run.
#[derive(Clone, Debug)]
pub struct Job {
    /// Program and arguments. With bubblewrap the program is an absolute path on this computer.
    pub argv: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// Host folder or file -> path in the sandbox, read-only.
    pub read_only: Vec<(PathBuf, String)>,
    /// The only writable host folder, seen as [`OUT`].
    pub out: PathBuf,
    pub cwd: String,
    /// `name@sha256:<64 hex>`; needed for Podman and Docker.
    pub image: Option<String>,
    pub limits: Limits,
    /// Pass /dev/kvm through (only the kernel laboratory's emulator asks for it).
    pub kvm: bool,
    /// Keeps this computer's network. Only for a probe of this computer that a person approved (`run::probe_local`).
    pub local_network: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Outcome {
    /// `None` when the program was stopped by a signal or by us.
    pub exit: Option<i32>,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Output beyond [`MAX_OUTPUT`] was dropped.
    pub truncated: bool,
    pub ms: u64,
}

/// Finds a program on PATH, as an absolute path. Relative PATH entries are ignored, so the project under audit can
/// never supply the program (CWE-426).
pub fn find_program(name: &str) -> Option<PathBuf> {
    if name.is_empty() || name.contains(['/', '\\', '\0']) {
        return None;
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .filter(|d| d.is_absolute())
        .flat_map(|d| [d.join(name), d.join(format!("{name}.exe"))])
        .find(|p| p.is_file())
}

/// Checks an image reference: a plain name and a SHA-256 digest (CWE-494, NIST SP 800-161: a tag can change).
pub fn check_image(image: &str) -> Result<(), String> {
    let (name, digest) = image
        .split_once("@sha256:")
        .ok_or("the image must be pinned by digest, like name@sha256:<64 hex digits>")?;
    let name_ok = !name.is_empty()
        && name.len() <= 200
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/' | ':'));
    if !name_ok || digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the image name or its digest is not valid".into());
    }
    Ok(())
}

/// A path the container command line can carry without changing its meaning.
fn mount_path(p: &Path) -> Result<&str, String> {
    let s = p.to_str().ok_or("a folder name is not valid text")?;
    if !p.is_absolute() || s.contains(['\0', '\n', ',', '"']) {
        return Err(format!(
            "this path cannot be mounted: {}",
            crate::clean(s, 200)
        ));
    }
    Ok(s)
}

/// System folders a program from this computer needs. `/etc` is not mounted as a whole: it holds host names,
/// accounts and sometimes secrets.
const ETC_FILES: &[&str] = &[
    "/etc/alternatives",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/perl",
];

/// Builds the bubblewrap command line.
pub fn bwrap_args(job: &Job, disable_userns: bool) -> Result<Vec<String>, String> {
    let mut a: Vec<String> = [
        "--unshare-all",
        "--unshare-user",
        "--uid",
        "65534",
        "--gid",
        "65534",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--hostname",
        "audit",
    ]
    .map(String::from)
    .to_vec();
    if disable_userns {
        // SECURITY: no nested user namespaces, a common first step of kernel exploits.
        a.push("--disable-userns".into());
    }
    if job.local_network {
        a.push("--share-net".into());
    }
    let mut add = |words: &[&str]| a.extend(words.iter().map(|s| s.to_string()));
    add(&["--ro-bind", "/usr", "/usr"]);
    for d in ["/bin", "/sbin", "/lib", "/lib64", "/lib32"] {
        // Merged-/usr systems have links here, older ones real folders.
        match std::fs::read_link(d) {
            Ok(to) => add(&["--symlink", mount_text(&to)?, d]),
            Err(_) if Path::new(d).is_dir() => add(&["--ro-bind", d, d]),
            Err(_) => {}
        }
    }
    for f in ETC_FILES {
        add(&["--ro-bind-try", f, f]);
    }
    add(&[
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", "/work",
    ]);
    for (host, inside) in &job.read_only {
        add(&["--ro-bind", mount_path(host)?, inside]);
    }
    add(&["--bind", mount_path(&job.out)?, OUT]);
    if job.kvm {
        add(&["--dev-bind-try", "/dev/kvm", "/dev/kvm"]);
    }
    add(&[
        "--setenv",
        "PATH",
        "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "--setenv",
        "HOME",
        "/tmp",
    ]);
    add(&[
        "--setenv", "LC_ALL", "C.UTF-8", "--setenv", "TMPDIR", "/tmp",
    ]);
    for (k, v) in &job.env {
        add(&["--setenv", k, v]);
    }
    add(&["--chdir", &job.cwd, "--"]);
    a.extend(job.argv.iter().cloned());
    Ok(a)
}

fn mount_text(p: &Path) -> Result<&str, String> {
    p.to_str()
        .ok_or_else(|| "a system folder name is not valid text".to_string())
}

/// Builds the Podman or Docker command line (after the program name).
pub fn container_args(job: &Job, name: &str) -> Result<Vec<String>, String> {
    if job.local_network {
        return Err("containers never get this computer's network".into());
    }
    let image = job
        .image
        .as_deref()
        .ok_or("no container image was given for this tool")?;
    check_image(image)?;
    let l = job.limits;
    let mut a: Vec<String> = [
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
    ]
    .map(String::from)
    .to_vec();
    a.extend([
        "--security-opt=no-new-privileges".to_string(),
        "--pids-limit=1024".into(),
        "--ipc=none".into(),
        "--tmpfs=/tmp:rw,nosuid,nodev,size=1g".into(),
        format!("--name={name}"),
        format!("--memory={}m", l.memory_mb),
        format!("--memory-swap={}m", l.memory_mb),
        format!("--cpus={}", l.cpus),
        format!("--workdir={}", job.cwd),
        "--env=HOME=/tmp".into(),
    ]);
    for (host, inside) in &job.read_only {
        a.push(format!(
            "--mount=type=bind,source={},target={inside},readonly",
            mount_path(host)?
        ));
    }
    a.push(format!(
        "--mount=type=bind,source={},target={OUT}",
        mount_path(&job.out)?
    ));
    for (k, v) in &job.env {
        a.push(format!("--env={k}={v}"));
    }
    let (program, args) = job.argv.split_first().ok_or("empty command")?;
    // SECURITY: the image's own entry point must not wrap or replace the catalogue command.
    a.push(format!("--entrypoint={program}"));
    a.push(image.to_string());
    a.extend(args.iter().cloned());
    Ok(a)
}

/// What this computer can isolate with.
#[derive(Clone, Debug, Serialize)]
pub struct Available {
    pub bubblewrap: bool,
    pub podman: bool,
    pub docker: bool,
    #[serde(skip)]
    disable_userns: bool,
    /// Why a backend that is installed does not work.
    pub notes: Vec<String>,
}

fn quiet(program: &Path, args: &[&str], limit: Duration) -> Option<bool> {
    let mut c = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let t = Instant::now();
    loop {
        match c.try_wait() {
            Ok(Some(s)) => return Some(s.success()),
            Ok(None) if t.elapsed() < limit => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = c.kill();
                let _ = c.wait();
                return Some(false);
            }
        }
    }
}

impl Available {
    /// Tries each backend once.
    pub fn detect() -> Available {
        let mut out = Available {
            bubblewrap: false,
            podman: false,
            docker: false,
            disable_userns: false,
            notes: vec![],
        };
        if let Some(bwrap) = find_program("bwrap") {
            let base = ["--unshare-all", "--unshare-user", "--ro-bind", "/", "/"];
            let probe = |extra: &[&str]| {
                let args: Vec<&str> = base
                    .iter()
                    .chain(extra)
                    .chain(&["/usr/bin/true"])
                    .copied()
                    .collect();
                quiet(&bwrap, &args, Duration::from_secs(5)) == Some(true)
            };
            out.disable_userns = probe(&["--disable-userns"]);
            out.bubblewrap = out.disable_userns || probe(&[]);
            if !out.bubblewrap {
                out.notes.push(
                    "bubblewrap is installed but this system does not let it create a user namespace \
                     (kernel.unprivileged_userns_clone or an AppArmor rule)"
                        .into(),
                );
            }
        }
        for b in [Backend::Podman, Backend::Docker] {
            if let Some(p) = find_program(b.program()) {
                let ok = quiet(&p, &["info"], Duration::from_secs(8)) == Some(true);
                match b {
                    Backend::Podman => out.podman = ok,
                    _ => out.docker = ok,
                }
                if !ok {
                    out.notes
                        .push(format!("{} is installed but does not answer", b.program()));
                }
            }
        }
        out
    }
    pub fn has(&self, b: Backend) -> bool {
        match b {
            Backend::Bubblewrap => self.bubblewrap,
            Backend::Podman => self.podman,
            Backend::Docker => self.docker,
        }
    }
}

/// Reads a stream to its end but keeps only [`MAX_OUTPUT`] bytes, so the program never blocks and memory is bounded.
fn drain(mut r: impl Read + Send + 'static) -> std::thread::JoinHandle<(Vec<u8>, bool)> {
    std::thread::spawn(move || {
        let (mut kept, mut cut, mut buf) = (Vec::new(), false, [0u8; 64 * 1024]);
        while let Ok(n) = r.read(&mut buf) {
            if n == 0 {
                break;
            }
            let room = MAX_OUTPUT - kept.len();
            kept.extend_from_slice(&buf[..n.min(room)]);
            cut |= n > room;
        }
        (kept, cut)
    })
}

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Runs `job` with `backend`. An error means the program was not started.
pub fn run(have: &Available, backend: Backend, job: &Job) -> Result<Outcome, String> {
    if !have.has(backend) {
        return Err(format!(
            "{} is not available on this computer",
            backend.program()
        ));
    }
    if job.argv.iter().any(|a| a.contains('\0')) {
        return Err("an argument holds a NUL byte".into());
    }
    let program = find_program(backend.program()).ok_or("the isolation program disappeared")?;
    let name = format!(
        "nexus-audit-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let mut cmd = match (backend, find_program("prlimit")) {
        (Backend::Bubblewrap, Some(prlimit)) => {
            let l = job.limits;
            let mut c = Command::new(prlimit);
            c.arg(format!(
                "--cpu={}",
                l.timeout_s.saturating_mul(u64::from(l.cpus.max(1)))
            ))
            .arg(format!("--as={}", l.memory_mb.saturating_mul(1024 * 1024)))
            .arg(format!("--fsize={}", l.file_mb.saturating_mul(1024 * 1024)))
            .args(["--core=0", "--nproc=8192"])
            .arg(program.as_os_str());
            c
        }
        _ => Command::new(&program),
    };
    match backend {
        Backend::Bubblewrap => {
            cmd.args(bwrap_args(job, have.disable_userns)?);
        }
        _ => {
            cmd.args(container_args(job, &name)?);
        }
    }
    let start = Instant::now();
    let mut child: Child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not start {}: {e}", backend.program()))?;
    let (so, se) = match (child.stdout.take(), child.stderr.take()) {
        (Some(a), Some(b)) => (drain(a), drain(b)),
        _ => return Err("no output pipes".into()),
    };
    let limit = Duration::from_secs(job.limits.timeout_s);
    let mut timed_out = false;
    let exit = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.code(),
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(15)),
            _ => {
                timed_out = true;
                // The PID namespace dies with bubblewrap; a container must be stopped by name.
                if backend != Backend::Bubblewrap {
                    quiet(&program, &["kill", &name], Duration::from_secs(20));
                }
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let (stdout, c1) = so.join().unwrap_or_default();
    let (stderr, c2) = se.join().unwrap_or_default();
    Ok(Outcome {
        exit,
        timed_out,
        stdout,
        stderr,
        truncated: c1 || c2,
        ms: start.elapsed().as_millis() as u64,
    })
}

/// Read-only mounts that make a program from outside `/usr` usable: the program itself, or its whole Python
/// environment. Nothing else of the person's home folder is shown.
pub fn program_mounts(program: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    if program.starts_with("/usr") || program.starts_with("/bin") || program.starts_with("/sbin") {
        if let Ok(real) = std::fs::canonicalize(program) {
            if real.starts_with("/usr") {
                return out;
            }
        }
    }
    let Ok(real) = std::fs::canonicalize(program) else {
        return out;
    };
    let env = real
        .parent()
        .and_then(Path::parent)
        .filter(|e| e.join("pyvenv.cfg").is_file());
    let mount = env.map(Path::to_path_buf).unwrap_or_else(|| real.clone());
    if let Some(s) = mount.to_str() {
        out.push((mount.clone(), s.to_string()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(argv: &[&str], out: &Path) -> Job {
        Job {
            argv: argv.iter().map(|s| s.to_string()).collect(),
            env: BTreeMap::new(),
            read_only: vec![],
            out: out.to_path_buf(),
            cwd: "/tmp".into(),
            image: None,
            limits: Limits {
                timeout_s: 20,
                ..Limits::default()
            },
            kvm: false,
            local_network: false,
        }
    }

    #[test]
    fn images_need_a_digest_and_a_plain_name() {
        let d = "a".repeat(64);
        check_image(&format!("ghcr.io/x/y:1@sha256:{d}")).unwrap();
        for bad in [
            "alpine:3",
            "alpine@sha256:12",
            &format!("--privileged@sha256:{d}"),
            &format!("a b@sha256:{d}"),
        ] {
            assert!(check_image(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn container_command_is_locked_down() {
        let mut j = job(&["semgrep", "--x"], Path::new("/tmp/o"));
        j.image = Some(format!("a/b@sha256:{}", "b".repeat(64)));
        j.read_only.push(("/home/me/p".into(), SRC.into()));
        let a = container_args(&j, "n").unwrap();
        for need in [
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pull=never",
        ] {
            assert!(a.iter().any(|x| x == need), "{need}");
        }
        assert!(a.contains(
            &"--mount=type=bind,source=/home/me/p,target=/work/src,readonly".to_string()
        ));
        assert!(!a.iter().any(
            |x| x.contains("privileged") && !x.contains("no-new") || x.contains("docker.sock")
        ));
        assert_eq!(a.last().unwrap(), "--x");
        // SECURITY: a comma in a folder name would add mount options.
        j.read_only[0].0 = "/home/me/p,readonly=false".into();
        assert!(container_args(&j, "n").is_err());
    }

    #[test]
    fn programs_come_only_from_absolute_path_entries() {
        assert!(find_program("../x").is_none());
        assert!(find_program("").is_none());
        assert!(find_program("no-such-program-here").is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bubblewrap_hides_network_environment_and_home() {
        let have = Available::detect();
        if !have.bubblewrap {
            eprintln!("SKIP: no working bubblewrap here: {:?}", have.notes);
            return;
        }
        let out = std::env::temp_dir().join(format!("nexus-audit-sbx-{}", std::process::id()));
        std::fs::create_dir_all(&out).unwrap();
        // Environment of this process does not arrive.
        let r = run(&have, Backend::Bubblewrap, &job(&["/usr/bin/env"], &out)).unwrap();
        let env = String::from_utf8_lossy(&r.stdout).to_string();
        assert_eq!(r.exit, Some(0), "{}", String::from_utf8_lossy(&r.stderr));
        assert!(!env.contains("CARGO") && env.contains("HOME=/tmp"), "{env}");
        // Only the loopback device exists.
        let r = run(
            &have,
            Backend::Bubblewrap,
            &job(&["/usr/bin/cat", "/proc/net/dev"], &out),
        )
        .unwrap();
        let net = String::from_utf8_lossy(&r.stdout).to_string();
        assert_eq!(net.lines().filter(|l| l.contains(':')).count(), 1, "{net}");
        // No home folder, no host files, no host accounts.
        let r = run(
            &have,
            Backend::Bubblewrap,
            &job(&["/usr/bin/ls", "/"], &out),
        )
        .unwrap();
        let ls = String::from_utf8_lossy(&r.stdout).to_string();
        assert!(
            !ls.contains("home") && !ls.contains("root") && ls.contains("work"),
            "{ls}"
        );
        // A run that hangs is stopped.
        let mut j = job(&["/usr/bin/sleep", "30"], &out);
        j.limits.timeout_s = 1;
        let r = run(&have, Backend::Bubblewrap, &j).unwrap();
        assert!(r.timed_out && r.exit.is_none() && r.ms < 10_000, "{r:?}");
        // Endless output does not fill memory.
        let mut j = job(&["/usr/bin/head", "-c", "50000000", "/dev/zero"], &out);
        j.limits.timeout_s = 20;
        let r = run(&have, Backend::Bubblewrap, &j).unwrap();
        assert!(r.truncated && r.stdout.len() == MAX_OUTPUT);
        let _ = std::fs::remove_dir_all(&out);
    }
}
