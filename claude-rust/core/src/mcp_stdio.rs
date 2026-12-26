//! File: claude-rust/core/src/mcp_stdio.rs
//!
//! Purpose: local connectors (DEV-36). A local connector is an MCP server that NEXUS Desktop starts on this
//! computer and talks to over its standard input and output, the way Claude Desktop, LM Studio and AnythingLLM
//! run `npx …` / `uvx …` servers. This module holds the pure parts: the saved description and its checks, the
//! sandbox command line, the bounded line reader and the running-process session. The bridge methods
//! (`localMcp.*`, and `mcp.tools` / `mcp.call` for `stdio-` ids) live in local_mcp_bridge.rs.
//!
//! Inputs: a connector description from the window (untrusted until checked here and approved by the person in
//! a native dialog); lines the server program writes (untrusted).
//! Outputs: a checked [`LocalConnector`], the argv to spawn, JSON-RPC replies.
//!
//! Security controls:
//! - Only the person saves a command line, through a native dialog that shows every argument, every key name
//!   handed over, every folder shared and whether the network is on (NIST AC-3, CM-7, OWASP LLM06). A model can
//!   never add or change one (the board and `nexus-tool` blocks have no path to this slot).
//! - argv is an argument vector, never a shell string (CWE-78); shells, privilege raisers and inline code
//!   (`node -e`, `python -c`) are refused by crate::develop::program_refusal, and deleting or publishing commands by
//!   crate::command_risk (NTI-81); control characters are refused.
//! - The environment starts empty (CWE-526); only a fixed list is passed plus the keys the person mapped by
//!   name; variables that change how programs load code (PATH, LD_*, DYLD_*, NODE_OPTIONS, PYTHON*…) cannot be
//!   set (CWE-427).
//! - On Linux the program runs inside bubblewrap: the system read-only, a fresh home and /tmp, only its own
//!   work folder and the folders the person shared writable, its own PID/IPC/UTS namespaces, dies with the app
//!   (NIST SC-39 process isolation, CWE-250). Other systems have no isolation; the dialog says so (accepted
//!   risk, docs/SECURITY-LOG.md).
//! - Replies are read line by line with a 4 MiB cap per line and a 60 s deadline per request (CWE-400); server
//!   requests to the client are refused with JSON-RPC -32601 (the client grants no sampling or roots).
//!
//! Dependencies: serde_json, tokio (process, io), crate::develop (argv refusal), crate::audit (SHA-256),
//! crate::secrets (key-name rule), crate::mcp_client (JSON-RPC shapes).

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::secrets::SECRET_NAME_RE;

/// Ids of local connectors start with this; remote connections may not (crate::connections::check_connection).
pub const ID_PREFIX: &str = "stdio-";
/// At most this many local connectors are saved.
pub const MAX_LOCAL: usize = 12;
/// At most this many run at once; starting another asks the person to stop one (CWE-400).
pub const MAX_RUNNING: usize = 4;
/// argv limits.
pub const MAX_ARGS: usize = 32;
pub const MAX_ARG_CHARS: usize = 512;
/// Keys mapped into the environment, and folders shared.
pub const MAX_ENV: usize = 8;
pub const MAX_FOLDERS: usize = 4;
/// One reply line may be at most this long.
pub const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;
/// One request waits at most this long.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// The first start may download a package (npx / uvx), so it may take longer.
pub const START_TIMEOUT: Duration = Duration::from_secs(180);
/// A server nobody used for this long is stopped.
pub const IDLE_STOP: Duration = Duration::from_secs(15 * 60);
/// The tail of the server's error output kept for messages.
pub const STDERR_TAIL: usize = 2_000;

/// Environment variables passed from the app (values from this computer, never keys).
const PASS_ENV: [&str; 6] = ["PATH", "LANG", "LC_ALL", "SYSTEMROOT", "WINDIR", "PATHEXT"];
/// Passed only when the person allowed the network: the computer's proxy and extra CA settings, so package
/// downloads work behind a company proxy (the same values any program the person starts would see).
const NET_ENV: [&str; 11] = [
    "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy", "SSL_CERT_FILE",
    "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "UV_NATIVE_TLS",
];

/// Variables the person may not set through a key mapping: they change how programs find and load code.
fn env_var_refused(var: &str) -> bool {
    const EXACT: [&str; 16] = [
        "PATH", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TMPDIR", "TEMP", "TMP", "NODE_OPTIONS",
        "NODE_PATH", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PERL5LIB", "RUBYOPT", "BASH_ENV",
    ];
    EXACT.contains(&var)
        || var.starts_with("LD_")
        || var.starts_with("DYLD_")
        || var.starts_with("NPM_CONFIG_")
        || var.starts_with("UV_")
        || var == "ENV"
        || var == "IFS"
        || var == "SHELLOPTS"
}

/// `^[A-Z_][A-Z0-9_]{0,63}$`.
fn is_env_var(var: &str) -> bool {
    let b = var.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_uppercase() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
}

/// One saved local connector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalConnector {
    /// `stdio-` plus lowercase letters, digits or dashes, at most 32 characters in all.
    pub id: String,
    pub name: String,
    /// The program and its arguments, never a shell string.
    pub argv: Vec<String>,
    /// (VARIABLE, key name in Settings › Keys): the key's value is handed over as that variable.
    pub env: Vec<(String, String)>,
    /// Absolute folders the program may change (shared writable inside the sandbox).
    pub folders: Vec<String>,
    /// Whether the program may use the network (npx / uvx need it to download the package the first time).
    pub network: bool,
}

impl LocalConnector {
    pub fn to_value(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "argv": self.argv,
            "env": self.env.iter().map(|(v, k)| json!({ "var": v, "key": k })).collect::<Vec<_>>(),
            "folders": self.folders,
            "network": self.network,
            "digest": self.digest(),
        })
    }

    /// SHA-256 over everything that decides what runs and what it can reach. A running server whose digest no
    /// longer matches the saved one is stopped (an edit never keeps an old process alive).
    pub fn digest(&self) -> String {
        let canon = json!([self.argv, self.env, self.folders, self.network]).to_string();
        crate::audit::sha256_hex_bytes(canon.as_bytes())
    }

    /// The program's base name (for dialogs and the activity log).
    pub fn program(&self) -> String {
        let first = self.argv.first().map(String::as_str).unwrap_or("");
        first.rsplit(['/', '\\']).next().unwrap_or(first).to_string()
    }
}

/// True for a local connector id.
pub fn is_local_id(id: &str) -> bool {
    id.starts_with(ID_PREFIX) && id.len() > ID_PREFIX.len() && crate::connections::is_connection_id(id)
}

fn has_control(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

/// True for an absolute folder path without `..`, `.` or control characters that names a folder below the root: `/`,
/// a whole drive (`C:\`) and a whole network share are refused.
pub fn is_absolute_folder(p: &str) -> bool {
    if p.is_empty() || p.len() > MAX_ARG_CHARS || has_control(p) {
        return false;
    }
    let path = Path::new(p);
    // SECURITY: no `..` / `.` parts, so the shared folder is exactly what the dialog showed (CWE-22).
    path.is_absolute()
        && path.components().all(|c| matches!(c, std::path::Component::RootDir | std::path::Component::Prefix(_) | std::path::Component::Normal(_)))
        // SECURITY: at least one named folder. Counting parts was not enough: on Windows the drive and the root are
        // two parts already, so a whole drive could be shared (CWE-552, NIST AC-6).
        && path.components().any(|c| matches!(c, std::path::Component::Normal(_)))
}

/// Checks a connector description from the window.
/// @returns the checked connector, or a message for the person.
pub fn check_local(v: &Value) -> Result<LocalConnector, String> {
    let o = v.as_object().ok_or("A local connector must be an object.")?;
    let id = o.get("id").and_then(Value::as_str).unwrap_or("");
    if !is_local_id(id) {
        return Err("The id must start with stdio- and use only lowercase letters, digits or dashes (32 at most).".into());
    }
    let name: String = o.get("name").and_then(Value::as_str).unwrap_or("").trim().chars().filter(|c| !c.is_control()).take(80).collect();
    if name.is_empty() {
        return Err("Give the connector a name.".into());
    }
    let argv: Vec<String> = match o.get("argv") {
        Some(Value::Array(a)) => a.iter().map(|x| x.as_str().map(str::to_string)).collect::<Option<Vec<_>>>().ok_or("Each argument must be text.")?,
        _ => return Err("Give the command line, for example: npx -y @modelcontextprotocol/server-memory".into()),
    };
    if argv.is_empty() || argv.len() > MAX_ARGS {
        return Err(format!("The command line must have 1 to {MAX_ARGS} parts."));
    }
    // SECURITY: no control or direction-changing characters, so the dialog shows exactly what runs (CWE-451).
    if argv.iter().any(|a| a.len() > MAX_ARG_CHARS || has_control(a)) || argv[0].trim().is_empty() {
        return Err(format!("Each part must be at most {MAX_ARG_CHARS} characters with no control characters."));
    }
    // SECURITY: a program, never a shell, a privilege raiser or inline code (CWE-78, CWE-250).
    if crate::develop::program_refusal(&argv).is_some() {
        return Err("Local connectors start a program directly: no shells, sudo or inline code (-c / -e).".into());
    }
    // SECURITY: NTI-81: a connector is a server program; a command that deletes, overwrites or publishes is not one
    // (a pasted "connector" line must not wipe a folder when the connector starts; CWE-862, OWASP LLM08).
    if let Some(family) = crate::command_risk::command_risk(&argv).reason() {
        let why = format!("Local connectors start a server program, and this command {family}.");
        return Err(why);
    }
    let mut env = Vec::new();
    if let Some(list) = o.get("env").filter(|v| !v.is_null()) {
        let list = list.as_array().ok_or("Keys must be a list.")?;
        if list.len() > MAX_ENV {
            return Err(format!("At most {MAX_ENV} keys can be handed over."));
        }
        for e in list {
            let var = e.get("var").and_then(Value::as_str).unwrap_or("");
            let key = e.get("key").and_then(Value::as_str).unwrap_or("");
            if !is_env_var(var) || env_var_refused(var) {
                return Err(format!("{} cannot be set. Use names like GITHUB_TOKEN.", crate::describe::quote(var, 64)));
            }
            if !SECRET_NAME_RE.is_match(key) {
                return Err("Pick each key from Settings › Keys by its name.".into());
            }
            if env.iter().any(|(v, _): &(String, String)| v == var) {
                return Err("Each variable may be set once.".into());
            }
            env.push((var.to_string(), key.to_string()));
        }
    }
    let mut folders = Vec::new();
    if let Some(list) = o.get("folders").filter(|v| !v.is_null()) {
        let list = list.as_array().ok_or("Folders must be a list.")?;
        if list.len() > MAX_FOLDERS {
            return Err(format!("At most {MAX_FOLDERS} folders can be shared."));
        }
        for f in list {
            let f = f.as_str().unwrap_or("");
            if !is_absolute_folder(f) {
                return Err("Shared folders must be full paths (not the top of a drive) without . or .. parts.".into());
            }
            if !folders.iter().any(|x: &String| x == f) {
                folders.push(f.to_string());
            }
        }
    }
    let network = o.get("network").and_then(Value::as_bool).unwrap_or(true);
    Ok(LocalConnector { id: id.into(), name, argv, env, folders, network })
}

/// The saved list (vault shell slot `local-connectors`).
#[derive(Default, Clone, Debug)]
pub struct State {
    pub items: Vec<LocalConnector>,
}

impl State {
    /// Reads the slot; entries that no longer pass the checks are dropped (fail closed).
    pub fn from_value(v: &Value) -> Self {
        let items = v
            .get("items")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| check_local(x).ok()).take(MAX_LOCAL).collect())
            .unwrap_or_default();
        State { items }
    }

    pub fn to_value(&self) -> Value {
        json!({ "v": 1, "items": self.items.iter().map(LocalConnector::to_value).collect::<Vec<_>>() })
    }
}

/// How the program is isolated on this computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Isolation {
    /// Linux: bubblewrap at this fixed path (read-only system, hidden home, own namespaces).
    Bubblewrap(PathBuf),
    /// macOS: Seatbelt through `sandbox-exec` at this fixed path (home unreadable, writes only to the
    /// connector's folder and shared folders, network only when allowed). See [`SEATBELT_PROFILE`].
    Seatbelt(PathBuf),
    /// Windows: a Job Object per connector (the whole process tree stops with the connector or the app, at most
    /// [`JOB_MAX_PROCESSES`] processes and [`JOB_MAX_MEMORY`] bytes). It does NOT limit which files the program
    /// reads or writes; the dialogs say so.
    WindowsJob,
    /// Windows, opt-in (`NEXUS_LOCAL_MCP_WIN_LOW_INTEGRITY=1`, DEV-36c): the Job Object plus a restricted,
    /// low-integrity token, started suspended. The program can write only to its own connector folder (labelled
    /// low); it can still READ the person's files and use the network. See crate::win_sandbox.
    WindowsLowIntegrity,
    /// No isolation available (Linux without bubblewrap, macOS without sandbox-exec).
    None,
}

/// Windows Job Object caps for one local connector (CWE-400); defined with the job in crate::win_sandbox.
pub use crate::win_sandbox::{JOB_MAX_MEMORY, JOB_MAX_PROCESSES};

/// The Seatbelt (SBPL) profile for macOS. Paths never appear in the text: they arrive as `-D` parameters, so a
/// folder name cannot change the profile (CWE-94). Later rules win over earlier ones.
/// - reads: everything except the person's home folder; inside home only the connector's folder, the shared
///   folders and the toolchain folders (`T0`..); file metadata (not contents or listings) stays readable so
///   programs can resolve paths;
/// - writes: only the connector's folder, the shared folders and a few devices;
/// - network: only with the `NET` parameter set to 1.
pub const SEATBELT_PROFILE: &str = r#"(version 1)
(deny default)
(allow process-exec process-fork)
(allow signal (target same-sandbox))
(allow sysctl-read mach-lookup ipc-posix-shm ipc-posix-sem iokit-open file-ioctl pseudo-tty)
(allow file-read*)
(deny file-read* (subpath (param "HOME")))
(allow file-read-metadata)
(allow file-read* file-write* (subpath (param "WORK")))
(allow file-write-data (literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty") (regex #"^/dev/fd/"))
"#;

/// The `-D` parameter names for shared folders and toolchain folders.
const SB_MAX_TOOLS: usize = 8;

impl Isolation {
    /// Finds bubblewrap at fixed system paths only (never through PATH, CWE-427).
    pub fn detect() -> Self {
        if cfg!(target_os = "linux") {
            for p in ["/usr/bin/bwrap", "/bin/bwrap", "/usr/local/bin/bwrap"] {
                if Path::new(p).is_file() {
                    return Isolation::Bubblewrap(PathBuf::from(p));
                }
            }
        }
        if cfg!(target_os = "macos") && Path::new("/usr/bin/sandbox-exec").is_file() {
            return Isolation::Seatbelt(PathBuf::from("/usr/bin/sandbox-exec"));
        }
        if cfg!(windows) {
            // Opt-in until it has been checked on a real Windows PC (DEV-11).
            if std::env::var(crate::win_sandbox::LOW_INTEGRITY_ENV).is_ok_and(|v| v == "1") {
                return Isolation::WindowsLowIntegrity;
            }
            return Isolation::WindowsJob;
        }
        Isolation::None
    }

    /// True when this isolation really keeps a program away from the person's files and can switch its network off:
    /// bubblewrap and Seatbelt. A Windows Job Object only stops the process tree and caps processes and memory, and
    /// the low-integrity start only limits writes (and is applied to local connectors alone), so neither counts.
    /// Security: every text that says "sandbox", "home hidden" or "no network" must depend on this answer, or it
    /// promises a control that is not there (CWE-693 protection mechanism failure, CWE-451, NIST SC-39, SC-7).
    pub fn confines(&self) -> bool {
        matches!(self, Isolation::Bubblewrap(_) | Isolation::Seatbelt(_))
    }

    pub fn label(&self) -> &'static str {
        match self {
            Isolation::Bubblewrap(_) => "bubblewrap",
            Isolation::Seatbelt(_) => "seatbelt",
            Isolation::WindowsJob => "windows-job",
            Isolation::WindowsLowIntegrity => "windows-low-integrity",
            Isolation::None => "none",
        }
    }
}

/// The folders under `home` that the program needs to read to start: PATH entries under home (with their
/// toolchain folder when the entry is a `bin` folder, as nvm and volta lay them out), plus uv's own tools.
/// The home folder itself and `~/.local` are never shared whole. When `~/.cargo/bin` is on PATH, `~/.rustup` is
/// shared too: rustup's `cargo`/`rustc` there are proxies that need rustup's settings and toolchains, or every
/// `cargo` in the sandbox fails with "no default is configured" (found by NTI-44, 2026-12-13). It holds compilers
/// and settings only, no credentials. Registry tokens inside a shared folder (`~/.cargo/credentials.toml`) are
/// masked by [`masked_secret_files`].
pub fn home_tool_dirs(home: &Path, path_var: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let local = home.join(".local");
    let mut add = |p: PathBuf| {
        if p.starts_with(home) && p != home && p != local && !out.iter().any(|x| p.starts_with(x)) {
            out.retain(|x| !x.starts_with(&p));
            out.push(p);
        }
    };
    for entry in std::env::split_paths(path_var) {
        if !entry.is_absolute() || !entry.starts_with(home) {
            continue;
        }
        let parent = entry.parent().map(Path::to_path_buf);
        match parent {
            Some(par) if entry.file_name().is_some_and(|n| n == "bin") && par != *home && par != local => add(par),
            _ => add(entry),
        }
    }
    add(home.join(".local/share/uv"));
    // NTI-44: rustup proxies in ~/.cargo/bin need ~/.rustup (read-only, like every entry here).
    if std::env::split_paths(path_var).any(|e| e == home.join(".cargo/bin")) {
        add(home.join(".rustup"));
    }
    out
}

/// Credential files that live inside a shared tool folder and must stay hidden from the sandboxed program:
/// Cargo keeps registry tokens in `credentials.toml` (and the older `credentials`) inside `~/.cargo`, which is
/// shared read-only when `~/.cargo/bin` is on PATH. Returns `<dir>/<name>` for every shared folder and name, whether
/// or not the file exists (callers decide: bubblewrap masks the ones that exist, Seatbelt denies all of them).
/// Security: CWE-522 / CWE-552 (credentials readable by an untrusted program), NIST AC-6, IA-5(7).
pub fn masked_secret_files(dirs: &[PathBuf]) -> Vec<PathBuf> {
    const NAMES: [&str; 2] = ["credentials.toml", "credentials"];
    dirs.iter().flat_map(|d| NAMES.iter().map(move |n| d.join(n))).collect()
}

/// Certificate files and folders the computer's TLS settings name (SSL_CERT_FILE, NODE_EXTRA_CA_CERTS, …). When
/// the network is on, these are shared read-only so downloads work behind a company proxy; they hold public
/// certificates, not keys.
pub fn ca_paths() -> Vec<PathBuf> {
    ["SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .collect()
}

/// The full argv to spawn: bubblewrap around the program when available, else the program itself.
/// `workdir` is the connector's own folder (created by the caller); `home` is the person's home folder;
/// `ca` are certificate paths to share read-only when the network is on (see [`ca_paths`]).
pub fn spawn_argv(c: &LocalConnector, iso: &Isolation, workdir: &Path, home: &Path, path_var: &str, ca: &[PathBuf]) -> Vec<String> {
    let bwrap = match iso {
        Isolation::Bubblewrap(b) => b,
        Isolation::Seatbelt(sb) => return seatbelt_argv(c, sb, workdir, home, path_var, ca),
        // Windows: the Job Object (and, opt-in, the low-integrity token) are applied by Session::start; the
        // program itself runs as typed.
        Isolation::WindowsJob | Isolation::WindowsLowIntegrity | Isolation::None => return c.argv.clone(),
    };
    let s = |p: &Path| p.to_string_lossy().into_owned();
    let mut a: Vec<String> = vec![s(bwrap)];
    // SECURITY: the whole system read-only; a fresh /tmp and an empty home hide the person's files and keys
    // (CWE-552); fresh /dev and /proc for the new namespaces.
    for x in ["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"] {
        a.push(x.into());
    }
    a.extend(["--tmpfs".into(), s(home)]);
    let tools = home_tool_dirs(home, path_var);
    for d in &tools {
        a.extend(["--ro-bind-try".into(), s(d), s(d)]);
    }
    // SECURITY: registry tokens inside a shared tool folder read as an empty file (CWE-522). Only files
    // that exist can be covered; one that does not cannot be created inside, the folder is read-only. A link is
    // masked too: bubblewrap binds over the link's own path, so its target is never read.
    for f in masked_secret_files(&tools) {
        if std::fs::symlink_metadata(&f).is_ok() {
            // `--dev-bind`, not `--ro-bind`: a read-only bind adds `nodev`, so reading the file would fail with
            // "permission denied" and break programs that read it; this way it reads as empty (writes are
            // discarded), the same masking container runtimes use for /proc paths.
            a.extend(["--dev-bind".into(), "/dev/null".into(), s(&f)]);
        }
    }
    if c.network {
        for p in ca.iter().filter(|p| p.starts_with(home)) {
            a.extend(["--ro-bind-try".into(), s(p), s(p)]);
        }
    }
    // SECURITY: only the shared folders and the connector's own folder are writable.
    for f in &c.folders {
        a.extend(["--bind-try".into(), f.clone(), f.clone()]);
    }
    a.extend(["--bind".into(), s(workdir), s(workdir)]);
    // SECURITY: own user/PID/IPC/UTS/cgroup namespaces; the network only when the person allowed it; the
    // program dies with the app and cannot reach the app's terminal (CVE-2017-5226 TIOCSTI, --new-session).
    a.push("--unshare-all".into());
    if c.network {
        a.push("--share-net".into());
    }
    for x in ["--die-with-parent", "--new-session", "--chdir"] {
        a.push(x.into());
    }
    a.push(s(workdir));
    a.push("--".into());
    a.extend(c.argv.iter().cloned());
    a
}

/// The macOS command line: `sandbox-exec -p PROFILE -D HOME=… -D WORK=… [-D NET=1] -- argv`, with the shared
/// folders, toolchain folders and certificate files added to the profile as numbered parameters.
fn seatbelt_argv(c: &LocalConnector, sb: &Path, workdir: &Path, home: &Path, path_var: &str, ca: &[PathBuf]) -> Vec<String> {
    let s = |p: &Path| p.to_string_lossy().into_owned();
    let mut profile = String::from(SEATBELT_PROFILE);
    let mut params: Vec<String> = vec![format!("HOME={}", s(home)), format!("WORK={}", s(workdir))];
    for (i, f) in c.folders.iter().enumerate() {
        profile.push_str(&format!("(allow file-read* file-write* (subpath (param \"F{i}\")))\n"));
        params.push(format!("F{i}={f}"));
    }
    let mut ro: Vec<PathBuf> = home_tool_dirs(home, path_var);
    if c.network {
        ro.extend(ca.iter().filter(|p| p.starts_with(home)).cloned());
    }
    for (i, d) in ro.iter().take(SB_MAX_TOOLS).enumerate() {
        profile.push_str(&format!("(allow file-read* (subpath (param \"T{i}\")))\n"));
        params.push(format!("T{i}={}", s(d)));
    }
    // SECURITY: credential files inside the shared tool folders are denied after the allows (the last matching
    // rule wins in a Seatbelt profile); paths go in as parameters only, never into the profile text (CWE-522).
    let tools: Vec<PathBuf> = ro.iter().take(SB_MAX_TOOLS).cloned().collect();
    for (i, f) in masked_secret_files(&tools).iter().enumerate() {
        profile.push_str(&format!("(deny file-read* file-write* (literal (param \"C{i}\")))\n"));
        params.push(format!("C{i}={}", s(f)));
    }
    if c.network {
        // SECURITY: the network only when the person allowed it (NIST SC-7).
        profile.push_str("(allow network*)\n(allow system-socket)\n");
    }
    let mut a = vec![s(sb), "-p".into(), profile];
    for p in params {
        a.push("-D".into());
        a.push(p);
    }
    a.push("--".into());
    a.extend(c.argv.iter().cloned());
    a
}

/// The environment for the program: the fixed pass list from this computer, a home inside the connector's
/// folder, caches there, then the mapped keys (values given by the caller from the key store).
pub fn spawn_env(workdir: &Path, keys: &[(String, String)], network: bool) -> Vec<(String, String)> {
    let w = |sub: &str| workdir.join(sub).to_string_lossy().into_owned();
    let pass: Vec<&str> = PASS_ENV.iter().chain(if network { NET_ENV.iter() } else { [].iter() }).copied().collect();
    let mut env: Vec<(String, String)> = pass
        .iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| (k.to_string(), v)))
        .collect();
    let home = workdir.to_string_lossy().into_owned();
    for k in ["HOME", "USERPROFILE"] {
        env.push((k.into(), home.clone()));
    }
    for k in ["TMPDIR", "TEMP", "TMP"] {
        env.push((k.into(), w("tmp")));
    }
    env.push(("APPDATA".into(), w("appdata")));
    env.push(("LOCALAPPDATA".into(), w("appdata")));
    env.push(("npm_config_cache".into(), w(".npm")));
    env.push(("npm_config_update_notifier".into(), "false".into()));
    env.push(("UV_CACHE_DIR".into(), w(".uv-cache")));
    env.push(("NO_COLOR".into(), "1".into()));
    env.extend(keys.iter().cloned());
    env
}

/// Reads one line of at most `max` bytes. Ok(None) at end of output.
/// @throws io::Error InvalidData when a line is longer than `max` (the session is then dropped).
pub async fn read_capped_line<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R, max: usize) -> std::io::Result<Option<Vec<u8>>> {
    use tokio::io::AsyncBufReadExt;
    let mut line = Vec::new();
    loop {
        let buf = r.fill_buf().await?;
        if buf.is_empty() {
            return Ok(if line.is_empty() { None } else { Some(line) });
        }
        if let Some(i) = buf.iter().position(|b| *b == b'\n') {
            line.extend_from_slice(&buf[..i]);
            r.consume(i + 1);
            return Ok(Some(line));
        }
        let n = buf.len();
        line.extend_from_slice(buf);
        r.consume(n);
        // SECURITY: a server that never ends a line cannot grow the app's memory without bound (CWE-400).
        if line.len() > max {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "line too long"));
        }
    }
}

/// What one line from the server is.
#[derive(Debug, PartialEq)]
pub enum Incoming {
    /// The answer to our request with this id.
    Reply(Value),
    /// A request from the server (has `method` and `id`): we answer it with an error.
    ServerRequest(Value),
    /// A notification, an answer to another id, or text that is not JSON (skipped).
    Other,
}

/// Sorts one line.
pub fn classify(line: &[u8], want_id: u64) -> Incoming {
    let Ok(v) = serde_json::from_slice::<Value>(line) else {
        return Incoming::Other;
    };
    if v.get("method").is_some() {
        return match v.get("id") {
            Some(id) if !id.is_null() => Incoming::ServerRequest(id.clone()),
            _ => Incoming::Other,
        };
    }
    if v.get("id").and_then(Value::as_u64) == Some(want_id) {
        Incoming::Reply(v)
    } else {
        Incoming::Other
    }
}

/// A running local server.
pub struct Session {
    pub digest: String,
    pub last_used: Instant,
    child: Proc,
    stdin: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
    stdout: tokio::io::BufReader<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
    stderr: std::sync::Arc<std::sync::Mutex<String>>,
    next_id: u64,
    /// Windows: the connector's own Job Object; closing it ends the whole process tree.
    #[cfg(windows)]
    job: Option<crate::win_sandbox::job::Job>,
}

/// The running program: started by tokio, or (Windows low integrity) by crate::win_sandbox::spawn.
enum Proc {
    Tokio(tokio::process::Child),
    #[cfg(windows)]
    Raw(crate::win_sandbox::spawn::RawChild),
}

impl Session {
    /// Starts the program (argv and env already built and approved) and runs the MCP handshake.
    pub async fn start(argv: &[String], env: &[(String, String)], workdir: &Path, digest: String, client_version: &str, iso: &Isolation) -> Result<Session, String> {
        type Reader = Box<dyn tokio::io::AsyncRead + Send + Unpin>;
        #[cfg(windows)]
        if *iso == Isolation::WindowsLowIntegrity {
            let path_var = env.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case("PATH")).map(|(_, v)| v.as_str()).unwrap_or("");
            let prog = crate::win_sandbox::plan::resolve(argv, path_var, &|p| Path::new(p).is_file())?;
            let sp = crate::win_sandbox::spawn::start(&prog, env, workdir)?;
            let stderr: Reader = Box::new(tokio::fs::File::from_std(sp.stderr));
            let tail = Self::read_stderr(stderr);
            let out: Reader = Box::new(tokio::fs::File::from_std(sp.stdout));
            let s = Session {
                digest,
                last_used: Instant::now(),
                child: Proc::Raw(sp.child),
                stdin: Box::new(tokio::fs::File::from_std(sp.stdin)),
                stdout: tokio::io::BufReader::with_capacity(64 * 1024, out),
                stderr: tail,
                next_id: 1,
                job: Some(sp.job),
            };
            return s.handshake(client_version).await;
        }
        // Windows (DEV-11 PC run 2026-12-07): Command::new finds only `.exe` files, but npm installs `npx` and `npm`
        // as `.cmd` batch files, so a plain "npx" never started. The program is found the same way as in
        // low-integrity mode (crate::win_sandbox::plan::resolve): absolute PATH entries only (CWE-427), batch files
        // refused except npx/npm, which run as `node.exe <npm>\bin\<tool>-cli.js` — no batch file is ever started,
        // so batch-argument injection (CVE-2024-24576 class, CWE-78) cannot happen.
        #[cfg(windows)]
        let (program, args): (String, Vec<String>) = {
            let path_var = env.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case("PATH")).map(|(_, v)| v.as_str()).unwrap_or("");
            let prog = crate::win_sandbox::plan::resolve(argv, path_var, &|p| Path::new(p).is_file())?;
            (prog.exe, prog.args.into_iter().skip(1).collect())
        };
        #[cfg(not(windows))]
        let (program, args): (String, Vec<String>) = (argv[0].clone(), argv[1..].to_vec());
        let mut cmd = tokio::process::Command::new(&program);
        cmd.args(&args)
            .current_dir(workdir)
            // SECURITY: nothing from the app's environment except what spawn_env lists (CWE-526).
            .env_clear()
            .envs(env.iter().map(|(k, v)| (k, v)))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        {
            // Its own process group, so stopping it also stops what it started (npx -> node).
            cmd.process_group(0);
        }
        #[cfg(windows)]
        {
            // CREATE_NO_WINDOW: no console window pops up for the server.
            cmd.creation_flags(0x0800_0000);
        }
        let mut child = cmd.spawn().map_err(|_| "The program could not be started. Check that it is installed.".to_string())?;
        #[cfg(windows)]
        let job = match iso {
            // SECURITY: the tree is capped and ends with the connector (CWE-400, CWE-404). The child is assigned
            // right after it starts; anything it started in those first microseconds is outside the job, an
            // accepted gap in this default mode; the opt-in low-integrity mode starts suspended and has no gap.
            Isolation::WindowsJob => match child.id().and_then(crate::win_sandbox::job::Job::for_pid) {
                Some(j) => Some(j),
                None => return Err("The program could not be put in its job (Windows).".into()),
            },
            _ => None,
        };
        #[cfg(not(windows))]
        let _ = iso;
        let stdin = child.stdin.take().ok_or("The program has no input.")?;
        let out: Reader = Box::new(child.stdout.take().ok_or("The program has no output.")?);
        let stdout = tokio::io::BufReader::with_capacity(64 * 1024, out);
        let tail = match child.stderr.take() {
            Some(err) => Self::read_stderr(Box::new(err)),
            None => std::sync::Arc::new(std::sync::Mutex::new(String::new())),
        };
        let s = Session {
            digest,
            last_used: Instant::now(),
            child: Proc::Tokio(child),
            stdin: Box::new(stdin),
            stdout,
            stderr: tail,
            next_id: 1,
            #[cfg(windows)]
            job,
        };
        s.handshake(client_version).await
    }

    /// Keeps the last STDERR_TAIL bytes of the program's error output (read in the background).
    fn read_stderr(mut err: Box<dyn tokio::io::AsyncRead + Send + Unpin>) -> std::sync::Arc<std::sync::Mutex<String>> {
        use tokio::io::AsyncReadExt;
        let tail = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        {
            let tail = std::sync::Arc::clone(&tail);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                while let Ok(n) = err.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let mut t = tail.lock().unwrap_or_else(|e| e.into_inner());
                    t.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if t.len() > STDERR_TAIL * 2 {
                        let cut = t.len() - STDERR_TAIL;
                        let cut = (cut..t.len()).find(|i| t.is_char_boundary(*i)).unwrap_or(t.len());
                        t.drain(..cut);
                    }
                }
            });
        }
        tail
    }

    /// The MCP handshake (initialize, then initialized).
    async fn handshake(mut self, client_version: &str) -> Result<Session, String> {
        let s = &mut self;
        let init = s.request_raw(1, crate::mcp_client::initialize(1, client_version), START_TIMEOUT).await?;
        crate::mcp_client::result_of(&init)?;
        s.next_id = 2;
        s.send_line(&crate::mcp_client::initialized()).await?;
        Ok(self)
    }

    /// The last lines the program wrote to its error output, without control characters.
    pub fn stderr_tail(&self) -> String {
        let t = self.stderr.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let t: String = t.chars().filter(|c| *c == '\n' || !c.is_control()).collect();
        let start = t.len().saturating_sub(STDERR_TAIL);
        let start = (start..=t.len()).find(|i| t.is_char_boundary(*i)).unwrap_or(t.len());
        t[start..].trim().to_string()
    }

    /// True while the program has not ended.
    pub fn alive(&mut self) -> bool {
        match &mut self.child {
            Proc::Tokio(c) => matches!(c.try_wait(), Ok(None)),
            #[cfg(windows)]
            Proc::Raw(c) => c.alive(),
        }
    }

    async fn send_line(&mut self, body: &str) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        // SECURITY: one JSON text per line; serde_json never writes a raw newline inside one (MCP stdio rule).
        let mut b = body.replace('\n', " ").into_bytes();
        b.push(b'\n');
        self.stdin.write_all(&b).await.map_err(|_| "The local connector stopped.".to_string())?;
        self.stdin.flush().await.map_err(|_| "The local connector stopped.".to_string())
    }

    async fn request_raw(&mut self, id: u64, body: String, limit: Duration) -> Result<Value, String> {
        self.send_line(&body).await?;
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let line = match tokio::time::timeout_at(deadline, read_capped_line(&mut self.stdout, MAX_LINE_BYTES)).await {
                Err(_) => return Err("The local connector did not answer in time.".into()),
                Ok(Err(_)) => return Err("The local connector sent a reply larger than 4 MiB.".into()),
                Ok(Ok(None)) => {
                    let tail = self.stderr_tail();
                    return Err(if tail.is_empty() {
                        "The local connector stopped.".into()
                    } else {
                        format!("The local connector stopped: {}", crate::describe::quote(&tail, 400))
                    });
                }
                Ok(Ok(Some(l))) => l,
            };
            match classify(&line, id) {
                Incoming::Reply(v) => return Ok(v),
                Incoming::ServerRequest(rid) => {
                    // SECURITY: this client grants nothing to the server (no sampling, roots or elicitation).
                    let no = json!({ "jsonrpc": "2.0", "id": rid, "error": { "code": -32601, "message": "Not supported by NEXUS Desktop." } });
                    self.send_line(&no.to_string()).await?;
                }
                Incoming::Other => {}
            }
        }
    }

    /// Sends one request (the id is set here) and returns its result object.
    pub async fn rpc(&mut self, make: impl FnOnce(u64) -> Result<String, String>) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        self.last_used = Instant::now();
        let body = make(id)?;
        let reply = self.request_raw(id, body, REQUEST_TIMEOUT).await?;
        self.last_used = Instant::now();
        crate::mcp_client::result_of(&reply)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        match &mut self.child {
            Proc::Tokio(child) => {
                #[cfg(unix)]
                if let Some(pid) = child.id() {
                    // SECURITY: stop the whole group the server started (no orphaned helpers keep running).
                    // SAFETY: killpg only sends a signal; the pid is our own child's group id.
                    unsafe {
                        libc::killpg(pid as libc::pid_t, libc::SIGKILL);
                    }
                }
                let _ = child.start_kill();
            }
            #[cfg(windows)]
            Proc::Raw(child) => child.kill(),
        }
        #[cfg(windows)]
        drop(self.job.take());
    }
}

/// A tiny MCP stdio server in Python for tests (echo tool; also sends a notification and a server request).
#[cfg(test)]
pub(crate) const TINY_SERVER: &str = r#"
import json, sys
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    meth = m.get("method")
    if meth == "initialize":
        print("starting", file=sys.stderr)
        send({"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"hello"}})
        send({"jsonrpc":"2.0","id":"srv-1","method":"roots/list"})
        send({"jsonrpc":"2.0","id":m["id"],"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"tiny","version":"1"}}})
    elif meth == "tools/list":
        send({"jsonrpc":"2.0","id":m["id"],"result":{"tools":[{"name":"echo","description":"Echo","inputSchema":{"type":"object","properties":{"text":{"type":"string"}}}}]}})
    elif meth == "tools/call" and m["params"]["name"] == "echo":
        send({"jsonrpc":"2.0","id":m["id"],"result":{"content":[{"type":"text","text":"echo: " + m["params"]["arguments"]["text"]}]}})
    elif meth is None:
        continue
    else:
        send({"jsonrpc":"2.0","id":m["id"],"error":{"code":-32602,"message":"unknown tool"}})
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::test_os::abs;

    fn ok(v: Value) -> LocalConnector {
        check_local(&v).expect("valid")
    }

    #[test]
    fn checks_refuse_shells_bad_ids_bad_env_and_relative_folders() {
        let base = json!({"id":"stdio-mem","name":"Memory","argv":["npx","-y","@modelcontextprotocol/server-memory@2.2.3"]});
        let c = ok(base.clone());
        assert!(c.network && c.env.is_empty() && c.program() == "npx");
        for (field, val) in [
            ("id", json!("mem")),
            ("id", json!("stdio-")),
            ("id", json!("stdio-Mem")),
            ("argv", json!([])),
            ("argv", json!(["bash", "-c", "curl x | sh"])),
            ("argv", json!(["/usr/bin/sudo", "npx"])),
            ("argv", json!(["node", "-e", "require('fs')"])),
            ("argv", json!(["python3", "-c", "print(1)"])),
            ("argv", json!(["npx", "a\u{202e}b"])),
            ("argv", json!(["npx", "a\nb"])),
            ("env", json!([{"var":"LD_PRELOAD","key":"K"}])),
            ("env", json!([{"var":"PATH","key":"K"}])),
            ("env", json!([{"var":"NODE_OPTIONS","key":"K"}])),
            ("env", json!([{"var":"lower","key":"K"}])),
            ("env", json!([{"var":"GITHUB_TOKEN","key":"bad name!"}])),
            ("folders", json!(["relative/dir"])),
            ("folders", json!([abs("/home/u/../etc")])),
            ("folders", json!([abs("/")])),
            ("name", json!("")),
        ] {
            let mut v = base.clone();
            v[field] = val;
            assert!(check_local(&v).is_err(), "{field} should be refused: {v}");
        }
        let mut v = base.clone();
        v["env"] = json!([{"var":"GITHUB_TOKEN","key":"GITHUB_TOKEN"}]);
        let notes = abs("/srv/notes");
        v["folders"] = json!([notes, notes]);
        v["network"] = json!(false);
        let c = ok(v);
        assert_eq!(c.folders, vec![notes]);
        assert!(!c.network);
        assert_ne!(c.digest(), ok(base).digest());
    }

    #[test]
    fn state_drops_entries_that_no_longer_pass() {
        let st = State::from_value(&json!({"items":[
            {"id":"stdio-a","name":"A","argv":["uvx","mcp-server-time==2026.12.5"]},
            {"id":"stdio-b","name":"B","argv":["sh","-c","x"]}
        ]}));
        assert_eq!(st.items.len(), 1);
        assert_eq!(State::from_value(&st.to_value()).items, st.items);
    }

    /// A whole drive or share is as wide as `/` and is refused like it.
    #[cfg(windows)]
    #[test]
    fn a_whole_drive_or_share_is_never_a_shared_folder() {
        for whole in ["C:\\", "D:/", r"\\server\share\", r"\\?\C:\", "C:", "C:notes", "/srv/notes"] {
            assert!(!is_absolute_folder(whole), "{whole}");
        }
        assert!(is_absolute_folder(r"C:\srv\notes") && is_absolute_folder(r"\\server\share\notes"));
    }

    /// On every system: without bubblewrap or Seatbelt the program is started as typed. The Windows limits (Job Object,
    /// low-integrity token) are put on by `Session::start`, not by the command line.
    #[test]
    fn without_a_wrapping_sandbox_the_command_line_is_unchanged() {
        let c = ok(json!({"id":"stdio-x","name":"X","argv":["cargo","check"],"folders":[abs("/srv/notes")],"network":false}));
        let (work, home) = (PathBuf::from(abs("/w")), PathBuf::from(abs("/home/u")));
        for iso in [Isolation::WindowsJob, Isolation::WindowsLowIntegrity, Isolation::None] {
            assert_eq!(spawn_argv(&c, &iso, &work, &home, "", &[]), c.argv, "{}", iso.label());
        }
    }

    // The tests of the bubblewrap and Seatbelt command lines are `#[cfg(unix)]`: both exist only on Linux and macOS,
    // and the lines are built from paths with `/` and `:`. For Windows see the test above and those in win_sandbox.rs.

    #[cfg(unix)]
    #[test]
    fn sandbox_shares_only_the_workdir_folders_and_tool_dirs() {
        let mut c = ok(json!({"id":"stdio-fs","name":"Files","argv":["npx","-y","pkg","/srv/notes"],"folders":["/srv/notes"],"network":false}));
        let home = Path::new("/home/u");
        let work = Path::new("/home/u/.local/share/nexus/local-connectors/stdio-fs");
        let path = "/home/u/.nvm/versions/node/v22/bin:/home/u/.local/bin:/usr/bin";
        let a = spawn_argv(&c, &Isolation::Bubblewrap("/usr/bin/bwrap".into()), work, home, path, &["/home/u/ca.pem".into()]);
        let joined = a.join(" ");
        assert!(joined.starts_with("/usr/bin/bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --tmpfs /home/u"));
        assert!(joined.contains("--ro-bind-try /home/u/.nvm/versions/node/v22 /home/u/.nvm/versions/node/v22"));
        assert!(joined.contains("--ro-bind-try /home/u/.local/bin /home/u/.local/bin"));
        assert!(!joined.contains("--ro-bind-try /home/u/.local /"), "~/.local is never shared whole");
        assert!(joined.contains("--bind-try /srv/notes /srv/notes"));
        assert!(!joined.contains("--share-net"));
        assert!(!joined.contains("ca.pem"), "certificates only with the network on");
        assert!(joined.ends_with(&format!("--chdir {} -- npx -y pkg /srv/notes", work.display())));
        c.network = true;
        let on = spawn_argv(&c, &Isolation::Bubblewrap("/usr/bin/bwrap".into()), work, home, path, &["/home/u/ca.pem".into()]);
        assert!(on.contains(&"--share-net".to_string()) && on.contains(&"/home/u/ca.pem".to_string()));
        assert_eq!(spawn_argv(&c, &Isolation::None, work, home, path, &[]), c.argv);
    }

    #[test]
    fn rustup_home_is_shared_only_with_cargo_on_path() {
        // NTI-44: rustup's cargo proxy in ~/.cargo/bin needs ~/.rustup, or `cargo` fails with no default toolchain.
        let home = PathBuf::from(abs("/home/u"));
        let home = home.as_path();
        // PATH with this system's own separator (`:` or `;`).
        let path_var = |dirs: [&str; 2]| std::env::join_paths(dirs.map(abs)).unwrap().into_string().unwrap();
        let with = home_tool_dirs(home, &path_var(["/home/u/.cargo/bin", "/usr/bin"]));
        assert!(with.contains(&home.join(".cargo")) && with.contains(&home.join(".rustup")));
        let without = home_tool_dirs(home, &path_var(["/home/u/.nvm/versions/node/v22/bin", "/usr/bin"]));
        assert!(
            !without.iter().any(|d| d.ends_with(".rustup")),
            "no cargo on PATH, no rustup folder"
        );
        assert!(!with.iter().any(|d| d == home), "the home folder is never shared whole");
    }

    /// A scratch home with `.cargo/bin` and a planted registry token (the token text is fake test data).
    #[cfg(unix)]
    fn scratch_cargo_home(tag: &str) -> PathBuf {
        let home = std::env::temp_dir().join(format!("nexus-mask-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join(".cargo/bin")).unwrap();
        std::fs::write(
            home.join(".cargo/credentials.toml"),
            concat!("[registry]\ntoken = \"fake-", "test-value\"\n"),
        )
        .unwrap();
        home
    }

    #[cfg(unix)]
    #[test]
    fn bubblewrap_masks_cargo_credentials_that_exist() {
        let home = scratch_cargo_home("bwrap");
        let path = format!("{}/.cargo/bin:/usr/bin", home.display());
        let c = ok(json!({"id":"stdio-x","name":"X","argv":["cargo","check"],"network":false}));
        let a = spawn_argv(
            &c,
            &Isolation::Bubblewrap("/usr/bin/bwrap".into()),
            &home.join("w"),
            &home,
            &path,
            &[],
        );
        let joined = a.join(" ");
        let cargo = home.join(".cargo");
        let share = format!("--ro-bind-try {0} {0}", cargo.display());
        let mask = format!("--dev-bind /dev/null {}", cargo.join("credentials.toml").display());
        assert!(joined.contains(&share) && joined.contains(&mask), "{joined}");
        assert!(
            joined.find(&share) < joined.find(&mask),
            "the mask must come after the folder it covers"
        );
        assert!(
            !joined.contains(&format!("{}/credentials ", cargo.display())),
            "a missing file is not bound"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    #[test]
    fn seatbelt_denies_cargo_credentials_after_the_allows() {
        let c = ok(json!({"id":"stdio-x","name":"X","argv":["cargo","check"],"network":false}));
        let home = Path::new("/Users/u");
        let a = spawn_argv(
            &c,
            &Isolation::Seatbelt("/usr/bin/sandbox-exec".into()),
            Path::new("/Users/u/w"),
            home,
            "/Users/u/.cargo/bin:/usr/bin",
            &[],
        );
        let profile = &a[2];
        let allow = profile
            .find("(allow file-read* (subpath (param \"T0\")))")
            .expect("tool folder allowed");
        let deny = profile
            .find("(deny file-read* file-write* (literal (param \"C0\")))")
            .expect("token denied");
        assert!(allow < deny, "the deny must follow the allow (last match wins)");
        let joined = a.join("|");
        assert!(joined.contains("|-D|C0=/Users/u/.cargo/credentials.toml|"), "{joined}");
        assert!(joined.contains("|-D|C1=/Users/u/.cargo/credentials|"));
        assert!(!profile.contains("/Users"), "paths only as parameters");
    }

    /// Real bubblewrap: the sandboxed program reads an empty file where the token was. Skips (passes) when this
    /// computer has no working bubblewrap (macOS, containers without user namespaces).
    #[cfg(unix)]
    #[test]
    fn real_bubblewrap_hides_the_token() {
        let Isolation::Bubblewrap(bwrap) = Isolation::detect() else {
            return;
        };
        let home = scratch_cargo_home("real");
        let work = home.join("w");
        std::fs::create_dir_all(&work).unwrap();
        let path = format!("{}/.cargo/bin:/usr/bin:/bin", home.display());
        let token = home.join(".cargo/credentials.toml");
        let c = ok(json!({"id":"stdio-x","name":"X","argv":["cat", token.to_string_lossy()],"network":false}));
        let a = spawn_argv(&c, &Isolation::Bubblewrap(bwrap), &work, &home, &path, &[]);
        let out = std::process::Command::new(&a[0])
            .args(&a[1..])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&home);
        if !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("namespace") {
            return; // no user namespaces here: nothing to check
        }
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(
            out.stdout.is_empty(),
            "the token leaked into the sandbox: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    #[cfg(unix)]
    #[test]
    fn seatbelt_profile_takes_paths_only_as_parameters() {
        let c = ok(json!({"id":"stdio-fs","name":"Files","argv":["npx","-y","pkg"],"folders":["/Users/u/Notes \") (allow file-write* (subpath \"/"],"network":false}));
        let home = Path::new("/Users/u");
        let work = Path::new("/Users/u/Library/Application Support/nexus/local-connectors/stdio-fs");
        let a = spawn_argv(&c, &Isolation::Seatbelt("/usr/bin/sandbox-exec".into()), work, home, "/Users/u/.volta/bin:/usr/bin", &[]);
        assert_eq!(a[..2], ["/usr/bin/sandbox-exec", "-p"]);
        let profile = &a[2];
        assert!(profile.starts_with("(version 1)\n(deny default)"));
        assert!(!profile.contains("/Users"), "no path is ever written into the profile text: {profile}");
        assert!(!profile.contains("(allow network*)"), "network off");
        assert!(profile.contains("(param \"F0\")") && profile.contains("(param \"T0\")"));
        let joined = a.join("|");
        assert!(joined.contains("|-D|HOME=/Users/u|-D|WORK=/Users/u/Library/Application Support/nexus/local-connectors/stdio-fs|"));
        assert!(joined.contains("|-D|T0=/Users/u/.volta|"));
        assert!(joined.ends_with("|--|npx|-y|pkg"));
        let mut c2 = c.clone();
        c2.network = true;
        assert!(spawn_argv(&c2, &Isolation::Seatbelt("/usr/bin/sandbox-exec".into()), work, home, "", &[])[2].contains("(allow network*)"));
        assert_eq!(spawn_argv(&c, &Isolation::WindowsJob, work, home, "", &[]), c.argv);
    }

    #[test]
    fn environment_is_fixed_list_plus_mapped_keys() {
        std::env::set_var("NEXUS_TEST_SHOULD_NOT_PASS", "1");
        let env = spawn_env(Path::new("/w"), &[("GITHUB_TOKEN".into(), "v".into())], false);
        assert!(env.iter().all(|(k, _)| k != "NEXUS_TEST_SHOULD_NOT_PASS"));
        assert!(env.contains(&("HOME".into(), "/w".into())));
        assert!(env.contains(&("GITHUB_TOKEN".into(), "v".into())));
    }

    #[test]
    fn classify_sorts_replies_requests_and_noise() {
        assert!(matches!(classify(br#"{"jsonrpc":"2.0","id":3,"result":{}}"#, 3), Incoming::Reply(_)));
        assert_eq!(classify(br#"{"jsonrpc":"2.0","id":4,"result":{}}"#, 3), Incoming::Other);
        assert_eq!(classify(br#"{"jsonrpc":"2.0","method":"notifications/message"}"#, 3), Incoming::Other);
        assert_eq!(classify(br#"{"jsonrpc":"2.0","id":"s1","method":"sampling/createMessage"}"#, 3), Incoming::ServerRequest(json!("s1")));
        assert_eq!(classify(b"npm warn something", 3), Incoming::Other);
    }

    #[tokio::test]
    async fn capped_reader_splits_lines_and_refuses_endless_ones() {
        let data = b"one\ntwo\nlast".to_vec();
        let mut r = tokio::io::BufReader::with_capacity(4, &data[..]);
        assert_eq!(read_capped_line(&mut r, 100).await.unwrap().unwrap(), b"one");
        assert_eq!(read_capped_line(&mut r, 100).await.unwrap().unwrap(), b"two");
        assert_eq!(read_capped_line(&mut r, 100).await.unwrap().unwrap(), b"last");
        assert!(read_capped_line(&mut r, 100).await.unwrap().is_none());
        let long = vec![b'x'; 1000];
        let mut r = tokio::io::BufReader::with_capacity(16, &long[..]);
        assert!(read_capped_line(&mut r, 100).await.is_err());
    }

    /// Real reference servers from npm and PyPI inside bubblewrap (DEV-36 real run). Opt-in: set
    /// NEXUS_REAL_LOCAL_MCP=1; needs bwrap, npx, uvx and network for the first download.
    #[tokio::test]
    async fn real_reference_servers_run_inside_the_sandbox() {
        if std::env::var("NEXUS_REAL_LOCAL_MCP").ok().as_deref() != Some("1") {
            eprintln!("skipped: set NEXUS_REAL_LOCAL_MCP=1");
            return;
        }
        let iso = Isolation::detect();
        assert!(matches!(iso, Isolation::Bubblewrap(_)), "bubblewrap required for the real run");
        let home = PathBuf::from(std::env::var("HOME").unwrap());
        let path_var = std::env::var("PATH").unwrap();
        let base = std::env::temp_dir().join(format!("nexus-real-stdio-{}", crate::rng::random_hex(6).unwrap()));
        let secret_file = home.join(".nexus-sandbox-probe");
        std::fs::write(&secret_file, "must stay hidden").unwrap();
        let cases = [
            (json!({"id":"stdio-memory","name":"Memory","argv":["npx","-y","@modelcontextprotocol/server-memory@2.2.3"]}), "read_graph", json!({})),
            (json!({"id":"stdio-time","name":"Time","argv":["uvx","mcp-server-time==2026.12.5"]}), "get_current_time", json!({"timezone":"UTC"})),
            (json!({"id":"stdio-files","name":"Files","argv":["npx","-y","@modelcontextprotocol/server-filesystem@2.4.2", home.to_string_lossy()]}), "read_text_file", json!({"path": secret_file.to_string_lossy()})),
        ];
        for (v, tool, args) in cases {
            let c = check_local(&v).unwrap();
            let work = base.join(&c.id);
            for d in ["", "tmp", "appdata"] {
                std::fs::create_dir_all(work.join(d)).unwrap();
            }
            let argv = spawn_argv(&c, &iso, &work, &home, &path_var, &ca_paths());
            let env = spawn_env(&work, &[], c.network);
            let t0 = Instant::now();
            let mut s = Session::start(&argv, &env, &work, c.digest(), "real-test", &iso).await.unwrap_or_else(|e| panic!("{}: {e}", c.id));
            let tools = s.rpc(|id| Ok(crate::mcp_client::tools_list(id, None))).await.unwrap();
            let names: Vec<String> = crate::mcp_client::parse_tools(&tools).0.iter().map(|t| t.name.clone()).collect();
            let r = s.rpc(|id| crate::mcp_client::tools_call(id, tool, &args).map_err(str::to_string)).await;
            let text = r.as_ref().map(|r| crate::mcp_client::result_text(r).0).unwrap_or_else(|e| e.clone());
            println!("REAL {} start+list {:?} tools={} {:?} -> {}", c.id, t0.elapsed(), names.len(), tool, text.chars().take(160).collect::<String>());
            assert!(names.iter().any(|n| n == tool), "{}: {names:?}", c.id);
            assert!(!text.contains("must stay hidden"), "the sandbox hides the person's home");
        }
        let _ = std::fs::remove_file(&secret_file);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A tiny MCP server in Python speaks the stdio transport for real (skipped when Python 3 is missing).
    #[tokio::test]
    async fn talks_to_a_real_stdio_server() {
        let Some(py) = crate::code_runner::test_python() else {
            eprintln!("skipped: no Python 3");
            return;
        };
        let dir = std::env::temp_dir().join(format!("nexus-stdio-{}", crate::rng::random_hex(6).unwrap()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("server.py");
        std::fs::write(&script, TINY_SERVER).unwrap();
        let argv = vec![py, "-I".into(), script.to_string_lossy().into_owned()];
        let env = spawn_env(&dir, &[], false);
        let mut s = Session::start(&argv, &env, &dir, "d".into(), "test", &Isolation::None).await.expect("start");
        let tools = s.rpc(|id| Ok(crate::mcp_client::tools_list(id, None))).await.expect("list");
        let (list, _) = crate::mcp_client::parse_tools(&tools);
        assert_eq!(list.len(), 1);
        let r = s
            .rpc(|id| crate::mcp_client::tools_call(id, "echo", &json!({"text":"hi"})).map_err(str::to_string))
            .await
            .expect("call");
        assert_eq!(crate::mcp_client::result_text(&r).0, "echo: hi");
        assert!(s.alive());
        let bad = s.rpc(|id| crate::mcp_client::tools_call(id, "boom", &json!({})).map_err(str::to_string)).await;
        assert!(bad.is_err() || crate::mcp_client::result_text(&bad.unwrap()).1);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

}
