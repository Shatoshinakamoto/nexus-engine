//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-airlock/src/execution_boundary.rs
// Status: library with tests. No NEXUS program uses it yet; the programs that run commands have their own
//         sandbox code (for the desktop: claude-rust/core/src/cli_worker.rs and code_runner.rs).
// Purpose: Backend-neutral execution boundary validator and Bubblewrap argv builder
//          (SBX-05, CCR-6).
// Security: Deny-by-default network, filesystem write confinement to workspace_root,
//           path traversal / NUL-byte rejection (CWE-22), and privilege-escape rejection.
// Security references: NIST SP 800-53 AC-3 / SC-7, OWASP ASVS V4, CWE-22, CWE-78.
// =============================================================================

use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundaryBackend {
    Bubblewrap,
    Podman,
    DockerCompose,
    QemuMicroVM,
    WindowsJobObject,
    Container,
}

#[derive(Debug, Clone)]
pub struct BoundaryPolicy {
    pub workspace_root: PathBuf,
    pub allowed_read_roots: Vec<PathBuf>,
    pub allow_network: bool,
    pub allow_shell: bool,
    pub cpu_budget_pct: u8,
    pub memory_mb: u64,
    pub backend: BoundaryBackend,
}

impl BoundaryPolicy {
    pub fn strict(workspace_root: PathBuf, backend: BoundaryBackend) -> Self {
        Self {
            workspace_root,
            allowed_read_roots: Vec::new(),
            allow_network: false,
            allow_shell: false,
            cpu_budget_pct: 50,
            memory_mb: 1024,
            backend,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BoundaryExecRequest {
    pub program: String,
    pub args: Vec<String>,
    pub read_paths: Vec<PathBuf>,
    pub write_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundaryError {
    InvalidPolicy(String),
    FilesystemEscape(String),
    NetworkDenied(String),
    PrivilegeEscape(String),
}

impl std::fmt::Display for BoundaryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPolicy(m) => write!(f, "invalid boundary policy: {m}"),
            Self::FilesystemEscape(m) => write!(f, "filesystem boundary violation: {m}"),
            Self::NetworkDenied(m) => write!(f, "network boundary violation: {m}"),
            Self::PrivilegeEscape(m) => write!(f, "privilege boundary violation: {m}"),
        }
    }
}

impl std::error::Error for BoundaryError {}

fn has_traversal_or_nul(p: &Path) -> bool {
    let s = p.to_string_lossy();
    if s.contains('\0') {
        return true;
    }
    p.components().any(|c| matches!(c, Component::ParentDir))
}

fn resolve_under(root: &Path, candidate: &Path) -> Result<PathBuf, BoundaryError> {
    if has_traversal_or_nul(candidate) {
        return Err(BoundaryError::FilesystemEscape(format!(
            "path traversal or NUL byte refused: {}",
            candidate.display()
        )));
    }
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        root.join(candidate)
    };
    if !joined.starts_with(root) {
        return Err(BoundaryError::FilesystemEscape(format!(
            "path {} escapes root {}",
            joined.display(),
            root.display()
        )));
    }
    Ok(joined)
}

/// Validates an execution request against the strict execution boundary (SBX-05).
pub fn validate_exec_request(
    policy: &BoundaryPolicy,
    req: &BoundaryExecRequest,
) -> Result<(), BoundaryError> {
    if policy.memory_mb == 0 || policy.cpu_budget_pct == 0 || policy.cpu_budget_pct > 100 {
        return Err(BoundaryError::InvalidPolicy(
            "cpu_budget_pct must be 1..=100 and memory_mb > 0".into(),
        ));
    }
    let prog = req.program.trim();
    if prog.is_empty() || prog.contains('\0') {
        return Err(BoundaryError::PrivilegeEscape(
            "empty or invalid program".into(),
        ));
    }
    let prog_lower = prog.to_ascii_lowercase();
    if !policy.allow_shell
        && matches!(
            prog_lower.as_str(),
            "sh" | "bash" | "zsh" | "cmd" | "cmd.exe" | "powershell" | "pwsh"
        )
    {
        return Err(BoundaryError::PrivilegeEscape(format!(
            "shell invocation {prog} refused by default"
        )));
    }

    for arg in &req.args {
        if arg.contains('\0') {
            return Err(BoundaryError::PrivilegeEscape(
                "NUL byte in argument".into(),
            ));
        }
        let lower = arg.to_ascii_lowercase();
        if lower.contains("--privileged")
            || lower.contains("--cap-add")
            || lower.contains("--pid=host")
            || lower.contains("--uts=host")
        {
            return Err(BoundaryError::PrivilegeEscape(format!(
                "privilege escalation flag refused: {arg}"
            )));
        }
        if !policy.allow_network
            && (lower.contains("--network=host")
                || lower.contains("--net=host")
                || lower.starts_with("http://")
                || lower.starts_with("https://")
                || lower.starts_with("ws://")
                || lower.starts_with("wss://"))
        {
            return Err(BoundaryError::NetworkDenied(format!(
                "network access refused by default: {arg}"
            )));
        }
    }

    for w in &req.write_paths {
        resolve_under(&policy.workspace_root, w)?;
    }
    for r in &req.read_paths {
        if resolve_under(&policy.workspace_root, r).is_ok() {
            continue;
        }
        let allowed = policy
            .allowed_read_roots
            .iter()
            .any(|root| resolve_under(root, r).is_ok());
        if !allowed {
            return Err(BoundaryError::FilesystemEscape(format!(
                "read path {} outside workspace and allowed_read_roots",
                r.display()
            )));
        }
    }
    Ok(())
}

/// Builds a Bubblewrap (`bwrap`) argument vector enforcing read-only system mounts,
/// workspace-confined writable bind, network unsharing, and parent-death termination.
pub fn build_bwrap_args(
    policy: &BoundaryPolicy,
    req: &BoundaryExecRequest,
) -> Result<Vec<String>, BoundaryError> {
    validate_exec_request(policy, req)?;
    let mut out = vec![
        "--die-with-parent".to_string(),
        "--unshare-pid".to_string(),
        "--unshare-ipc".to_string(),
    ];
    if !policy.allow_network {
        out.push("--unshare-net".to_string());
    }
    for ro in &policy.allowed_read_roots {
        let s = ro.to_string_lossy().to_string();
        out.push("--ro-bind".to_string());
        out.push(s.clone());
        out.push(s);
    }
    let ws = policy.workspace_root.to_string_lossy().to_string();
    out.push("--bind".to_string());
    out.push(ws.clone());
    out.push(ws);
    out.push("--".to_string());
    out.push(req.program.clone());
    out.extend(req.args.iter().cloned());
    Ok(out)
}

/// Builds rootless Podman run arguments enforcing dropped caps, RO rootfs, and network isolation (MCP-ROUTE-02).
pub fn build_podman_args(
    policy: &BoundaryPolicy,
    req: &BoundaryExecRequest,
    image: &str,
) -> Result<Vec<String>, BoundaryError> {
    validate_exec_request(policy, req)?;
    if image.trim().is_empty() || image.contains('\0') {
        return Err(BoundaryError::InvalidPolicy(
            "container image is required".into(),
        ));
    }
    let ws = policy.workspace_root.to_string_lossy().to_string();
    let mut out = vec![
        "run".to_string(),
        "--rm".to_string(),
        "--read-only".to_string(),
        "--cap-drop=ALL".to_string(),
        "--security-opt=no-new-privileges".to_string(),
        format!("--memory={}m", policy.memory_mb),
    ];
    if !policy.allow_network {
        out.push("--network=none".to_string());
    }
    out.push("-v".to_string());
    out.push(format!("{ws}:{ws}:rw"));
    out.push(image.to_string());
    out.push(req.program.clone());
    out.extend(req.args.iter().cloned());
    Ok(out)
}

/// Builds ephemeral QEMU microVM arguments for Linux kernel patch / OS audit labs (AUDIT-SEC-02).
pub fn build_qemu_microvm_args(
    policy: &BoundaryPolicy,
    kernel_image: &Path,
    rootfs_image: &Path,
) -> Result<Vec<String>, BoundaryError> {
    if policy.backend != BoundaryBackend::QemuMicroVM {
        return Err(BoundaryError::PrivilegeEscape(
            "kernel audit requires QemuMicroVM boundary backend".into(),
        ));
    }
    if has_traversal_or_nul(kernel_image) || has_traversal_or_nul(rootfs_image) {
        return Err(BoundaryError::FilesystemEscape(
            "traversal or NUL in VM image path refused".into(),
        ));
    }
    let mut out = vec![
        "-nographic".to_string(),
        "-snapshot".to_string(),
        "-m".to_string(),
        format!("{}M", policy.memory_mb),
        "-kernel".to_string(),
        kernel_image.to_string_lossy().to_string(),
        "-drive".to_string(),
        format!("file={},format=raw,readonly=on", rootfs_image.display()),
    ];
    if !policy.allow_network {
        out.push("-net".to_string());
        out.push("none".to_string());
    }
    Ok(out)
}
