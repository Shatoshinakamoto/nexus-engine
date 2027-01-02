//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/opensandbox_contract.rs
// Purpose: Section A-2 / A-6 / ECO-REF-04 — clean-room, Apache-2.0-aligned
//          provider-neutral sandbox lifecycle contract matching
//          `nexus-p2p-network`'s `sandbox_lifecycle.go` (`create`, `exec`,
//          `file_write`/`file_read`, `egress`, `snapshot`, `pause`, `resume`,
//          `destroy`). Performs NO process launching and NO listener binding:
//          validates tenant scope, constant-time capability tokens, rootless
//          isolation invariants, safe relative paths, and egress allow-lists
//          before any concrete Docker/Podman/bubblewrap/microVM adapter runs.
// Security Controls:
//   - CWE-284 / CWE-639: tenant + session + constant-time capability token.
//   - CWE-22: rejects absolute paths, `..` traversal, backslashes, NUL bytes.
//   - CWE-918: rejects loopback, link-local, RFC1918, metadata, schemes, and
//     userinfo in egress allow-lists; rejects `expose_host_ports = true`.
//   - CWE-400 / CWE-770: hard caps on files, bytes, argv, output, and egress.
// Dependencies: `serde`, `sha2` (no new crates, no upstream code vendored).
// =============================================================================

//! Provider-neutral OpenSandbox-compatible lifecycle control plane (`ECO-REF-04`).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::IpAddr;

pub const MAX_SANDBOX_FILES: usize = 1024;
pub const MAX_SANDBOX_FILE_BYTES: usize = 4 << 20;
pub const MAX_SANDBOX_EGRESS_RULES: usize = 32;
pub const MAX_SANDBOX_CMD_ARGS: usize = 64;
pub const MAX_SANDBOX_ARG_BYTES: usize = 4096;
pub const MAX_SANDBOX_OUTPUT_BYTES: usize = 1 << 20;

/// Lifecycle state matching `nexus-p2p-network` (`created`, `running`, `paused`, `destroyed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxState {
    Created,
    Running,
    Paused,
    Destroyed,
}

/// Supported isolated execution backends (zero direct host shell).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxBackendKind {
    Bubblewrap,
    RootlessPodman,
    RootlessDocker,
    MicroVm,
}

/// Session creation request (mirrors `SandboxLifecycleSpec` in Go).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxCreateSpec {
    pub session_id: String,
    pub workspace_id: String,
    pub tenant_id: String,
    pub capability_token: String,
    pub backend: SandboxBackendKind,
    pub allow_network: bool,
    pub expose_host_ports: bool,
    #[serde(default)]
    pub egress_hosts: Vec<String>,
}

/// Per-operation authentication envelope (required for every mutation, read, and destroy).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxAuth {
    pub session_id: String,
    pub tenant_id: String,
    pub capability_token: String,
}

/// Stored metadata for one validated sandbox session (no raw token retained).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSessionView {
    pub session_id: String,
    pub workspace_id: String,
    pub tenant_id: String,
    pub backend: SandboxBackendKind,
    pub state: SandboxState,
    pub allow_network: bool,
    pub egress_hosts: Vec<String>,
    pub file_count: usize,
    pub operation_count: u64,
    pub last_snapshot_id: Option<String>,
}

#[derive(Debug, Clone)]
struct SessionEntry {
    view: SandboxSessionView,
    token_sha256: [u8; 32],
    files: BTreeMap<String, String>,
}

/// In-memory control-plane verifier & state machine (no OS side effects).
#[derive(Debug, Default)]
pub struct SandboxLifecycleController {
    sessions: BTreeMap<String, SessionEntry>,
}

fn sha256_bytes(input: &str) -> [u8; 32] {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn validate_id(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("{field} must be 1..=64 ASCII [A-Za-z0-9._-]"));
    }
    Ok(())
}

/// Validates a relative POSIX workspace path and rejects traversal (`CWE-22`).
pub fn validate_workspace_path(rel: &str) -> Result<String, &'static str> {
    if rel.is_empty()
        || rel.len() > 256
        || rel.starts_with('/')
        || rel.contains('\0')
        || rel.contains('\\')
    {
        return Err("workspace path must be a clean relative POSIX path");
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err("workspace path contains forbidden segment");
        }
    }
    Ok(rel.to_string())
}

/// Normalizes and validates an outbound egress hostname (blocks IPs, loopback,
/// metadata, schemes, ports, and credentials, `CWE-918`).
pub fn validate_egress_host(raw: &str) -> Result<String, &'static str> {
    let host = raw.trim().to_ascii_lowercase();
    if host.is_empty()
        || host.len() > 253
        || host.contains("://")
        || host.contains('/')
        || host.contains('@')
        || host.contains(':')
        || host.contains('?')
        || host.contains('#')
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return Err("egress host is prohibited or malformed");
    }
    if host.parse::<IpAddr>().is_ok() {
        return Err("raw IP egress rules are prohibited");
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
    {
        return Err("egress host contains invalid characters");
    }
    Ok(host)
}

impl SandboxLifecycleController {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create(&mut self, spec: SandboxCreateSpec) -> Result<SandboxSessionView, String> {
        validate_id("session_id", &spec.session_id)?;
        validate_id("workspace_id", &spec.workspace_id)?;
        validate_id("tenant_id", &spec.tenant_id)?;
        if spec.capability_token.trim().len() < 16 {
            return Err("capability_token must be at least 16 characters".into());
        }
        if spec.expose_host_ports {
            return Err("host port exposure is prohibited; use authenticated webview proxy".into());
        }
        if spec.egress_hosts.len() > MAX_SANDBOX_EGRESS_RULES {
            return Err(format!("egress_hosts exceeds {MAX_SANDBOX_EGRESS_RULES}"));
        }
        if !spec.egress_hosts.is_empty() && !spec.allow_network {
            return Err("egress_hosts require allow_network=true".into());
        }
        let mut normalized = Vec::with_capacity(spec.egress_hosts.len());
        for h in &spec.egress_hosts {
            let n = validate_egress_host(h).map_err(str::to_string)?;
            if normalized.contains(&n) {
                return Err(format!("duplicate egress host '{n}'"));
            }
            normalized.push(n);
        }
        if self.sessions.contains_key(&spec.session_id) {
            return Err("session_id already exists".into());
        }
        let view = SandboxSessionView {
            session_id: spec.session_id.clone(),
            workspace_id: spec.workspace_id,
            tenant_id: spec.tenant_id,
            backend: spec.backend,
            state: SandboxState::Created,
            allow_network: spec.allow_network,
            egress_hosts: normalized,
            file_count: 0,
            operation_count: 1,
            last_snapshot_id: None,
        };
        self.sessions.insert(
            spec.session_id,
            SessionEntry {
                view: view.clone(),
                token_sha256: sha256_bytes(&spec.capability_token),
                files: BTreeMap::new(),
            },
        );
        Ok(view)
    }

    fn auth_mut(&mut self, auth: &SandboxAuth) -> Result<&mut SessionEntry, &'static str> {
        let entry = self
            .sessions
            .get_mut(&auth.session_id)
            .ok_or("session not found")?;
        let candidate = sha256_bytes(&auth.capability_token);
        if entry.view.tenant_id != auth.tenant_id
            || !constant_time_eq(&entry.token_sha256, &candidate)
        {
            return Err("unauthorized sandbox operation");
        }
        if entry.view.state == SandboxState::Destroyed {
            return Err("sandbox session is destroyed");
        }
        Ok(entry)
    }

    pub fn validate_exec(
        &mut self,
        auth: &SandboxAuth,
        command: &[String],
        working_dir: Option<&str>,
        max_output_bytes: usize,
    ) -> Result<SandboxSessionView, &'static str> {
        if command.is_empty() || command.len() > MAX_SANDBOX_CMD_ARGS {
            return Err("command argv count out of bounds");
        }
        if command
            .iter()
            .any(|a| a.is_empty() || a.len() > MAX_SANDBOX_ARG_BYTES || a.contains('\0'))
        {
            return Err("invalid command argument");
        }
        if let Some(dir) = working_dir {
            let _ = validate_workspace_path(dir)?;
        }
        if max_output_bytes == 0 || max_output_bytes > MAX_SANDBOX_OUTPUT_BYTES {
            return Err("max_output_bytes out of bounds");
        }
        let entry = self.auth_mut(auth)?;
        if entry.view.state == SandboxState::Paused {
            return Err("cannot exec while paused");
        }
        entry.view.state = SandboxState::Running;
        entry.view.operation_count += 1;
        Ok(entry.view.clone())
    }

    pub fn record_file_digest(
        &mut self,
        auth: &SandboxAuth,
        rel_path: &str,
        byte_len: usize,
        content_sha256: &str,
    ) -> Result<SandboxSessionView, &'static str> {
        let clean = validate_workspace_path(rel_path)?;
        if byte_len > MAX_SANDBOX_FILE_BYTES {
            return Err("file exceeds max byte cap");
        }
        if content_sha256.len() != 64 || !content_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("content_sha256 must be 64 hex chars");
        }
        let entry = self.auth_mut(auth)?;
        if !entry.files.contains_key(&clean) && entry.files.len() >= MAX_SANDBOX_FILES {
            return Err("sandbox file count cap reached");
        }
        entry
            .files
            .insert(clean, content_sha256.to_ascii_lowercase());
        entry.view.file_count = entry.files.len();
        entry.view.operation_count += 1;
        Ok(entry.view.clone())
    }

    pub fn pause(&mut self, auth: &SandboxAuth) -> Result<SandboxSessionView, &'static str> {
        let entry = self.auth_mut(auth)?;
        if entry.view.state != SandboxState::Running {
            return Err("only running sessions can be paused");
        }
        entry.view.state = SandboxState::Paused;
        entry.view.operation_count += 1;
        Ok(entry.view.clone())
    }

    pub fn resume(&mut self, auth: &SandboxAuth) -> Result<SandboxSessionView, &'static str> {
        let entry = self.auth_mut(auth)?;
        if entry.view.state != SandboxState::Paused {
            return Err("only paused sessions can be resumed");
        }
        entry.view.state = SandboxState::Running;
        entry.view.operation_count += 1;
        Ok(entry.view.clone())
    }

    pub fn snapshot(
        &mut self,
        auth: &SandboxAuth,
        snap_id: &str,
    ) -> Result<SandboxSessionView, &'static str> {
        validate_id("snapshot_id", snap_id).map_err(|_| "invalid snapshot_id")?;
        let entry = self.auth_mut(auth)?;
        entry.view.last_snapshot_id = Some(snap_id.to_string());
        entry.view.operation_count += 1;
        Ok(entry.view.clone())
    }

    pub fn destroy(&mut self, auth: &SandboxAuth) -> Result<SandboxSessionView, &'static str> {
        let entry = self.auth_mut(auth)?;
        entry.files.clear();
        entry.view.file_count = 0;
        entry.view.state = SandboxState::Destroyed;
        entry.view.operation_count += 1;
        Ok(entry.view.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(expose_host_ports: bool) -> SandboxCreateSpec {
        SandboxCreateSpec {
            session_id: "sess_01".into(),
            workspace_id: "ws_01".into(),
            tenant_id: "tenant_a".into(),
            capability_token: "cap_tok_0123456789abcdef".into(),
            backend: SandboxBackendKind::RootlessPodman,
            allow_network: true,
            expose_host_ports,
            egress_hosts: vec!["api.github.com".into()],
        }
    }

    fn auth(tenant: &str, token: &str) -> SandboxAuth {
        SandboxAuth {
            session_id: "sess_01".into(),
            tenant_id: tenant.into(),
            capability_token: token.into(),
        }
    }

    #[test]
    fn enforces_lifecycle_tenant_isolation_and_security_guards() {
        let mut ctl = SandboxLifecycleController::new();
        assert!(ctl.create(spec(true)).is_err());

        let mut bad_egress = spec(false);
        bad_egress.egress_hosts = vec!["127.0.0.1".into()];
        assert!(ctl.create(bad_egress).is_err());

        let created = ctl.create(spec(false)).expect("create");
        assert_eq!(created.state, SandboxState::Created);

        let wrong_tenant = auth("tenant_b", "cap_tok_0123456789abcdef");
        assert!(ctl
            .validate_exec(&wrong_tenant, &["echo".into()], None, 1024)
            .is_err());

        let ok_auth = auth("tenant_a", "cap_tok_0123456789abcdef");
        let running = ctl
            .validate_exec(
                &ok_auth,
                &["cargo".into(), "test".into()],
                Some("src"),
                65536,
            )
            .expect("exec");
        assert_eq!(running.state, SandboxState::Running);

        assert!(ctl
            .record_file_digest(&ok_auth, "../escape", 10, &"a".repeat(64))
            .is_err());
        let with_file = ctl
            .record_file_digest(&ok_auth, "src/lib.rs", 128, &"b".repeat(64))
            .expect("file");
        assert_eq!(with_file.file_count, 1);

        let paused = ctl.pause(&ok_auth).expect("pause");
        assert_eq!(paused.state, SandboxState::Paused);
        assert!(ctl
            .validate_exec(&ok_auth, &["ls".into()], None, 1024)
            .is_err());

        let resumed = ctl.resume(&ok_auth).expect("resume");
        assert_eq!(resumed.state, SandboxState::Running);

        let snapped = ctl.snapshot(&ok_auth, "snap_01").expect("snapshot");
        assert_eq!(snapped.last_snapshot_id.as_deref(), Some("snap_01"));

        let destroyed = ctl.destroy(&ok_auth).expect("destroy");
        assert_eq!(destroyed.state, SandboxState::Destroyed);
        assert_eq!(destroyed.file_count, 0);
        assert!(ctl.pause(&ok_auth).is_err());
    }
}
