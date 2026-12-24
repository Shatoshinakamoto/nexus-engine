// Security references: NIST SP 800-53 AC-3 / SC-7, OWASP ASVS V4, CWE-22, CWE-78.
use std::path::PathBuf;

use nexus_airlock::execution_boundary::{
    build_bwrap_args, build_podman_args, build_qemu_microvm_args, validate_exec_request,
    BoundaryBackend, BoundaryError, BoundaryExecRequest, BoundaryPolicy,
};

fn strict_policy() -> BoundaryPolicy {
    let mut p = BoundaryPolicy::strict(
        PathBuf::from("/workspace/proj"),
        BoundaryBackend::Bubblewrap,
    );
    p.allowed_read_roots.push(PathBuf::from("/usr/lib"));
    p
}

#[test]
fn sbx05_refuses_privilege_and_shell_escape() {
    let policy = strict_policy();
    let priv_req = BoundaryExecRequest {
        program: "docker".into(),
        args: vec!["run".into(), "--privileged".into(), "alpine".into()],
        read_paths: vec![],
        write_paths: vec![],
    };
    assert!(matches!(
        validate_exec_request(&policy, &priv_req),
        Err(BoundaryError::PrivilegeEscape(_))
    ));

    let shell_req = BoundaryExecRequest {
        program: "bash".into(),
        args: vec!["-c".into(), "id".into()],
        read_paths: vec![],
        write_paths: vec![],
    };
    assert!(matches!(
        validate_exec_request(&policy, &shell_req),
        Err(BoundaryError::PrivilegeEscape(_))
    ));
}

#[test]
fn sbx05_refuses_network_when_disabled() {
    let policy = strict_policy();
    let req = BoundaryExecRequest {
        program: "python3".into(),
        args: vec!["fetch.py".into(), "https://example.com/exfil".into()],
        read_paths: vec![],
        write_paths: vec![],
    };
    assert!(matches!(
        validate_exec_request(&policy, &req),
        Err(BoundaryError::NetworkDenied(_))
    ));
}

#[test]
fn sbx05_refuses_filesystem_escape_and_builds_bwrap_argv() {
    let policy = strict_policy();
    let escape_write = BoundaryExecRequest {
        program: "cargo".into(),
        args: vec!["test".into()],
        read_paths: vec![],
        write_paths: vec![PathBuf::from("../outside/secret")],
    };
    assert!(matches!(
        validate_exec_request(&policy, &escape_write),
        Err(BoundaryError::FilesystemEscape(_))
    ));

    let ro_write = BoundaryExecRequest {
        program: "cargo".into(),
        args: vec!["test".into()],
        read_paths: vec![],
        write_paths: vec![PathBuf::from("/usr/lib/libevil.so")],
    };
    assert!(matches!(
        validate_exec_request(&policy, &ro_write),
        Err(BoundaryError::FilesystemEscape(_))
    ));

    let valid = BoundaryExecRequest {
        program: "cargo".into(),
        args: vec!["test".into()],
        read_paths: vec![PathBuf::from("/usr/lib/libc.so")],
        write_paths: vec![PathBuf::from("target/out.bin")],
    };
    let argv = build_bwrap_args(&policy, &valid).expect("valid request builds bwrap argv");
    assert!(argv.contains(&"--unshare-net".to_string()));
    assert!(argv.contains(&"--die-with-parent".to_string()));
    assert!(argv.contains(&"--ro-bind".to_string()));
    assert!(argv.contains(&"--bind".to_string()));
}

#[test]
fn audit_sec02_builds_podman_and_ephemeral_microvm_argv() {
    let policy = strict_policy();
    let valid = BoundaryExecRequest {
        program: "pytest".into(),
        args: vec!["-q".into()],
        read_paths: vec![],
        write_paths: vec![PathBuf::from("report.json")],
    };
    let podman = build_podman_args(&policy, &valid, "ghcr.io/nexus/sandbox:latest").unwrap();
    assert!(podman.contains(&"--cap-drop=ALL".to_string()));
    assert!(podman.contains(&"--network=none".to_string()));

    // Refuses kernel VM launch without QemuMicroVM backend.
    assert!(matches!(
        build_qemu_microvm_args(
            &policy,
            &PathBuf::from("/vm/bzImage"),
            &PathBuf::from("/vm/rootfs.img")
        ),
        Err(BoundaryError::PrivilegeEscape(_))
    ));

    let vm_policy = BoundaryPolicy::strict(
        PathBuf::from("/workspace/kernel"),
        BoundaryBackend::QemuMicroVM,
    );
    let vm = build_qemu_microvm_args(
        &vm_policy,
        &PathBuf::from("/vm/bzImage"),
        &PathBuf::from("/vm/rootfs.img"),
    )
    .unwrap();
    assert!(vm.contains(&"-snapshot".to_string()));
    assert!(vm.contains(&"none".to_string()));
}
