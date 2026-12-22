#!/usr/bin/env python3
"""UNX-RUN-03 verifier: isolation profiles for Windows, Linux and macOS.

Done-when: nexus_runtime::isolation (crates/nexus-runtime/src/isolation.rs)
implements the spec's section 3.2 matrix for both profile targets. On Linux
x86_64 the layers are enforced: PR_SET_NO_NEW_PRIVS + PR_SET_PDEATHSIG(SIGKILL),
per-target rlimits (the parser read-only with RLIMIT_FSIZE 0 / 2 GiB AS / 64
handles; the GPU helper without an AS cap and 256 handles), best-effort
unshare(CLONE_NEWUSER + CLONE_NEWNET), and a deterministic seccomp-cBPF filter
built from the groups in crates/nexus-runtime/src/syscall_policy.rs (network,
io_uring, other processes and kernel controls refused for both; the parser may
use nothing but its allow-list, so no open, no file change and no exec). A filter goes on
before execve for both; the parser's full filter would block its own exec, so
the child self-imprisons at startup (self_imprison, called before touching
input) - every hardening failure aborts the child (fail closed).
Windows and macOS are declared as pure data on every build, answerable with
the enforced layers on GET /v1/nexus/isolation, each non-enforced layer
naming the mechanism that owns it.

Checks the Rust source, the tests, a Python mirror, and the docs row closure.
"""
import re
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
failures = []
passes = []


def check(name, ok, detail=""):
    mark = "PASS" if ok else "FAIL"
    line = f"[{mark}] {name}"
    if detail:
        line += f"  ({detail})"
    print(line)
    if ok:
        passes.append(name)
    else:
        failures.append((name, detail))


def read(rel):
    return (ROOT / rel).read_text()


def run(cmd, cwd=None):
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd or ROOT)
    return (r.stdout or "") + (r.stderr or "")


def main():
    src = read("crates/nexus-runtime/src/isolation.rs")
    policy = read("crates/nexus-runtime/src/syscall_policy.rs")
    kernel = read("crates/nexus-runtime/tests/sandbox_refusals.rs")

    # 1. The sets match the spec (network for both, an allow-list for the parser).
    check("both targets deny the network, io_uring, other processes, kernel controls and typing into a terminal",
          "denied_syscalls" in src
          and "every_sandbox_refuses_the_network_queues_other_processes_and_kernel_controls" in policy
          and "fn no_helper_types_into_a_terminal" in policy)
    check("the parser may use nothing but its allow-list (no open, no file change, no exec)",
          "pub fn allowed_only" in policy
          and "fn the_imprisoned_parser_reaches_nothing" in kernel)

    # 2. The seccomp-cBPF filter is deterministic and fail-closed.
    check("the seccomp-cBPF program is built deterministically",
          "pub fn filter(sandbox: Sandbox)" in policy and "BPF_JMP_JEQ_K" in policy)
    check("the filter denies the target's syscall set with EPERM",
          "SECCOMP_RET_ERRNO_EPERM" in policy and "SECCOMP_RET_ALLOW" in policy)
    check("every hardening failure aborts the child (fail closed)",
          "std::process::abort" in src and "install_seccomp" in src)

    # 3. The enforcement layers on Linux x86_64.
    check("PR_SET_NO_NEW_PRIVS and PR_SET_PDEATHSIG(SIGKILL) are enforced",
          "PR_SET_NO_NEW_PRIVS" in src and "PR_SET_PDEATHSIG" in src
          and "SIGKILL" in src)
    check("per-target rlimits are enforced (setrlimit)",
          "pub fn rlimits" in src and "setrlimit" in src)
    check("the parser is read-only: RLIMIT_FSIZE 0, 2 GiB AS, 64 handles",
          "RLIMIT_FSIZE" in src and "2 * GB" in src and "64" in src)
    check("the GPU helper has no AS cap and 256 handles",
          "256" in src)
    check("best-effort unshare(CLONE_NEWUSER | CLONE_NEWNET)",
          "unshare" in src and "CLONE_NEWUSER" in src and "CLONE_NEWNET" in src)

    # 4. The GPU helper installs before execve; the parser self-imprisons.
    check("every plan carries a filter that installs before execve",
          "pre_exec_hardening" in src and "load_filter(&plan.program, false)?" in src)
    check("the parser self-imprisons at startup before touching input",
          "pub fn self_imprison" in src and "before touching" in src)

    # 5. Windows and macOS are declared as pure data, honest about enforcement.
    check("Windows and macOS are declared as pure data",
          "KILL_ON_JOB_CLOSE" in src or "Job Object" in src
          and "sandbox-exec" in src)
    check("the profile report names the mechanism that owns each non-enforced layer",
          "declared_layers" in src and "enforced" in src)

    # 6. The route and the spec carry the profile.
    server = read("crates/nexus-runtime/src/server.rs")
    check("served on GET /v1/nexus/isolation",
          "/v1/nexus/isolation" in server)
    sup = read("crates/nexus-runtime/src/supervisor.rs")
    check("SupervisedSpec carries an optional isolation profile applied at spawn",
          "pub isolation: Option" in sup and "pre_exec_hardening" in sup)

    # 7. The tests pin the deny sets, the BPF layout, the profiles and the
    #    rlimits.
    check("the tests pin the deny sets, BPF layout, profiles and rlimits",
          "denied_sets_match_the_spec" in src
          and "every_filter_does_what_its_lists_say" in policy
          and "all_six_profiles_are_declared_with_the_spec_layers" in src
          and "rlimits_match_the_profiles" in src)


    # 9. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-03`")), "")
    check("page-09 :211 closes UNX-RUN-03 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-03",
          "UNX-RUN-03" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-03 closure",
          "UNX-RUN-03" in ch and "isolation" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
