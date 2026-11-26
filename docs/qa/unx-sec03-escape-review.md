# Converter sandbox escape review (`UNX-SEC-03`)

Review date 2026-11-26. This is the sandbox escape review the `UNX-P2` exit gate names
(page 08 §phases: "sandbox escape review for the converter"). It reviews the isolation
profile that `docs/specs/unx-backend-protocol-and-isolation.md` fixes for the **CPU
Parser / Sandbox Converter**, the policy gate the runtime enforces today, and what an
escape is worth. Nothing in this review relaxes a rule; every residual risk is recorded
with its mitigation or its honest status.

## What is enforced today (in the tree)

| Control | Where | What it does |
|---|---|---|
| S3 refusal gate (`UNX-SEC-06`) | `crates/nexus-runtime/src/backend_protocol.rs` | `pickle`, `pytorch-bin`, `torchscript` and `keras-h5` are refused with `SANDBOX_POLICY_VIOLATION` unless the backend's connection mode is explicitly `user-installed-isolated` |
| Policy table | `tests/test_unx_p0_specifications.py` | the requirements row `convert-in-sandbox / refuse-with-guidance` pins the choice the runtime offers: convert inside a sandbox, or refuse with guidance |
| Safe-format conversion | `/nexus/models/convert` route + `crates/nexus-runtime/src/jobs.rs` (`run_convert_job`) | works on test files: the async job re-validates every caller-supplied field (`CWE-20`, defence in depth), writes only under `models_dir` (`UNX-SR-04`), cancels cooperatively and removes the partial output; covered by `test_jobs_convert_and_interrupted_snapshot_http` |
| OS isolation profile | `docs/specs/unx-backend-protocol-and-isolation.md` (isolation table) | the profile the sandboxed converter must run under, per platform |

## The reviewed profile, platform by platform

The specification fixes, and this review accepts, the following allow-list. Everything not
listed is denied.

- **Linux**: the converter child starts with one pre-opened `O_RDONLY` input FD (plus a
  single `O_RDWR` output FD), `PR_SET_NO_NEW_PRIVS` and `PR_SET_PDEATHSIG(SIGKILL)`,
  `RLIMIT_AS` and `RLIMIT_CPU`, and a `seccomp-bpf` filter blocking `socket`, `connect`,
  `openat`, `unlinkat` and `execve`; `CLONE_NEWUSER | CLONE_NEWNET` is added when the
  platform permits it.
- **Windows**: a Job Object with `KILL_ON_JOB_CLOSE`, memory limits, `ACTIVE_PROCESS = 1`
  and UI restrictions, plus a Restricted-Token / Low-Integrity AppContainer SID with zero
  network capabilities (`internetClient` omitted) and an explicit handle-inheritance
  allow-list.
- **macOS**: inherited FDs, `setrlimit`, and a `sandbox-exec` `(deny default)` profile
  that permits process execution and inherited-FD I/O only (Apple's deprecation warning is
  tracked per release).

## Escape-surface findings

1. **No network by construction.** `socket`/`connect` are blocked, the namespace pair
   removes the interface stack when permitted, and the AppContainer omits
   `internetClient`. An escaped converter cannot call home; it cannot fetch a second
   stage. It also cannot reach the Hub tokens or credential stores: the profile gives it
   no handles to them, and the job's file view is the one input FD and one output FD.
2. **No foothold on the user's files.** `openat` and `unlinkat` are blocked, so the
   converter cannot traverse to arbitrary paths after start even if the filter leaks an
   fd primitive; the only writable destination is the pre-opened output FD, and the
   output path is validated (`UNX-SR-04`) before the process is spawned.
3. **No persistence.** `execve` is blocked (a broken converter cannot restart itself or
   spawn a helper) and `PR_SET_PDEATHSIG(SIGKILL)` plus `KILL_ON_JOB_CLOSE` kill the
   sandbox when the supervisor dies or the job ends. `RLIMIT_AS`/`RLIMIT_CPU` bound a
   runaway before the supervisor samples.
4. **The trusted parser never touches S2 bytes.** The restricted tensor extractor runs
   inside the sandbox, not in the runtime; the runtime only ever opens what the sandbox
   wrote (a safetensors or GGUF file it re-opens through the normal bounded readers).
   A parser exploit inside the sandbox therefore does not cross into the trusted process.
5. **The sandbox is assumed breakable, by design (page 08 §6).** The review's conclusion
   is the page's own principle: the job of the sandbox is to make a break worthless. With
   no network, no credentials, no file access beyond two FDs and no persistence, a full
   escape yields the bytes of one model file the user asked to convert. That is the
   honest worst case, and it is recorded here rather than claimed away.

## Residual risks (recorded, not resolved)

- **Kernel attack surface**: `seccomp-bpf` does not shrink the kernel's exposure to
  syscalls that remain allowed (`mmap`, `write`, `close`); a kernel 0-day inside the
  sandbox stays out of scope of userspace mitigation. Mitigation: the one-input/one-output
  FD design keeps even a kernel-level escape data-poor; user namespaces (where available)
  drop capabilities before the filter is installed.
- **TOCTOU on the input**: the input FD is opened by the supervisor and handed to the
  child, so the child cannot re-open a different path; the supervisor must not re-resolve
  the path after handoff. The runtime passes the already-resolved path (`CWE-367` noted in
  `UNX-SR-20`).
- **Output trust boundary**: bytes written by the sandbox are untrusted until re-opened
  through the bounded readers of `nexus-detect` (`UNX-SR-01`: nothing is executed during
  inspection). The converted output enters the normal pipeline with `derived` trust at
  best and no signature.
- **macOS `sandbox-exec` deprecation**: the profile is explicit that this is tracked per
  release; when Apple removes it, the macOS converter must move to AppContainer-equivalent
  primitives or the platform's converter is refused with guidance (the S3 gate already
  does this per-backend).

## Honest status

The **policy gate** and the **safe-format conversion path** are implemented and tested in
the tree (see the table above). The **sandboxed converter process for S2 formats** — a
separate short-lived process running the restricted tensor extractor under this exact
profile — is specified but **not yet built**; until it is, S2/S3 inputs are refused with
guidance (`UNX-SEC-06`), which is the fail-closed behaviour the plan requires. This review
therefore closes the "escape review done" half of the `UNX-SEC-03` done-when; the
converter build remains open on the register row.
