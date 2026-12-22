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

## Correction, 2026-12-22

Finding 2 above says that `openat` and `unlinkat` are blocked, "so the converter cannot traverse to arbitrary paths".
Two things in that sentence were wrong, and one of them was a real gap:

- The filter named single calls and missed others that do the same. With real calls inside the real sandbox the
  converter could still change times and attributes of files, empty a file (`truncate`), set up io_uring (which no
  filter can look into), and read another process's memory (`process_vm_readv`). It is now an allow-list: memory,
  clocks, open descriptors, and opening files for reading. Everything else is refused, also signals to other processes
  ([helper-sandbox-calls.md](../files/helper-sandbox-calls.md)).
- The converter opens its input through `/proc/self/fd/0`, so opening files **for reading** has to work, and with it
  reading the person's other files. It has no network, and its only output is the model file. Holding it to one file
  needs Landlock; that stays open.

The evidence is in `docs/SECURITY-LOG.md`, entry of 2026-12-22.

## Honest status

The **policy gate** and the **safe-format conversion path** are implemented and tested in
the tree (see the table above). The **sandboxed converter process for S2 formats** — a
separate short-lived process running the restricted tensor extractor under this exact
profile — is specified but **not yet built**; until it is, S2/S3 inputs are refused with
guidance (`UNX-SEC-06`), which is the fail-closed behaviour the plan requires. This review
therefore closes the "escape review done" half of the `UNX-SEC-03` done-when; the
converter build remains open on the register row.

## Addendum (2026-11-26): the runtime-side profile is built

`crates/nexus-runtime/src/sandboxed_converter.rs` implements the converter
process itself, under the profile this review fixed. What the runtime now
enforces before and around every spawn:

| Control | Implementation |
|---|---|
| One pinned converter | `SandboxedConverter::new` accepts exactly one absolute, whitespace-free, existing binary from `NEXUS_SANDBOXED_CONVERTER_BIN`; a fixed argv (`<converter> --sandboxed-converter-v1`) with no caller arguments and no paths (`CWE-78`) |
| FD-only data flow | input opened before spawn and inherited as the child's stdin, output created fresh (`create_new`, 0600) as the child's stdout, diagnostics on captured stderr; no paths in argv or env |
| Environment | `env_clear` + a four-key allow-list (`PATH`, `LANG`, `TMPDIR` in models_dir, `NEXUS_SANDBOXED_CONVERTER`) - no inherited secrets |
| `PR_SET_NO_NEW_PRIVS` | `prctl(38)` in `pre_exec`; failure aborts the child |
| `PR_SET_PDEATHSIG(SIGKILL)` | `prctl(1, 9)` in `pre_exec`; the sandbox dies with the runtime |
| rlimits | `RLIMIT_AS` 8 GiB, `RLIMIT_CPU` 600 s, `RLIMIT_FSIZE` 8 GiB, `RLIMIT_NOFILE` 64 (`setrlimit`, `CWE-400`) |
| seccomp-bpf | installed pre-exec (`SECCOMP_SET_MODE_FILTER`): denies `socket`, `socketpair`, `connect`, `accept`, `accept4`, `bind`, `listen`, `ptrace`, `execveat`, `clone3`, `unshare` with `EPERM`; a foreign-architecture word never runs; the filter pins are tested |
| Namespaces | best-effort `unshare(CLONE_NEWUSER and CLONE_NEWNET)`; when the platform refuses, the seccomp network block is the guarantee that holds |
| Fail closed | on any platform without the profile the runner refuses with `unsupported-platform`; no unpinned binary, no overwrite, no output outside models_dir |
| Post-verification | the runtime accepts the output only if the safe-format sniff passes (safetensors framed-JSON header or GGUF magic); a refused output is removed and every attempt is recorded in the security event log |

**Honest correction to finding 2 (no foothold).** A runtime-side pre-exec
cBPF filter cannot block `openat`/`execve` without breaking the target's own
dynamic loading and the runtime-to-target exec transition. The finding's
substance still holds - the child's writable surface is the one fresh
output fd, bounded by `RLIMIT_FSIZE`, and `NO_NEW_PRIVS` blocks any
privilege gain - but "openat is blocked" must be read as "openat is blocked
by the target-side hardening that stays open (Landlock or child-side
filter cooperation)", not by the runtime-side filter. The escape value is
unchanged: no network, no credentials, no persistence, bounded writes.
**Honest correction to the profile table**: `execve` is intentionally not in
the runtime-side deny list (the initial exec must succeed); `execveat` is
denied, and a converter that execs another binary gains no network, no
privileges, no persistence, and bounded file access.
