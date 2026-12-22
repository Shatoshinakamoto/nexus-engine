# UNX Isolated Backend Protocol & Platform Isolation Spike (`UNX-RUN-01`, `UNX-RUN-21`, `UNX-SEC-01`)

**Status:** Merged `UNX-P0` initial specification & measured isolation spike (2026-11-24; protocol finalised at `UNX-P3` gate).

**Owner decisions applied:** `UNX-D3` (isolated helper backends first), `UNX-D6` (bundle permissive native engines only; others user-installed), `UNX-D11` & `UNX-D13` (production tools run headless and isolated).

---

## 1. Architecture & Transport (`UNX-RUN-01`, `UNX-SR-07`)

Foreign inference engines (`llama.cpp`, `whisper.cpp`, `sherpa-onnx`, `stable-diffusion.cpp`, `ONNX Runtime`) and production tools (`TRL/PEFT`, `mergekit`, `kohya`) never link into `nexus-runtime` or `nexus-proxy` in-process (`UNX-SR-07`). They run as short-lived or supervised child processes communicating over **length-prefixed JSON-RPC 2.0 on inherited anonymous pipes (`stdin`/`stdout`)** (no TCP/HTTP listening port exposed on any interface).

- **Framing:** `u32` little-endian byte length ($1 \le N \le 16,777,216$) followed by $N$ bytes of UTF-8 JSON (strictly parsed, no object deserialisation / pickle, `CWE-502`).
- **Binary payload channel:** Model weights and media tensors cross the boundary via **inherited read-only file descriptors (`O_RDONLY`) / Windows `FILE_GENERIC_READ` handles** with explicit `(fd_index, byte_offset, byte_len, sha256)` descriptors (`UNX-SR-19`), or sealed `memfd` / anonymous shared-memory handles for generated images/audio — never filesystem paths that a backend reopens (`CWE-367`).
- **Binary verification before `execve`:** Every bundled helper binary is verified against its pinned SHA-256 digest on the open executable FD (`fexecve` on Linux where available) before start (`UNX-SR-07`, `UNX-SR-15`).

---

## 2. Core RPC Methods & Limits

| Method | Direction | Request Summary | Response Summary | Bounds |
|---|---|---|---|---|
| `unx.handshake` | Supervisor $\to$ Helper | `{protocol_version: 1, offline: true, max_ram_bytes, max_vram_bytes}` | `{backend_id, version, license, supported_tasks[], supported_architectures[], environmental_features[]}` | `5 s` timeout; `64 KiB` max |
| `unx.preflight` | Supervisor $\to$ Helper | `{arch, encoding, total_bytes, roles[], header_summary}` | `{verdict: "can-load" \| "cannot-load" \| "unknown", estimated_ram_bytes, estimated_vram_bytes, reason?}` | Must not load full weights (`UNX-RUN-22`); `2 s` timeout |
| `unx.load` | Supervisor $\to$ Helper | `{component_id, fd_table: [{slot, byte_offset, byte_len, sha256}]}` | `{handle_id, resident_ram_bytes, resident_vram_bytes}` | `120 s` timeout |
| `unx.invoke` | Supervisor $\to$ Helper | `{handle_id, task, params, input_refs[], seed, timeout_ms}` | Stream of `unx.progress` notifications + final `{output_refs[], usage, generation_record}` | Per-task wall-clock & output byte caps |
| `unx.probe` | Supervisor $\to$ Helper | `{handle_id, task, fixed_seed: 42}` | `{passed: bool, output_sha256, latency_ms}` | 1 token / 1 step / 1 s audio (`UNX-DET-11`) |
| `unx.cancel` / `unx.unload` | Supervisor $\to$ Helper | `{request_id}` / `{handle_id}` | `{ok: true}` | SIGKILL fallback after `3 s` grace |

### 2.1 Parent-Death & Orphan Guarantees (`UNX-RUN-24`)
- **Linux:** `prctl(PR_SET_PDEATHSIG, SIGKILL)` in `pre_exec` + dedicated process group (`setpgid(0, 0)`).
- **Windows:** Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` + `JOB_OBJECT_LIMIT_JOB_MEMORY`.

---

## 3. Measured Platform Isolation Feasibility Spike (`UNX-RUN-21`)

Executed on **2026-11-24** on Linux `6.18.57` (`x86_64`) and compared against Windows 11 Job Object / AppContainer primitives so `UNX-P1` and `UNX-P3` rely on empirically verified kernel behaviour rather than assumptions.

### 3.1 Empirical Findings on Linux (`2026-11-24` **[R]**)

| Mechanism Tested | Result on Linux `6.18.57` (`x86_64`) | Security Takeaway for `UNX-P1` / `UNX-P3` |
|---|---|---|
| `unshare -Urn` (`CLONE_NEWUSER \| CLONE_NEWNET`) | **Works (`rc = 0`)**: outbound `socket.create_connection(('1.1.1.1', 80))` fails immediately with `OSError: [Errno 101] Network is unreachable` | Strong primary network isolation when unprivileged user namespaces are enabled (`UNX-SEC-13`). Note: Ubuntu 24.04 desktops with `apparmor_restrict_unprivileged_userns=1` require a fallback when unsigned. |
| `RLIMIT_FSIZE = (0, 0)` alone | **Insufficient alone**: `open(path, O_CREAT \| O_WRONLY)` still creates a **0-byte file** on disk before buffered writes trigger `SIGXFSZ` | Never rely on `RLIMIT_FSIZE=0` as a read-only filesystem control. |
| Landlock LSM (`syscall 444..446`) | **Kernel-config dependent (`ENOSYS`, `errno = 38` on this kernel)**: container/VM kernels without `CONFIG_SECURITY_LANDLOCK=y` return `ENOSYS` | Use Landlock opportunistically when `abi >= 1`, never as the sole filesystem barrier. |
| **`PR_SET_NO_NEW_PRIVS` + `seccomp-bpf` (`AUDIT_ARCH_X86_64`) + pre-opened `O_RDONLY` FD** | **Works everywhere (`rc = 0`)**: child reads `b'GGUF'` from inherited `ro_fd` via `pread()`, while `openat("/etc/passwd")` $\to$ `EACCES (13)`, `openat("*.w", O_CREAT)` $\to$ `EACCES (13)`, and `socket(AF_INET)` $\to$ `EACCES (13)` | **Selected `UNX-P1` CPU parser helper profile on Linux** (enforced in `tests/test_unx_p0_specifications.py`): zero userns or Landlock kernel requirement, zero network, zero extra file opens, and `UNX-SR-19` single-handle reads! |
| GPU device access under isolation (`/dev/dri/renderD*`, `/dev/nvidia*`) | On GPU hosts, Vulkan/WGPU/CUDA user-space ICDs require opening `/dev/dri/renderD128` + shared libraries before dropping `openat`, or running inside `bwrap` / mount namespace binding only `/usr`, `/lib*`, `/dev/dri`, and the read-only model FD | GPU inference helpers (`UNX-P3`) enter network isolation (`CLONE_NEWNET` + `seccomp` blocking `AF_INET`/`AF_INET6` `socket`/`connect`) **before** `execve`, and confine filesystem paths via mount namespace (`CLONE_NEWNS`) or Landlock where `abi >= 1`. |

### 3.2 Platform Support Matrix Ready for `UNX-P1` & `UNX-P3`

| Profile | Linux (`x86_64` / `aarch64`) | Windows 10/11 (`x86_64` / `ARM64`) | macOS (`arm64`) |
|---|---|---|---|
| **CPU Parser / Sandbox Converter (`UNX-P1` / `UNX-P2`)** | Pre-opened `O_RDONLY` input FD (+ single `O_RDWR` output FD for converter), `PR_SET_NO_NEW_PRIVS`, `PR_SET_PDEATHSIG(SIGKILL)`, `RLIMIT_AS` + `RLIMIT_CPU`, `seccomp-bpf` allow-list once the helper has started: memory, threads, clocks and the descriptors it already has (the converter may also open files for reading), nothing else (+ `CLONE_NEWUSER \| CLONE_NEWNET` when permitted). Until then a filter that refuses the network, io_uring, other processes and file changes | Job Object (`KILL_ON_JOB_CLOSE`, `JOB_MEMORY`, `ACTIVE_PROCESS = 1`, `UI_RESTRICTIONS`) + Restricted Token / Low-Integrity AppContainer SID with zero network capabilities (`internetClient` omitted) and explicit handle inheritance (`bInheritHandles` allow-list) | Inherited FDs + `setrlimit` + `sandbox-exec` (`(version 1)(deny default)` allowing process execution and inherited FD I/O only; note Apple deprecation warning tracked per release) |
| **GPU Inference / Production Helper (`UNX-P3` / `UNX-P9`)** | `PR_SET_NO_NEW_PRIVS`, `PR_SET_PDEATHSIG`, `seccomp-bpf` refusing every way to a network endpoint (`socket`/`connect`/`bind`, io_uring) and into other processes, cgroup v2 / `RLIMIT` memory & wall-clock watchdog, read-only model FDs, isolated job scratch dir | Job Object (`KILL_ON_JOB_CLOSE`, `JOB_MEMORY`) + Windows Filtering Platform / AppContainer no-network token + DACL-confined job directory; GPU DXGI/Vulkan adapter access verified compatible with Restricted Token | Separate unprivileged helper process with `seccomp`-equivalent network deny, Metal access, and read-only store handles |

The Linux filters come from one list of call groups, `crates/nexus-runtime/src/syscall_policy.rs`; the manual is
[helper-sandbox-calls.md](../files/helper-sandbox-calls.md). The wording above changed on 2026-12-22: the first version
named single calls (`openat`, `unlinkat`, ...), and the filters built from it left other ways to the same file open.

---

## 4. Threat-Model Review (`UNX-SEC-01`)

| STRIDE Threat | Attack Vector | Mitigating Control in Spec | Standard / Rule |
|---|---|---|---|
| **Elevation of Privilege (RCE in parser/engine)** | Malicious GGUF/ONNX/pickle triggers buffer overflow or code execution inside helper | Helper holds zero ambient filesystem or network rights (`seccomp-bpf` / Restricted Token); crash or `SIGSYS` terminates helper without affecting `nexus-runtime` | `UNX-SR-01`, `UNX-SR-07`, `CWE-250`, `NIST SP 800-53 SC-39` |
| **Tampering (TOCTOU File Swap)** | External process mutates model file between digest check and engine load | Runtime opens regular file once, verifies digest on that handle, and passes read-only FD/clone to helper (`UNX-SR-19`) | `UNX-SR-19`, `CWE-367` |
| **Information Disclosure (Exfiltration)** | Compromised Python training/conversion tool attempts to phone home or read `~/.ssh` | `AF_INET`/`AF_INET6` blocked at syscall/token layer (`UNX-SEC-13`, `UNX-SR-24`); telemetry env vars disabled; home/credential folders inaccessible | `UNX-SR-12`, `UNX-SR-24`, `CWE-200`, `NIST SP 800-53 SC-7` |
| **Denial of Service (Orphan / Memory Bomb)** | Runaway generation or crashed parent leaves zombie GPU helpers | `PR_SET_PDEATHSIG(SIGKILL)` / `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, startup orphan sweep, `16 MiB` IPC frame cap, and supervisor memory/temperature watchdog | `UNX-SR-03`, `UNX-RUN-24`, `CWE-400` |
