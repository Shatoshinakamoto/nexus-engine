# Idle suspension of model weights (fourth mode CAP-421)

Added 2026-12-07. Code: `crates/nexus-runtime/src/idle_suspend.rs`; wired in `serve_runtime` and the router
(`server.rs`).

## 1. Overview
A loaded model keeps its weight pages in RAM even when nobody uses it. Because NEXUS maps weights read-only
from the model file, those pages can be handed back to the OS when the runtime is idle and read back from
the file on the next request. Other programs get the RAM back; the model still answers the same way. This does not
happen by itself while NEXUS Desktop is open, and it is not shown to work on Windows (section 6).

## 2. How it works
- Every HTTP request resets an idle clock (`activity_middleware`) and counts as in-flight work until its handler
  returns. That includes requests that use no model, such as `GET /health` and `GET /api/ps`. Every generation worker
  also counts as in-flight work while it runs (`busy()`, held by `request_cancel::CancelGuard`), which covers streamed
  answers whose body outlives the handler.
- A background task checks the clock (every idle/4, between 0.25 s and 5 s). After `NEXUS_IDLE_SUSPEND_SECS`
  (default 60 s) with **no request in flight** and none ended in that time, it calls `suspend_engine` for each loaded
  model, once per idle period. The idle period starts when the last work ENDS.
- Fixed 2026-12-13 (found by the `NTI-115` PC check): before, only a request's arrival counted, so a prompt that
  took longer than 60 s to read lost its weight pages in the middle of prefill (3 releases during 3 long requests
  in the PC log). Live check after the fix (cloud, Qwen2.5-Coder 1.5B Q4_K_M, `NEXUS_IDLE_SUSPEND_SECS=5`): no release
  during a 39.3 s request, one release in the 8 s after it ended
  ([`2026-12-13_142029Z_idle-suspend-fix_4c0b9a8`](../../HistoryTest/runs/2026-12-13_142029Z_idle-suspend-fix_4c0b9a8/RUN.md)).
- `suspend_engine` visits every tensor whose bytes live in a file mapping and releases the whole pages inside
  it (`neuro_elastic::release_pages`: `madvise(MADV_DONTNEED)` on Unix, `VirtualUnlock` on Windows).
- Residency is measured with `/proc/self/pagemap` on Linux (present bit), not `mincore`, which reports the
  OS page cache rather than this process.
- The next request faults the pages back in from the file (from the page cache when it is still warm).

The contract test (Linux, small F16 model) checks that weight pages were released, that only partial pages at tensor
edges stay, that the first token after waking comes within 25 ms, and that the tokens are the same as before.

## 3. How it is secure
| Threat | Control | Reference |
|---|---|---|
| Releasing a RAM buffer would turn weights into zeros | only file-backed tensors (`tensor_is_file_backed`), only whole pages inside each tensor | CWE-119, CWE-1188 |
| Idle models starving other programs of RAM | pages released after the idle time | CWE-400, NIST SC-6 |
| Bad configuration value | `NEXUS_IDLE_SUSPEND_SECS` accepts 0..=86400 seconds or a time with its unit (`10min`); other values, such as a size, keep 60 s with a warning | CWE-20, CWE-1284 |
| Releasing pages under a running request (every page faults back in mid-prefill) | in-flight counter; no suspension while any request or generation runs | CWE-400, NIST SC-6 |
| Lock contention with model loads | the checker uses `try_read` and skips a tick when the engine map is busy | CWE-833 |

## 4. How to use it
On by default in `nexus-runtime` servers. `NEXUS_IDLE_SUSPEND_SECS=300` waits five minutes;
`NEXUS_IDLE_SUSPEND_SECS=0` turns it off. `POST /v1/nexus/state/suspend-idle` (a management route) releases the pages of
every loaded model at once, without waiting, and reports the bytes per model. Library users call
`idle_suspend::suspend_engine(&engine)`.

## 5. Dependencies
None new (`libc` =0.2.191 was already pinned in `nexus-runtime`).

## 6. Limitations & known risks
- While NEXUS Desktop is open, the automatic release does not happen with the default of 60 s. The app asks the runtime
  for `/health` every 2 s (every 10 s in the background) and, while its window is visible, for `/api/ps` every 10 s, and
  each of these requests restarts the idle clock.
- Tensors transcoded into RAM at load, norm vectors and KV caches stay resident. For a usual `Q4_K_M` GGUF file that is
  most of the model. In the live check above, 141 of 339 tensors were used in place, 1800 MiB were transcoded into RAM,
  and each release gave back 176,128 bytes. Which types stay in the file is described in
  [direct-model-loading.md](direct-model-loading.md).
- Partial pages at tensor edges stay resident (large models lose almost nothing to this).
- Background loops that do not go through HTTP (passive training) do not reset the idle clock; they simply
  fault pages back in if they run.
- Residency is measured only on Linux. On Windows no archived run shows that memory is given back: the contract test
  released 0 bytes on a Windows PC
  ([`2026-12-08_100600Z_fourth-mode_8883a36`](../../HistoryTest/runs/2026-12-08_100600Z_fourth-mode_8883a36/RUN.md)) and
  has run on Unix only since then. The check with a large model on Windows is still open (FM-PC-XI-6).

## 7. Troubleshooting
- First answer after a long idle is slower: the pages come back from disk if the OS dropped them from its
  cache too. Raise `NEXUS_IDLE_SUSPEND_SECS` or set it to 0.

## 8. Test evidence
`cap421_idle_suspension_releases_weight_pages` in `crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`;
run [`2026-12-07_230545Z_fourth-mode-caps_dcb6566`](../../HistoryTest/runs/2026-12-07_230545Z_fourth-mode-caps_dcb6566/RUN.md).
