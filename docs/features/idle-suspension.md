# Idle suspension of model weights (fourth mode CAP-421)

Added 2026-12-07. Code: `crates/nexus-runtime/src/idle_suspend.rs`; wired in `serve_runtime` and the router
(`server.rs`).

## 1. Overview
A loaded model keeps its weight pages in RAM even when nobody uses it. Because NEXUS maps weights read-only
from the model file, those pages can be handed back to the OS when the runtime is idle and read back from
the file on the next request. Other programs get the RAM back; the model still answers the same way.

## 2. How it works
- Fixed 2026-12-26: only requests that make the runtime work count as use. NEXUS Desktop asks for the loaded models and
  the health every few seconds (`GET`), and each question used to restart the 60 s, so the pages were never released while
  the desktop was open. `GET`, `HEAD` and `OPTIONS` no longer count.
- Every other HTTP request resets an idle clock (`activity_middleware`) and counts as in-flight work until its handler
  returns. Every generation worker also counts as in-flight work while it runs (`busy()`, held by
  `request_cancel::CancelGuard`), which covers streamed answers whose body outlives the handler.
- A background task checks the clock (every idle/4, between 0.25 s and 5 s). After `NEXUS_IDLE_SUSPEND_SECS`
  (default 60 s) with **no request in flight** and none ended in that time, it calls `suspend_engine` for each loaded
  model, once per idle period. The idle period starts when the last work ENDS.
- Fixed 2026-12-13 (found by the `NTI-115` PC check): before, only a request's arrival counted, so a prompt that
  took longer than 60 s to read lost its weight pages in the middle of prefill (3 releases during 3 long requests
  in the PC log). Live check after the fix (cloud, 1.5B, `NEXUS_IDLE_SUSPEND_SECS=5`): no release during a 39 s
  request, one release 5 s after it ended.
- `suspend_engine` visits every tensor whose bytes live in a file mapping and releases the whole pages inside
  it (`neuro_elastic::release_pages`: `madvise(MADV_DONTNEED)` on Unix, `VirtualUnlock` on Windows).
- Residency is measured with `/proc/self/pagemap` on Linux (present bit), not `mincore`, which reports the
  OS page cache rather than this process.
- The next request faults the pages back in from the file (from the page cache when it is still warm).

Measured in a development run of the contract test with `--nocapture` (debug build, small F16 model; the archived run asserts the bounds but does not print the figures): 266,240 bytes of weight pages mapped
before, 151,552 after (the rest are partial pages at the edges of 21 small tensors, which are never
released), wake to first token 3.95 ms, same tokens as before suspension.

## 3. How it is secure
| Threat | Control | Reference |
|---|---|---|
| Releasing a RAM buffer would turn weights into zeros | only file-backed tensors (`tensor_is_file_backed`), only whole pages inside each tensor | CWE-119, CWE-1188 |
| Idle models starving other programs of RAM | pages released after the idle time | CWE-400, NIST SC-6 |
| Bad configuration value | `NEXUS_IDLE_SUSPEND_SECS` accepts 0..=86400; other values keep 60 s | CWE-20 |
| Releasing pages under a running request (every page faults back in mid-prefill) | in-flight counter; no suspension while any request or generation runs | CWE-400, NIST SC-6 |
| Lock contention with model loads | the checker uses `try_read` and skips a tick when the engine map is busy | CWE-833 |

## 4. How to use it
On by default in `nexus-runtime` servers. `NEXUS_IDLE_SUSPEND_SECS=300` waits five minutes;
`NEXUS_IDLE_SUSPEND_SECS=0` turns it off. Library users call `idle_suspend::suspend_engine(&engine)`.

## 5. Dependencies
None new (`libc` =0.2.191 was already pinned in `nexus-runtime`).

## 6. Limitations & known risks
- Tensors transcoded into RAM at load, norm vectors and KV caches stay resident.
- Partial pages at tensor edges stay resident (large models lose almost nothing to this).
- Background loops that do not go through HTTP (passive training) do not reset the idle clock; they simply
  fault pages back in if they run.
- Residency is measured only on Linux; Windows residency is PC check FM-PC-XI-6.

## 7. Troubleshooting
- First answer after a long idle is slower: the pages come back from disk if the OS dropped them from its
  cache too. Raise `NEXUS_IDLE_SUSPEND_SECS` or set it to 0.

## 8. Test evidence
`cap421_idle_suspension_releases_weight_pages` in `crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`;
run [`2026-12-07_230545Z_fourth-mode-caps_dcb6566`](../../HistoryTest/runs/2026-12-07_230545Z_fourth-mode-caps_dcb6566/RUN.md).
