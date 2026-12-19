# Epoch claim worker pool (`BSL-5`)

Opt-in worker pool for row-sharded matvecs and head-split attention, from the
[Basalt optimizations plan](../roadmap/BASALT-OPTIMIZATIONS-PLAN.md). The claim protocol and spin-then-yield wait follow
Basalt's CPU pool (`pool.hpp`, `spin_wait.hpp`; MIT, Jesús Gulfo, commit `2b9ba7f`), reimplemented in Rust in
`crates/nexus-runtime/src/spin_pool_epoch.rs`. No code was copied. Credits: `CREDITS.md` §2, `NOTICE`.

## Overview

The default spin pool (`NEXUS_MATVEC_POOL=spin`, LAT-5) ends a job only when every task is done **and** no worker
still holds the job pointer. If the OS deschedules a worker between announcing itself and reading the job, the whole
token waits for it.

`NEXUS_MATVEC_POOL=epoch` ends a job when its **last task** is done. A late worker can no longer delay it, because it
cannot claim work from a job that has already ended.

Results are identical: the same closures run on the same task indices. Only which thread runs them changes.

## How it works

- **Head word.** One 64-bit atomic holds `epoch (32) | tasks (16) | next (16)`. Publishing a job stores the job
  pointer first, then the new head.
- **Claim.** A worker loads the head, then the pointer, and does a compare-and-swap from `h` to `h + 1`. Only a CAS
  that succeeds for the epoch it read lets it dereference the pointer. That job's caller cannot return before this
  task's `done` count lands, so the pointer is still valid.
- **Caller.** The caller runs tasks too, then waits only for `done == tasks`.
- **Waits.** Pure spinning for 50 µs, then `yield_now` on every check. After `NEXUS_POOL_SPIN_US` (default 2000 µs)
  an idle worker parks on a condition variable.
- Jobs with more than 65,535 tasks, busy pools, and nested calls fall back to the default path.

## How it is secure

- **Security Standards:** Enforces input/resource bounds (CWE-20, CWE-400) and least-privilege loopback execution (NIST SP 800-53 SI-10, OWASP ASVS L2).


| Threat | Control | Reference |
|---|---|---|
| Use after free of the job | Dereference only after a successful claim of the epoch that published it; the caller waits for every claimed task | CWE-416 |
| Endless busy wait | Spin, then yield, then park after a bounded window | CWE-400, CWE-835 |
| Task count overflow | 16-bit field; larger jobs use the fallback | CWE-190 |
| A panicking task hanging the pool | Panics are caught and the task still counts as done | CWE-248 |
| Too many threads | Thread count bounded by `MATVEC_MAX_THREADS` | CWE-400 |

The only `unsafe` block is the pointer dereference, with a `SECURITY:` comment giving the argument above.

## How to use it

```sh
NEXUS_MATVEC_POOL=epoch nexus-runtime serve --models-dir ~/models --port 11500
# shorter idle window (less idle CPU, slower wake-up)
NEXUS_MATVEC_POOL=epoch NEXUS_POOL_SPIN_US=500 nexus-runtime serve ...
```

## Dependencies

Rust standard library only. No new crates. CVE check: not applicable, 2026-12-13.

## Limitations & known risks

- The gain comes from descheduled workers, which are rare on an idle machine and common on a busy one or with SMT.
  Results: [plan status](../roadmap/BASALT-OPTIMIZATIONS-PLAN.md#9-build-status). The PC check is `BSL-PC-1`.
- Off by default. It becomes a default only after the plan's gate.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Warning "unknown NEXUS_MATVEC_POOL" | Typo | Use `spin`, `epoch`, `rayon` or `off` |
| High idle CPU | Workers spin/yield for `NEXUS_POOL_SPIN_US` after each job | Lower `NEXUS_POOL_SPIN_US` |
| No change in speed | Machine was idle; nothing was descheduled | Expected; test under load or on the PC |
