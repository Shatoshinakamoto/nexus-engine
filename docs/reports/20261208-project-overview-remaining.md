# NEXUS Engine: what is done and what remains (2026-12-08)

A short, plain-language overview for the owner. Numbers come from the generated census
([MASTER-ROADMAP-TOTALS.txt](../roadmap/MASTER-ROADMAP-TOTALS.txt), regenerated from the plans on main on 2026-12-08
after merge `4ca1ab1d`, including the new `.dbrt` plan) and the plan files themselves. A "done" in a plan is its author's claim; the census separately counts what was
independently verified. Nothing here is a new measurement except the `.dbrt` store benchmark linked at the end.

## 1. The big picture in one table

| Area | Done (claimed) | Still open | Notes |
|---|---|---|---|
| Feature plans (NRT, NFL, RCR, NNS, OGEC, MPI, MPX, SWM, NT, SWP, MDC, ALR, DRV/BENCH/DIAG, DEV/CLI, RTM, LAT, CWF, DOC, QAH) | 254 of 403 rows | 71 partial, 78 not started (13 of them the new `.dbrt` rows) | Largest open plans: runtime methods (16), sweep modes (16), multi-GPU (19, parked), alternative runtimes (12, parked), Rubik's Cube runtime (12), native runtime (10), storage/diagnostics (10) |
| Universal `.nxm` backlog (UNX) | 181 of 191 | 10 partial | Close to finished; the rest needs PC runs or owner decisions |
| UNX parity map (backends, desktop) | 70 of 181 | 105 partial, 6 unmarked | Mostly "built in cloud, needs real-hardware proof" |
| NXLLM roadmap | 53 of 63 | 10 | Phase-6 items that need real models on the PC |
| Fourth mode capability catalog (`CAP-001`..`CAP-16860`) | 11,053 of 16,860 ticked by contract tests (FM-V) | 5,807 | Paused by the owner; Domain XIV (developer APIs) and hardware rows are most of the rest |
| Release checklists | 72 of 87 | 15 | v0.1.0 tag is the owner's call |
| Single PC pass ([list](../qa/single-pc-pass-2026-12.md)) | 0 of 71 | 71 checks | One local pass of everything built in the cloud (desktop window, GPU, big models, live P2P) |
| Independently verified | 3 entries | 18,219 entries are claims only | The PC pass is what moves claims to verified |

So the honest summary is that **most planned code exists, very little of it is verified on real hardware yet.** The
single PC pass is now the most valuable next step for the existing work.

## 2. What is parked on purpose

* Alternative language runtimes (ALR-1..12) and GPU multi-device work (MDC-5..19): parked by the owner on 2026-12-02.
* Fourth mode remaining 5,807 CAP rows: paused by the owner (other threads were still ticking rows on 2026-12-08).
* GitHub Actions: ignored by the owner (2026-12-07); a local CI run is an optional PC-pass item.

## 3. New: `.dbrt` and the category database (2026-12-07/08)

Already on main:

* `.dbrt` as a NEXUS model container (`dbrt-nexus-v1`): every architecture the engine runs, lossless both ways.
* Desktop conversion to `.dbrt` and repacking between `.nexus`, `.nxm` and `.dbrt`.
* `nexus-catdb`: category > sub-category routing, routed context into chats, exact teach/forget, a research cache
  so a link is never read twice. Off by default.
* PC checks DBC-PC-1..4 (desktop window) are on the single PC pass list.

Still open (plan: [DBRT-ARCHITECTURE-PLAN.md](../roadmap/DBRT-ARCHITECTURE-PLAN.md), ids `DBA-*`):

* Confidence-gated routing and tiered (hot / warm / archive) category partitions, the owner's Ledger-SQLite idea.
* The store engine choice, now backed by a measured benchmark of ten engines
  ([results](../research/dbrt-store-benchmark.md)).
* Running MoE experts straight from `.dbrt` extents (only the experts a token routes to are read), the classifier
  kind executor in Rust, export of catdb to `dbrt-cnb-tree-v1`.
* Later and speculative: per-category adapters, self-training from the research cache, public read-only database-model
  endpoints, and a database-server model runtime.

## 4. Suggested order

1. Run the single PC pass (turns cloud claims into verified results).
2. Build the `.dbrt` items the benchmark supports (DBA-1..DBA-6), all opt-in.
3. Finish the near-complete plans (UNX 10 partial, NXLLM 10, release 15).
4. Larger open plans in the owner's priority order (native runtime, runtime methods, sweep modes, Rubik's Cube).
5. Reopen parked work (fourth mode, GPU, ALR) only when the owner says so.
