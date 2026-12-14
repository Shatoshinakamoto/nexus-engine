# Notes for 2026-12-13_051206Z_browser-agent-gate_7a213c9

## 2026-12-13 05:52 UTC

How to read this run (2026-12-13 05:56Z). Pass 1 is complete and VALID as the NTI-87 held-out result: 6 of 10 (needs 8; not met). Failures: careers (guessed /jobs and answered 'not found'), gift (went back and forth between /products?page=2 and ?page=3 until the step budget; the repeat note only catches the same action twice in a row, not a cycle), cheapest-page2 and ship-abroad (step budget). Pass 2 was STOPPED by the operator after 2 tasks (exit 101 comes from that stop) because the NTI-77 part of this gate cannot work as written: the test starts a new local site for each pass on a new random port, while the route memory keys pages by host:port and tasks by their start URL, so nothing learned in pass 1 can match in pass 2 (replayed stayed 0). The NTI-77 result of this run is therefore INVALID; the test is fixed to keep one site for both passes and the gate is run again in a new run.
