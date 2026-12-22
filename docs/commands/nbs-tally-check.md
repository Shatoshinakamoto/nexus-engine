# `nbs_tally_check.sh`: verdicts and standing from public records (NBS-33)

`scripts/real/nbs_tally_check.sh` checks `nexus-bench queue tally` (see [nexus-bench](nexus-bench.md), "Queue
commands") with the built binary. It signs one job, five providers' 100-item GSM8K results and the re-run claims of
two checkers, of a helper of the cheating provider and of that provider itself, with throwaway keys and real
verification draws, then expects:

1. a re-run with 2 of 100 items different confirms a result; two matching re-runs reject a made-up 95 % result, the
   producer is struck and one of the re-runs stands instead (`replaced_by`); one objector alone, and two re-runs
   that disagree with the result and with each other, give `disputed` and strike nobody; a result nobody re-ran is
   `unchecked`;
2. a producer checking itself, a key that is not admitted and a verify claim with a draw for another result give
   no vote (`unused_claims` is 3);
3. whom a peer admits changes its own verdict: with the cheat's helper admitted the rejection becomes a dispute; a
   producer key the peer does not admit is no voice for its own result, so that key plus one admitted helper
   strike nobody; a peer that admits both the cheat and its helper sees the wrong result confirmed and the honest
   checker struck (the stated limit of the rule);
4. tolerance 1000 turns the 2-item difference into a dispute; a claim changed after signing is skipped and counted
   (`skipped_unverified`) and its vote is gone; tolerance 1001 stops the command (exit 1).

| Variable | Required | Meaning |
|---|---|---|
| `NEXUS_BENCH_BIN` | no | built `nexus-bench`; built with cargo when unset |
| `CARGO_TARGET_DIR` | no | where cargo puts the build when `NEXUS_BENCH_BIN` is unset (default `target`) |

The script takes no flags. Privileges: an ordinary user. No network, no GPU, no model. Everything is written to a
temporary owner-only folder that is removed on exit; the keys are throwaway. It runs for a few seconds. Exit code 0
and a last line `PASS: nbs_tally_check`: pass; anything else: the Python assertion names the failed check.

```bash
bash scripts/real/nbs_tally_check.sh
NEXUS_BENCH_BIN=target/debug/nexus-bench bash scripts/real/nbs_tally_check.sh
CARGO_TARGET_DIR=/tmp/nbs-target bash scripts/real/nbs_tally_check.sh
```

Security: the check proves the vote rules of CWE-345 (admitted keys only, never the producer, two matching runs for
a rejection or a strike) and CWE-347 (a tampered claim and a foreign draw are refused) on the real binary.

Test evidence: [`2026-12-22_121223Z_bench_a5d0512`](../../HistoryTest/runs/2026-12-22_121223Z_bench_a5d0512/RUN.md) (pass).
