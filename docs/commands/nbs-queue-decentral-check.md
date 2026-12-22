# `nbs_queue_decentral_check.sh`: queue order, claim winner and draws from signed records (NBS-32/33)

`scripts/real/nbs_queue_decentral_check.sh` checks the `nexus-bench queue` commands `sign-job`, `sign-witness`,
`sign-claim`, `order`, `winner`, `verify` and `draw` (see [nexus-bench](nexus-bench.md), "Queue commands") with the
built binary and five separate throwaway keys: a submitter, two witnesses and two providers. It expects:

1. **Order:** a job with one independent witness still waits (the submitter's own witness does not count); with
   two it is placed at the second witness's time;
2. **Winner:** the live claim with the lowest SHA-256 rank wins, the script recomputes the rank in Python, and the
   same files give the same answer; the primary's key is excluded from the verify role, also when that key is
   typed in upper case; with `--permille 0` no draw wins; with `--admitted` only the listed key competes; expired
   claims never win;
3. **Tamper:** a claim changed after signing is refused by `queue verify` and skipped and counted by `winner`;
4. **Draw:** the ticket matches the published formula and each key gets one draw per result.

The script takes no flags and reads no variables of its own. It builds `nexus-bench` with cargo (so
`CARGO_TARGET_DIR` must be unset or `target`, because it runs `target/debug/nexus-bench`). Privileges: an ordinary
user. No network, no GPU, no model. Files are created owner-only (`umask 077`) in a temporary folder that is
removed on exit. It runs for about a second after the build. Exit code 0 and a last line
`PASS: nbs_queue_decentral_check`: pass; anything else: the failed assertion or a `FAIL:` line names the check.

```bash
bash scripts/real/nbs_queue_decentral_check.sh
CARGO_INCREMENTAL=0 bash scripts/real/nbs_queue_decentral_check.sh
bash scripts/real/nbs_queue_decentral_check.sh && bash scripts/real/nbs_tally_check.sh   # rules, then verdicts
```

Security: the check proves on the real binary that signatures are verified before any rule uses a record
(CWE-347), that order and winner are pure functions of the records (CWE-345), and that a key list is matched
whatever its letter case (CWE-178).

Test evidence: [`2026-12-22_121224Z_bench_a5d0512`](../../HistoryTest/runs/2026-12-22_121224Z_bench_a5d0512/RUN.md)
(pass); first run of the gate: `HistoryTest/runs/2026-12-22_074224Z_bench_ef0c79f/`.
