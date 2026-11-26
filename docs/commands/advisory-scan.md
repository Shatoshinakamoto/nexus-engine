# `advisory-scan.py` — lockfile advisory, KEV and secret scan (`UNX-SEC-11`)

[`scripts/advisory-scan.py`](../../scripts/advisory-scan.py) is the security scan of page 09 task
`UNX-SEC-11`: for every lockfile in the repository it

1. **Advisory scan** — every pinned package against the GitHub Advisory Database
   (`gh api /advisories`, `affects=name@version`, so only advisories that touch the pinned
   version are returned). Results are cached in `scripts/data/advisory-cache.json` and
   re-checked when older than `--max-age-days` (default 30). Withdrawn advisories are
   labelled `WITHDRAWN` in the verdict.
2. **Known-exploited check** — the CVE ids of the advisories against the CISA KEV snapshot
   `scripts/data/kev-snapshot.json` (`--refresh-kev` fetches it online). Without a snapshot
   the verdict is logged as *skipped*, never as passed.
3. **Secret scan** — URL-embedded credentials, vendor token shapes and private-key blocks in
   the lockfile text. Reports carry line numbers and pattern names only, never matched text
   (`CWE-200`).

Every run appends a section to [`docs/qa/advisory-scan-log.md`](../qa/advisory-scan-log.md)
with the date, the targets, and the verdicts — the task's Done-when.

## Usage

```bash
python3 scripts/advisory-scan.py                 # live scan (gh + cache) and log
python3 scripts/advisory-scan.py --offline       # cache only; live-dependent verdicts named
python3 scripts/advisory-scan.py --refresh-kev   # refresh the KEV snapshot (needs network)
python3 scripts/advisory-scan.py --strict        # exit 1 on any finding (for CI)
```

Exit codes: `0` clean (or findings without `--strict`), `1` findings with `--strict`,
`2` usage or environment error.

## First run (2026-11-26)

9 lockfiles, 795 unique packages, all queried live against the Advisory Database in ~45 s
(cached afterwards). Two advisories found, both triaged:

| Package | Advisory | Verdict |
|---|---|---|
| `cargo|glib 0.18.5` (claude-rust + the two deprecated desktop lockfiles) | GHSA-wrw7-89jp-8q8g (RUSTSEC-2024-0429, unsound `VariantStrIter` iterators) | Accepted risk, already documented: Tauri 2.12.7 pins gtk 0.18 → glib 0.18.5, and the unsound function is not called in this build ([`claude-rust/Cargo.toml`](../../claude-rust/Cargo.toml) comment, [`SECURITY-LOG.md`](../SECURITY-LOG.md)) |
| `npm|picomatch 4.0.7` (claude-ui) | GHSA-fc5q-39xc-vjpf (CVE-2026-112366, ReDoS) | Withdrawn advisory — retracted upstream; no action, the pin stays |

KEV check: skipped (no snapshot; `--refresh-kev` on a networked machine). Secret scan: clean.

Tests: [`tests/test_advisory_scan.py`](../../tests/test_advisory_scan.py) covers the parsers,
the id strictness (injection strings never reach an API argument), the secret patterns
(locations, never content), the discovery skip list and the KEV matcher.
