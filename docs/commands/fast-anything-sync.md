# `fast_anything_sync.py` — keep the fast-anything fork in step with upstream (`NTI-39`)

[`scripts/vendor/fast_anything_sync.py`](../../scripts/vendor/fast_anything_sync.py) maintains NEXUS's vendored copy
of [fast-anything](../features/fast-anything.md) in `third_party/fast-anything/`, pinned in
`third_party/fast-anything.UPSTREAM.json`.

## Synopsis

```
python3 -I scripts/vendor/fast_anything_sync.py status
python3 -I scripts/vendor/fast_anything_sync.py apply [--ref REF]
python3 -I scripts/vendor/fast_anything_sync.py verify
python3 -I scripts/vendor/fast_anything_sync.py test
```

Privileges: an ordinary user (it writes only inside the checkout and a temporary folder). Never run it as root.
`-I` (isolated mode) keeps Python from importing modules from the current folder or user site.

## Sub-commands and options

| Sub-command / option | Argument | Default | What it does | Security notes |
|---|---|---|---|---|
| `status` | — | — | Prints the pinned commit, upstream HEAD, and each lock patch (applied, or no longer needed). Changes nothing. | Read-only `git ls-remote`; no credentials (`GIT_TERMINAL_PROMPT=0`). |
| `apply` | — | — | Downloads one upstream commit, unpacks it with path checks, applies `LOCK_PATCHES`, writes the SHA-256 manifest and pin, replaces `third_party/fast-anything/`, and lists every added, removed, changed and patched file. **Never commits.** | Review the printed list and `git diff` before committing. A failed lock patch leaves the tree unchanged. |
| `apply --ref REF` | commit hash, tag or branch | `HEAD` | Which upstream commit to vendor. | Allow-listed pattern `^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$`, `..` refused (CWE-20/CWE-88). Prefer a full commit hash for reproducible pins. |
| `verify` | — | — | Re-hashes every vendored file against the manifest; lists mismatches, additions and removals. A mismatch that disappears when CRLF is turned into LF is marked "line endings only" and the re-checkout command is printed (a Windows checkout made before `.gitattributes` got `third_party/fast-anything/** -text`, 2026-12-13). | Detects hand edits and tampering (NIST SI-7); the hint keeps people from re-pinning a tree git converted. |
| `test` | — | — | `cargo build --locked` and `cargo test --locked --no-fail-fast` in the fork, with `CARGO_TARGET_DIR=target/fast-anything`. | `--locked`: the lockfile is used exactly as pinned (and patched). Runs upstream's build scripts and tests as your user. |

Constants (in the script, reviewed like code): `UPSTREAM_URL` (`https://github.com/EL4CTEO/fast-anything`),
`EXCLUDE_PREFIXES` (`.github/`, `docs/assets/`), `EXCLUDE_PARTS` (`__pycache__`), size caps (64 MiB, 5,000 files),
and `LOCK_PATCHES`.

### `LOCK_PATCHES`

Security bumps of dependencies pinned in the fork's `Cargo.lock`, re-applied after every sync while upstream still
pins an affected version:

| Crate | Lowest safe | Advisories | Added | Why |
|---|---|---|---|---|
| `serde_json` | 1.0.157 | RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659 | 2026-12-12 (NTI-39 thread) | upstream `b72f9e1` pins 1.0.154: RawValue validation bypass, stack overflow on crafted input, UB on `bool` map keys with non-ASCII keys |

Each applied patch is recorded in the pin file under `patches` with the upstream and patched SHA-256 of
`Cargo.lock`. Remove an entry once `status` says it is no longer needed. Only `Cargo.lock` may change; anything else
makes `apply` stop.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | `status`: up to date; `apply`/`verify`/`test`: success |
| 1 | `status`: behind upstream; `verify`: mismatch; `test`: build or tests failed |
| 2 | usage or environment error (bad ref, clone failed, upstream unreachable, lock patch failed, nothing vendored) |

## Environment

No variables are required. `git` follows the session's normal proxy and CA settings; TLS verification is never
turned off. `apply` needs `cargo` (and crates.io) only when a lock patch is due.

## Examples

```sh
# Is the fork behind?
python3 -I scripts/vendor/fast_anything_sync.py status
# Update to upstream HEAD, test, review, commit
python3 -I scripts/vendor/fast_anything_sync.py apply
python3 -I scripts/vendor/fast_anything_sync.py test
git diff --stat -- third_party/
# Re-vendor exactly the pinned commit (e.g. after a hand edit was found)
python3 -I scripts/vendor/fast_anything_sync.py apply --ref b72f9e1af7571d3150bc01cde26d8c3db23b021e
```

Archive each run with `scripts/history_test.py run --area fast-anything-vendor ...`.

## Related

- [features/fast-anything.md](../features/fast-anything.md)
- [commands/nexus.md](nexus.md#nexus-fast-nti-40) (`nexus fast`)
- `scripts/research/fast_anything_nexus_e2e.sh` (plumbing test with a mock model) and
  `scripts/research/osv_cargo_lock.py` (OSV.dev check of one `Cargo.lock`)
