# Secret-scan ignore list (`.gitleaksignore`)

**What this is.** A list of [gitleaks](https://github.com/gitleaks/gitleaks) findings that were reviewed and are
not secrets. It lives at the repository root, [`.gitleaksignore`](../../.gitleaksignore). gitleaks reads it from the
folder it is started in (its `--gitleaks-ignore-path`, default `.`), so scans must be started from the repository
root, as every scan in [`HistoryTest/`](../../HistoryTest/README.md) is. No product code reads it.

**Format.** One finding fingerprint per line; lines that start with `#` are comments. With `gitleaks detect
--no-git` (or `gitleaks dir`) a fingerprint is `<file>:<rule id>:<line>`; scans of git history (`gitleaks git`)
report `<commit>:<file>:<rule id>:<line>`, and an entry written without the commit matches that finding in every
commit. An entry hides only that rule on that line of that file: every other rule still applies to the line, and
every rule still applies to the rest of the file.

```text
# comment
claude-rust/parity/fixtures.json:generic-api-key:10
```

**Who approves changes.** The project owner, in a reviewed pull request. Add an entry only for a finding that is
provably not a secret (a fake value made for a test, a hash, an example), never to get past a real key: a real key
is removed from the code and the history, and rotated. When you add an entry, add a row below with the date, the
finding, why it is not a secret and who asked for it. Remove an entry when the line it names changes meaning; run
the scan without the file (`--gitleaks-ignore-path /nonexistent`) to see every finding again.

**Risks.** A fingerprint names a whole line. On a long generated line, a real secret pasted into the same line under
the same rule would be hidden too, so entries for generated files must point at data that comes only from the
generator. The ignore file does not stop other scanners (GitHub secret scanning, pre-commit hooks) from reporting
the same text.

## Entries

| Entry | Added | Requested by | Why it is not a secret |
|---|---|---|---|
| `claude-rust/parity/fixtures.json:generic-api-key:10` | 2026-11-23 | NEXUS Desktop redesign (Rust port), parity fixtures | Line 10 is the `redact` section of the generated parity fixtures: inputs such as `passwd=x` followed by generated characters, made by [`claude-rust/parity/generate-fixtures.ts`](../../claude-rust/parity/generate-fixtures.ts) from a fixed seed to check that the Rust redactor removes the same values as the TypeScript one. gitleaks's `generic-api-key` rule matches two of them (`passwd=…`, reported redacted). The file is regenerated, never edited by hand, and `--check` fails when it differs from the generator. |

## Verify

```sh
# From the repository root. The commits of the branch: expect "no leaks found".
gitleaks git --no-banner --redact --log-opts="origin/main..HEAD"
# The same without the ignore list: only the reviewed finding on line 10 of the fixtures appears.
gitleaks git --no-banner --redact --log-opts="origin/main..HEAD" --gitleaks-ignore-path /nonexistent
```

Scan commits or a fresh clone rather than the working folder: `gitleaks detect --no-git --source claude-rust` also
reads the git-ignored build output in `claude-rust/target/`, where generated build files can match gitleaks rules.
