# Secret-scan ignore list (`.gitleaksignore`)

**What this is.** A list of [gitleaks](https://github.com/gitleaks/gitleaks) findings that were reviewed and are
not secrets. It lives at the repository root, [`.gitleaksignore`](../../.gitleaksignore). No product code reads it.

**What reads it.** gitleaks 8.30.1 reads ignore entries from two places and uses both (`cmd/root.go`):

- the path given with `--gitleaks-ignore-path` (`-i`): a file, or a folder that holds a `.gitleaksignore`. The
  default is `.`, the folder gitleaks is started in.
- the folder it scans: the repository folder for `gitleaks git` (default `.`), the given folder for
  `gitleaks dir <folder>`. gitleaks reads `<that folder>/.gitleaksignore` whatever `--gitleaks-ignore-path` says.

Start scans from the repository root, as every scan in [`HistoryTest/`](../../HistoryTest/README.md) is, so that
the list applies both to scans of the commits and to folder scans such as `gitleaks dir claude-rust/parity`.

**Format.** One finding fingerprint per line; lines that start with `#` are comments. With `gitleaks dir` (or
`gitleaks detect --no-git`) a fingerprint is `<file>:<rule id>:<line>`; scans of git history (`gitleaks git`)
report `<commit>:<file>:<rule id>:<line>`. gitleaks checks the fingerprint without the commit first
(`detect/detect.go`), so an entry written without the commit hides that finding in every commit: the entry below
hides line 10 of the fixtures both in ddec7f5, which added the file, and in 4eeb097, which changed that line
([`2026-11-23_201231Z_security-scan_0a5d877`](../../HistoryTest/runs/2026-11-23_201231Z_security-scan_0a5d877/RUN.md)).
An entry hides only that rule on that line of that file: every other rule still applies to the line, and every rule
still applies to the rest of the file.

```text
# comment
claude-rust/parity/fixtures.json:generic-api-key:10
```

**Who approves changes.** The project owner, in a reviewed pull request. Add an entry only for a finding that is
provably not a secret (a fake value made for a test, a hash, an example), never to get past a real key: a real key
is removed from the code and the history, and rotated. When you add an entry, add a row below with the date, the
finding, why it is not a secret and who asked for it. Remove an entry when the line it names changes meaning.

**Seeing every finding again.** `--gitleaks-ignore-path /nonexistent` turns the list off only when the scanned
folder holds no `.gitleaksignore` of its own, as in `gitleaks dir claude-rust/parity`. A scan of the commits scans
the repository folder, which holds the list, so it still hides the entries there. Scan a clone made without a
checkout instead: it has the same commits but no working files, so no `.gitleaksignore` (see Verify).

**Risks.** A fingerprint names a whole line. On a long generated line, a real secret pasted into the same line under
the same rule would be hidden too, so entries for generated files must point at data that comes only from the
generator. An entry without a commit also hides that rule on that line in every later commit, so remove it as soon
as the line stops holding generated test data. The ignore file does not stop other scanners (GitHub secret
scanning, pre-commit hooks) from reporting the same text.

## Entries

| Entry | Added | Requested by | Why it is not a secret |
|---|---|---|---|
| `claude-rust/parity/fixtures.json:generic-api-key:10` | 2026-11-23 | NEXUS Desktop redesign (Rust port), parity fixtures | Line 10 is the `redact` section of the generated parity fixtures: inputs such as `passwd=x` followed by generated characters, made by [`claude-rust/parity/generate-fixtures.ts`](../../claude-rust/parity/generate-fixtures.ts) from a fixed seed to check that the Rust redactor removes the same values as the TypeScript one. gitleaks's `generic-api-key` rule matches two of them (`passwd=…`, reported redacted). The file is regenerated, never edited by hand, and `--check` fails when it differs from the generator. |
| `claude-rust/core/src/updates.rs:generic-api-key:338` | 2026-11-24 | NEXUS Desktop in-app update feed (plan section 10.4) | Line 338 is test input in `a_check_cleans_feed_text_and_offers_only_a_valid_version`: release notes containing a made-up `token=` value (twelve letters and digits), placed there on purpose to check that secret-like feed text is masked before the window sees it. It is not a credential for anything. If the line moves, update the entry (the ignore-list check fails otherwise). |
| `140657373d6a28bdfa5ef2c796675bea6fe3ee05:docs/files/gitleaks-ignore.md:generic-api-key:51` | 2026-11-24 | Same review | In commit 1406573 the row above quoted that made-up test value word for word, so gitleaks matched this page too. The row no longer quotes it (fixed in the next commit); this entry names only that one commit, so a real key added to this page later is still reported. |
| `1164bd86796f36bc53d9c036b5b4a330b89e9808:packages/mcp-gateway/tests/version.test.ts:generic-api-key:22` | 2026-11-24 | Desktop plan PR 6 (gateway `--version` tests) | In commit 1164bd8, line 22 of the new gateway version test set `NEXUS_MCP_GATEWAY_TOKEN` to a made-up 32-character test value (the hex digits counted twice) for a gateway that is never started with it. It is not a credential for anything. This entry names only that one commit. |
| `b92147916b6ea12fc7b8d7fdd214f181496aea7d:packages/mcp-gateway/tests/version.test.ts:generic-api-key:23` | 2026-11-24 | Same review | The first fix in commit b921479 built the same made-up value from a shorter literal, which still matched. Since the commit after it the test draws a fresh random token with `randomBytes(16)` at run time, so no key-like literal is left in the file; this entry names only commit b921479. |
| `HistoryTest/runs/2026-12-12_183929Z_lmstudio-sdk_d18d327/results/gate-report.json:generic-api-key:98` | 2026-12-12 | Native tools plan, `NTI-79` gate (thread "Plan native tools and integrations for NEXUS") | Line 98 of the archived gate report is `"modelKey": "qwen2.5-1.5b-instruct-q4_k_m"`: the public file name of the Qwen2.5 model the SDK examples used, under the SDK's field name `modelKey`. gitleaks's `generic-api-key` rule reads "key" plus a long value as a key. The management token of that run was never written to the run folder (checked by searching the run for it). Run folders are append-only, so the line never changes. |
| `HistoryTest/runs/2026-12-12_203534Z_nexus-pack_c8b35af/RUN.md:generic-api-key:11` and `HistoryTest/runs/2026-12-12_203612Z_nexus-pack_da37df9/RUN.md:generic-api-key:11` | 2026-12-12 | Native tools plan, `NTI-73` gate (thread "Plan native tools and integrations for NEXUS") | Line 11 of both RUN.md files is the plain-words description of the gate, which names the three tokenizer families followed by a colon and the public Qwen2.5 model name. gitleaks's `generic-api-key` rule reads the word "token" (inside "tokenizer") followed by a long model name as a key. The text names public model files only; the runs used no key (the runtime ran without `NEXUS_API_KEY`). Run folders are append-only, so the lines never change. |
| `HistoryTest/runs/2026-12-13_030001Z_explain-outline-parity_7301dcc/results/parity.fmiG/fa5f6c72.patch:generic-api-key:1978` | 2026-12-13 | Native tools plan, `NTI-108` parity run (thread "Plan native tools and integrations for NEXUS") | The run keeps the study diff of commit `fa5f6c72` (NTI-84). Line 1978 is a planted FAKE key from that commit's own test fixture (`scripts/research`, built from string pieces so the source itself is not flagged); the patch shows the pieces on one line. It was never a real key. |
| `HistoryTest/runs/2026-12-22_175351Z_runtime_45dc2be/logs/output.log:generic-api-key:2013` | 2026-12-22 | Community sharing hub, record of the runtime tests (thread "Plan decentralized community sharing hub") | Line 2013 is the answer header `x-nexus-verified-proof` of a test server, printed by a test that stopped because the cloud drive was nearly full. The value after `key=` is the **public** key with which anyone checks the header's signature (`identity_proof` in [`fourth_mode_assurance.rs`](../../crates/nexus-runtime/src/fourth_mode_assurance.rs) writes `public_key_hex()`); the runtime sends it with every answer. gitleaks's `generic-api-key` rule reads "key" plus a long value as a key. Run folders are append-only, so the line never changes. |
| `HistoryTest/runs/2026-12-26_141411Z_runtime_909f86b/logs/output.log:generic-api-key:5940` | 2026-12-26 | Easy-to-use interfaces, record of the runtime tests (thread "Redesign NEXUS apps for easy use") | Line 5940 is the same header as in the row above, printed by the same test for the same reason (the cloud drive was nearly full). The value after `key=` is the **public** key of a key pair that the test server makes at its start, so nothing can be signed with it. |
| `HistoryTest/runs/2026-12-26_142417Z_runtime_e692ed2/logs/output.log:generic-api-key:4909` | 2026-12-26 | LoRA training service, record of the whole runtime package (thread "Plan autonomous decentralized distillation training") | The same answer header `x-nexus-verified-proof` as in the row above, again printed by a test that stopped because the cloud drive was nearly full. The value after `key=` is the test server's **public** key (an uncompressed P-256 point); no private key is printed. Run folders are append-only, so the line never changes. |
| `HistoryTest/runs/2026-12-26_174333Z_lora-service_d615c74/logs/output.log:generic-api-key:1949` | 2026-12-26 | The same thread, record of an invalid runtime run (too little free disk) | The same answer header `x-nexus-verified-proof`: `key=` is the public half of a test server's throwaway P-256 key, printed by a failed assertion. No private key is in the log |

## Verify

```sh
# From the repository root. The commits of the branch: expect "no leaks found".
gitleaks git --no-banner --redact --log-opts="origin/main..HEAD"
# The parity folder with the list: expect "no leaks found".
gitleaks dir --no-banner --redact claude-rust/parity
# The same without the list: expect 2 findings, both claude-rust/parity/fixtures.json:generic-api-key:10.
gitleaks dir --no-banner --redact --gitleaks-ignore-path /nonexistent claude-rust/parity
# The commits without the list, in a clone without a checkout (no .gitleaksignore in the scanned folder): expect
# only the reviewed entries above (at 0a5d877: fixtures.json twice in ddec7f5 and twice in 4eeb097; since
# 2026-11-24 also claude-rust/core/src/updates.rs:generic-api-key:338 in 3489f58).
tmp="$(mktemp -d)"
git clone --quiet --no-checkout --shared . "$tmp/clone"
gitleaks git --no-banner --redact --gitleaks-ignore-path /nonexistent \
  --log-opts="$(git rev-parse origin/main)..$(git rev-parse HEAD)" "$tmp/clone"
rm -rf -- "$tmp"
```

`--shared` lets the clone read the repository's objects instead of copying them; the clone is only read, and
removing it does not touch the repository. Scan commits or such a clone rather than the working folder:
`gitleaks detect --no-git --source claude-rust` also reads the git-ignored build output in `claude-rust/target/`,
where generated build files can match gitleaks rules.

## Test evidence

| Check | Runs |
|---|---|
| The branch's commits with the list: no leaks (20 commits at 0a5d877; 18 at 4eeb097) | [`2026-11-23_200014Z_security-scan_0a5d877`](../../HistoryTest/runs/2026-11-23_200014Z_security-scan_0a5d877/RUN.md), [`2026-11-23_192235Z_security-scan_4eeb097`](../../HistoryTest/runs/2026-11-23_192235Z_security-scan_4eeb097/RUN.md) |
| The commits with and without the list, in a clone without a checkout: none with it; without it 4, all the entry (2 in ddec7f5, 2 in 4eeb097) | [`2026-11-23_201231Z_security-scan_0a5d877`](../../HistoryTest/runs/2026-11-23_201231Z_security-scan_0a5d877/RUN.md) |
| The parity folder with the list (no leaks) and without it (2 findings, both the entry) | [`2026-11-23_200151Z_security-scan_0a5d877-2`](../../HistoryTest/runs/2026-11-23_200151Z_security-scan_0a5d877-2/RUN.md), [`2026-11-23_200152Z_security-scan_0a5d877`](../../HistoryTest/runs/2026-11-23_200152Z_security-scan_0a5d877/RUN.md) |
| First check of the commits without the list, which did not turn the list off (kept as fail, with a note) | [`2026-11-23_200018Z_security-scan_0a5d877`](../../HistoryTest/runs/2026-11-23_200018Z_security-scan_0a5d877/RUN.md) |
| The two gateway test-token entries (2026-11-24): failed checks at 6711dc3 and b921479, kept with notes, then the check with both entries passed at dfa975f | [`2026-11-24_090902Z_security-scan_6711dc3`](../../HistoryTest/runs/2026-11-24_090902Z_security-scan_6711dc3/RUN.md), [`2026-11-24_091040Z_security-scan_b921479`](../../HistoryTest/runs/2026-11-24_091040Z_security-scan_b921479/RUN.md), [`2026-11-24_091204Z_security-scan_dfa975f`](../../HistoryTest/runs/2026-11-24_091204Z_security-scan_dfa975f/RUN.md) |
