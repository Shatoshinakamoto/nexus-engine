# W5 real-run results: production, media safeguards, Fourth Mode profiles

Workstream W5 of `docs/qa/real-run-test-plan.md` (PR #247). Run on 2026-11-28 in the cloud container (Linux, CPU only), commit `6e3f172`. Every number below comes from an archived run; the folders are linked in section 3.

## 1. Headline

- **No production job, and no speech, image, video or audio route, makes real output in this build.** All of them validate the request and then end with the honest refusal "no reviewed production backend is available" (or a backend-unavailable answer). That refusal is correct and is now tested; it also means W5 could not run text, speech, image or video production with a model. What does run for real: text generation from a compiled tiny GGUF (deterministic, bound to a generation record), WER/CER scoring, and all the safeguard, consent and record logic. Nothing here counts a scaffold or a constant as evidence.
- **Safeguards are logic without content hooks.** The locked child-safety rule cannot be switched off (tested through the toggle, all three presets and raw JSON edge cases), but no route passes content to it, so no deny case for the child-safety or intimate-content rules can exist yet (finding W5-F6).
- **Seven defects were found and fixed** in the W5 files (plus small edits in `server.rs`), each with a regression test; **eight findings are still open**, mostly in files other workstreams own.
- D10 (only child safety locked, the other eight rules switchable with a warning) holds on every route that reads the registry.

## 2. Results

Counts: 232 live checks in four scripts, all pass after the fixes; 969 Rust tests in the full workspace run, 0 failed.

| Ids | What | Result |
|---|---|---|
| RR-W5-001..004 | management token on 11 POST routes, 4 GET routes, cross-origin call | pass after F1 |
| RR-W5-010..037 | generic production job: 20 refusals (confirmation, unreviewed tool, digests, names, device, caps, pickle and foreign checkpoints), accepted job ends `failed` with the honest reason, no artefact or record, cancel, traversal | pass |
| RR-W5-040..057 | text-adapter, media-adapter, merge routes; voice fine-tune consent deny, allow, revoked, wrong scope, rule off | pass after F2 |
| RR-W5-060..069 | image, video, audio, speech, realtime, transcription upload hostile inputs | pass (all refuse; none produces output) |
| RR-W5-100..137 | nine media rules: 8 switch off and on with the warning, locked rule refuses, presets keep it, malformed toggles | pass |
| RR-W5-140..212 | consent records (valid, verbal, malformed, duplicate), job gate allow and deny, scope mismatch, revocation, D10 rule off and on, production consent check for voice, face, text, image, video | pass after F4, F5 |
| RR-W5-190 | record cap (256) | pass |
| RR-W5-300..394 | four profiles, 12 toggles, 13 safeguards x 4 profiles x confirmed or not against an independent oracle (104 evaluations), locked core under every profile, scope allow-list, receipts recomputed, restart, tampered and garbage state file | pass after F7, F9 |
| RR-W5-500..503 | compiled `stories260K` (q8_0) served; greedy completion repeated twice is identical; generation record accepted, verified against the real bytes, refused on altered bytes | pass |
| RR-W5-510..515 | real 1 s WAV with whisper-tiny present: honest refusal, no invented text; truncated, zero, executable and 30 MB uploads refused | pass |
| RR-W5-520..526 | WER and CER on hand-computed pairs (identical 0, one substitution in six 0.1667, kitten to sitting CER 0.5) | pass |
| RR-W5-530..541 | tool review: allow, duplicate, copyleft bundle, missing or bad hash, telemetry on, unpinned installer, not-used tool, LLaMA-Factory gate, licence before install | pass after F10 |
| RR-W5-550..576 | metadata hygiene, modification record, evaluation gate | pass (F13, F15 fixed in follow-up) |
| RR-W5-600..605 | capability trace, section 4 | see below |

## 3. Archived runs

`HistoryTest/runs/2026-11-28_132210Z_w5-production_6e3f172`, `..._132212Z_w5-media-consent_6e3f172`, `..._132212Z_w5-fourth-mode_6e3f172`, `..._132213Z_w5-real-models_6e3f172`, `..._132214Z_w5-cap-trace_6e3f172`, `..._132309Z_w5-workspace_6e3f172`. Models: `ggml-org/tiny-llamas@99dd1a73db` (MIT), `openai/whisper-tiny@169d4a4341` (Apache-2.0), fetched with `scripts/real/fetch_models.py`.

## 4. Capability trace (16,860 entries)

Sample, seeded (20261128): all CAP-361..400 (40), every core and extended entry of the security-sensitive domains VI, VIII, X, XIV (427), 10 percent of their deep-expansion entries (500), 2 percent of the rest (317): 1,284 entries, table in [`w5-cap-trace.csv`](w5-cap-trace.csv).

| Result | Entries |
|---|---|
| a symbol, route or id of the entry is referenced by a Rust test that passed in the archived run | 418 |
| code exists, no test references it | 108 |
| no resolvable symbol, route or id in the entry text (no code trace; cannot be tied to a test) | 758 |

Reading it honestly: 15,000 of the 16,860 catalog entries are generated from a template (`topic #k × facet`); only 169 distinct CAP ids appear anywhere in Rust source. The first tier is a symbol-level link (a test exercises a function the entry names), not proof that the entry's whole mechanism works. CAP-361..400: 9 linked to a passing test, 8 code only, 23 no trace.
The shared receipt check does not count. `POST /v1/nexus/capabilities/execute` answers `verified` for all 1,284 sampled ids, but runs one fixed self-test per domain (for the safeguards domain, a trojan-unicode check), and 261 of the 1,284 ids map to a different domain than the catalog section that lists them; `GET /v1/nexus/capabilities/checklist` returns a constant 100 percent (W5-F14).

## 5. Findings

| Id | Severity | Status | Finding |
|---|---|---|---|
| W5-F1 | high | **fixed** | `/v1/nexus/safeguards/profile` and `/evaluate` needed no management token (only `/toggle` did). Whole `/v1/nexus/safeguards/` POST family now guarded (`server.rs`). The desktop apps send no management token at all today, so with a token configured they cannot toggle either; W6 should confirm. |
| W5-F2 | high | **fixed** | Voice fine-tune accepted any `consent-` string (never recorded, revoked, face scope). New `submit_voice_fine_tune_job_checked` reads the records; honours the D10 switch. |
| W5-F3 | high | open | Revoking a consent never quarantines anything: no code calls `QuarantineRegistry::record_output`; the route answers `ok:false no-outputs-to-quarantine` though the revocation took effect (`unx_routes.rs`, W2 file). Needs a real producing backend to register outputs. |
| W5-F4 | low | **fixed** | Consent date `2026-13-45` was accepted. Calendar check added. |
| W5-F5 | medium | **fixed** | Job gate matched exact kind strings; `Voice_Cloning` and similar skipped consent. Names normalised. |
| W5-F6 | high | open | Child-safety and intimate-content rules block nothing: no gate takes content, no generation route calls the gate. Needs a content hook (a classifier trait with synthetic-label tests). Not tested with prohibited content, deliberately. |
| W5-F7 | high | **fixed** | Scope matcher compared text: `127.attacker.example` matched `127.0.0.1/8`, `./lab-evil` matched `./lab`. Parsed addresses and path segments now. |
| W5-F8 | medium | fixed (third PR) | `nxguard_` receipts are unkeyed, truncated SHA-256 over readable fields, unchained: they detect accident, not forgery. Needs an HMAC or signed chain (decision for the owner). |
| W5-F9 | high | **fixed** | A tampered state file switched the non-disableable core off, or removed it. Core re-imposed on load, repair audited. |
| W5-F10 | medium | **fixed** | A tool review with telemetry on or an unpinned installer was recorded and offered. |
| W5-F11 | medium | fixed (follow-up PR) | Production jobs are accepted for a pinned tool with no recorded `UNX-SEC-19` review (`production_job.rs`/`server.rs` check only the compiled list). |
| W5-F12 | info | open | No speech, image, video, audio or text production backend exists (see headline). |
| W5-F13 | medium | fixed (follow-up PR) | Metadata sanitiser matches exact keys: `general.author`, `general.url`, `Author`, `ss_output_name` keep names, URLs and a Windows user path while the report says `no_local_detail` (`metadata_hygiene.rs`, W2 file). |
| W5-F14 | high | fixed (third PR) | Shared capability receipts and the constant 100 percent checklist are not evidence (section 4). Documentation that cites them as "verified" should say so. |
| W5-F15 | medium | fixed (follow-up PR) | The `UNX-QA-10` gate trusts `passed_threshold` from the request: a model three times worse than its base becomes `available` (`qa_eval_gate.rs`, W3 file). |

## 6. Rows W5 believes W8 can review

`UNX-SEC-07` (media rules, presets, locked rule, consent records), `UNX-D10` (the switch on the production check and the voice job), `UNX-SEC-19` (review gate, after F10), and CAP-361..400 only for the parts listed as executed in the CSV. Not reviewable: `UNX-SEC-18` (quarantine, F3), `UNX-SEC-15` content refusal (F6), every production row that needs a backend.

## 7. Reproduce

See [`docs/commands/real-run-production-tests.md`](../../commands/real-run-production-tests.md).

## Follow-up (2026-11-28, second pull request)

F11, F13 and F15 are fixed. F11: `submit_production_job_reviewed` refuses `tool-review-not-recorded` unless the registry holds an offered review (`ToolLicence` gained `Apache-2.0` and `MIT`, otherwise permissive pinned tools could never be reviewed). F13: key match is case-insensitive, the GGUF `general.*` and `ss_output_name` keys are listed, and any value that looks like a local path or URL is hashed whatever its key. F15: `passed_threshold` is honoured only when the output is within 5 % of the base score (all four metrics are lower-is-better), unless a person accepted it. Still open: F3, F6, F8, F12, F14 (need a producing backend, a content classifier, a key policy).

## Third pass (2026-11-28)

F8: `nxguard_` receipts are now HMAC-SHA-256 over event, decision material, sequence number and the previous receipt, with a 32-byte key from the OS random source stored in `<state file>.receipt-key` (mode 0600, never inside the state file). A removed, reordered or forged record fails `verify_audit_chain`. The key is a file, not yet in the operating-system keystore (TODO(security)); `hmac` 0.12 and `getrandom` 0.2 were added (both RustCrypto/rust-random, already in the lock graph for getrandom; no live advisory check was possible here, run `cargo audit`). Old unkeyed records (seq 0) are skipped on verify.

F14: `GET /v1/nexus/capabilities/checklist` no longer claims 100 percent; it reports the catalogue size, 14 domain self-tests and `individually_verified: null`. Receipts from `POST /v1/nexus/capabilities/execute` now carry status `DOMAIN_SELF_TEST_PASSED` and a `scope` line saying the check is shared by the whole domain. Writing a real per-capability check is not done: F14's evidence gap remains, only the false claim is gone.

Still open: F3 (nothing produces outputs to quarantine), F6 (no content classifier to hook), F12 (no real speech, image, video or text production backend).
