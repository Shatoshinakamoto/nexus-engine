# Build steps: open native-tools rows

Written 2027-01-02, checked against branch `main` plus this guide's branch. Rows, acceptance gates and history:
[NATIVE-TOOLS-INTEGRATION-PLAN.md](../NATIVE-TOOLS-INTEGRATION-PLAN.md). Rules and the completion check:
[BUILD-GUIDE.md](../BUILD-GUIDE.md) sections 0 and 1.

**Do not build these: a Claude thread has them** (built and unmerged, or being built): `NTI-78`, `101`, `110`, `133`,
`134`, `144`, `155` to `160`, `164`, `165`, and `VID-2` (model import checks the whole file). `NTI-161`, `162` and `163` are also done by that thread
(not yet on `main`). `NTI-166` (browser agent on Windows) is not started and needs the owner's PC; its steps come with
the plan row once it is on `main`.

Every gate below is measured on a held-out set: never tune on the questions you report. A gate that fails is written into
the row with its number, and the feature stays opt-in.

## `NTI-9` tool pruning and micro-skills
Code: `crates/nexus-runtime/src/tool_pruning_and_roster.rs` (a helper, not yet in the request path).
1. Call it where the agent loop builds the tool list, behind an opt-in switch; keep the full list when the switch is off.
2. Wire the judge redirect: a refused or unknown tool name is answered with the shortlist, once.
3. Run `NTI-PC-9` with a 7B-class model on the owner's PC.
Check: a test that the switch off sends the same bytes as before; pass rate not lower than without pruning.

## `NTI-10` and `NTI-132` browser agent
Code: `mcp_nx::browser_agent`, `nexus-browse`. Feature page: [browser-agent.md](../../features/browser-agent.md).
1. Read the failures of the last runs; fix one cause at a time, each with a browser test.
2. Write 10 new tasks before running them.
3. Run on a 7B model. Do not weaken the write gate, the allow list or approvals to raise the score.
Check (`NTI-132`): at least 8 of 10 new tasks and 18 of 20 on the gate.

## `NTI-12` agent roster routing
The importer passes; routing reached 64 % first choice against a gate of 80 %. Picks stay suggestions.
1. Build the held-out set named in `NTI-76`. 2. Try one change at a time to the picker. 3. Keep automatic assignment off.
Check: at least 80 % division accuracy on the held-out set.

## `NTI-13`
Nothing to build under this id. Its study is `NTI-80`: compare a review panel with a single read on planted bugs. Add the
Develop review action only if the panel finds at least 10 points more at no more than 5 points more false alarms.

## `NTI-70` document conversion on Windows and macOS
Code: `sandbox_windows::spawn_docconv`, called from `doc_convert.rs`.
1. Write a Windows test that converts one file of each type inside AppContainer and a second that shows the helper refuses
   to parse outside it; archive the run.
2. Add the macOS Seatbelt path with the same two tests.
3. Bundle the helper in the installers.
Check: a clean install converts a CSV and a PDF; a blocked network or file access fails.

## `NTI-93` post-quantum handshake for the mesh
Design: [nti93-noise-post-quantum.md](../../research/nti93-noise-post-quantum.md). Build after `NTI-92`.
1. Add ML-KEM-768 (`aws-lc-rs`) inside the Noise channel, bound to the handshake hash, with downgrade refusal.
2. Write the interop test in the study. 3. Push notices later.
Check: an old peer is refused when post-quantum is required; a removed or changed ciphertext fails closed.

## `NTI-106` hybrid signatures
`HybridNodeIdentity` and the `tofu.rs` pinning in `nexus-swarm` have no caller, so a running node signs with Ed25519 only.
1. Load or create the ML-DSA-65 key beside the node key, with owner-only file permissions.
2. Sign with both; pin the peer's key on first use and refuse a lower key id.
3. Test against a live gateway that issues version 2 grants.
Check: a partial or downgraded signature is refused; an Ed25519-only peer still works unless `require_pq` is on.

## `NTI-108` explain outline
Library and `nexus explain` exist.
1. Read the `NTI-84` review and `NTI-PC-53`, and fix each point.
2. Make a mutation check on a new diff: break each symbol marked checked or reached and see whether a test fails.
Check: at least 90 % caught.

## `NTI-138` Kaggle download
**Do not connect it.** The code (`claude-rust/core/src/source_kaggle.rs`) waits for Kaggle to publish a hash per file, or
for the owner to accept another check.

## `NTI-147` speed-up card on Windows
Built. Only the Windows run `NTI-PC-147` is left: archive it from a computer whose default Rust is `windows-gnu`.

`NTI-4` was not built because its measurement did not pass. Do not build it.
