# Build steps: the other engine plans with open table rows

Written 2027-01-02. Rules and the completion check: [BUILD-GUIDE.md](../BUILD-GUIDE.md) sections 0 and 1. Read each row's
status again before you start; the plans move.

## Workflow v1 ([plan](../WORKFLOW-V1-RUNTIME-PLAN.md))
Code: `registry/schemas/workflow-v1.schema.json`, `crates/nexus-proxy/src/workflow_contract.rs`,
`crates/nexus-runtime/src/workflow_v1_runtime.rs`; the Go side is in `nexus-p2p-network`. Order: 1, 5, 6, 7, 8, 9.

| Row | Steps | Check |
|---|---|---|
| `WFR-1` | run one shared fixture folder through both validators in both repositories' CI; add each case one side accepts and the other rejects | same verdict on every fixture |
| `WFR-5` | call the signed-lease checks (signature, replay, epoch, expiry, capability subset) from the store and proxy lease routes; keep replay state on disk | a replayed or revoked lease is refused after a restart; two claims race to one winner |
| `WFR-6` | write the scheduler: pick only workers that fit, fair queue per tenant, retry with the same attempt key, and enforce job time, budget, egress and capabilities | over budget or time stops the job; cancel wins over a late result |
| `WFR-7` | add chunked upload and download with a digest over the whole file and resume | a changed chunk or path trick is refused; quota holds mid-upload |
| `WFR-8` | finish the two-node Docker run with this repository and the gateway | the worker refuses an unlisted model or egress even when the gateway asks |
| `WFR-9` | after 8: bind approval to operation, arguments, target, digest, person and expiry; run replay, cross-tenant, crash and cancel cases on Linux and Windows | each attack case fails closed; skipped is never shown as passed |

## Distillation ([plan](../AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md))
Code: `nexus-distil`, `nexus-share`.

| Row | Steps | Check |
|---|---|---|
| `DST-16` first | the first kept lesson lost 13 points because it learned short wording; train on full answers, same held-out public set | the taught skill gains, other skills do not drop; archived |
| `DST-15` | after 16: start the next lesson from the student plus its kept adapter, with a total size cap | second lesson adds a gain; either can be switched off |
| `DST-9` | tell the hub thread first; exchange records as content-addressed blocks with size caps | a tampered block is refused |
| `DST-11` | head witness and a lineage view | a rewritten history is detected |
| `DST-12` | study only; build on a measured gain | off and on numbers |
| `LTS-5` | **waits on `CSH-29`** (hub thread). The second yes before sharing private training data stays | nothing leaves without it |
| `LTS-9` | study page on confidential hardware; no code | page with costs and what attestation does not prove |

## Crypto and screens ([plan](../RUSTYFILES-LOOP-CRYPTO-NETWORK-PLAN.md))

| Row | Steps | Check |
|---|---|---|
| `RLC-07` | forward spending caps and payment headers in `nexus-proxy`, off by default; never move money from a test | over the cap is refused; no key or header is logged |
| `RLC-08` | read-only page in `claude-ui`: internal credits and receipts, per chain | demo data test and UI smoke; no send button |
| `RLC-09` | re-sync the bundled network copy from its `main`, keeping local changes | both test suites pass |
| `RLC-10` | read-only panel showing which fallback step answered | a forced failover appears |

![Mock-up, not the real app: a read-only credits and receipts page](mock-rlc08-ledger.png)

*Mock-up. Not built. Values are invented.*

## Loading, speed and studies

| Row | Steps | Check |
|---|---|---|
| `NFL-3` | owner's PC: load a 70B Q4 file slice by slice under the RAM cap, then the 671B set | peak memory under the cap; same tokens as a reference on a small file |
| `NFL-7` | one format at a time (diffusers folder, Whisper file, known ONNX export); read weights only, never run code from a model folder | fixture per format; a hostile file is refused |
| `NFL-8` | measure demand, then yes or no | a written decision |
| `LC-08`, `LC-09` | behind a switch in the worker pool; measure on the PC, cold and warm, five runs | keep only on a measured gain |
| `LC-27` | NEON copy of the attention fast path | same output bits as the scalar path on an ARM computer |
| `LAT-8` | re-run the grouped-dispatch measurement on a quiet PC and decide the default | archived numbers |
| `DBA-13` | PC: answers with and without routed context on a real model | both scores archived |
| `MBT-9` | study page first: two teachers of different families | a measured gain before any job kind |
| `EMB-43`, `EMB-47` | the engine side follows the network's accounts and scope grammar; wait for its rows | a task outside its scope is refused |

`LATENCY-IDEAS.md` is an idea list. Turn one idea into a row with a measurement before building it.

## Bugs from the real runs ([bug ledger](../../qa/real-run/bug-ledger.md))

For each: **reproduce it first** (several may be fixed since it was written), write the failing test, fix, mark the ledger.

| Order | Bugs | What to do |
|---|---|---|
| 1, safety | `RRB-027`, `025`, `029`, `037` | sanitiser: match author, link and user-path fields by rule, not exact key; refuse a tool with no recorded review; compute the gate result on the server, never take it from the request; refuse unknown fields |
| 2, proxy | `RRB-036`, `039` | add the missing embeddings and running-models routes or remove the proxy ones; stop packing hundreds of tokens around a tiny message, or make it a setting |
| 3, model files | `RRB-013`, `014`, `057` | load a composite component; do not guess an architecture without `config.json`; derive the encoding from tensor types |
| 4, tools and desktop | `RRB-053`, `035` | check tool arguments against the declared schema; also try the loopback IPv6 address for Ollama |
| 5, wording | `RRB-028`, `041` | say on the page that the receipts and the simulated route are not evidence |
| 6, not yet tested | `RRB-015`, `044`, `045`, `055`, `065`, `066`, `067` | run what is listed as not run, and archive it |

`RRB-022` and `RRB-034` need an owner decision first; ask once with a recommendation.

## Goals the audit reopened (2027-01-02)

The code exists and no program calls it. The job is the connecting step. The goals are listed on the audit page
(`AUDIT-GOALS.md`, kept by another thread: do not edit it). A test of the function alone is not enough.

| Goal | Connect it like this | Check through that way |
|---|---|---|
| `U15` sandbox boundary (`SBX-01..05`) | `crates/nexus-airlock/src/execution_boundary.rs` has `validate_exec_request`, `build_bwrap_args`, `build_podman_args` and `build_qemu_microvm_args`. Add a command that runs one argument list (never a shell string) inside the boundary, off by default; then let the agent's command runner use it when the person switches it on | the command refuses a path outside the workspace and a network call; no backend installed means a clear refusal, never running unboxed |
| `U24` world-model profile (`JEPA-01..02`) | `WorldModelProfileV1::validate` is in `crates/nexus-bench/src/connectome_jepa.rs`. Add a `nexus-bench` command that reads a profile file with a size cap and unknown fields refused | a bad licence for a commercial bundle is refused with its reason |
| `U26` cost ledger and stage model (`WFL-COST-01..02`) | `WorkflowCostLedger` is in `crates/nexus-proxy/src/workflow_guard.rs`. The workflow run in the proxy records each step's cost, picks the stage model from settings, stops at the budget, and one read route shows the ledger | an over-budget run stops; the route shows the same totals after a restart |
| `U28` ablation evaluation (`ABLT-03`, `05`) | `evaluate_variant_promotion` is in `crates/nexus-runtime/src/ablation_eval.rs` (also `ablation_adapter`). Run it at the end of the conversion job and show the result on the card; do not promote a variant that fails | the job with a worse variant reports "not promoted"; archived on a real model on the owner's PC |

`NMCP-04`, `NMCP-05` and the dispatch gate (`U37`) have no caller; the native-tools thread recommends removing them and
builds `nexus mcp` on the functions in use. Do not build them.
