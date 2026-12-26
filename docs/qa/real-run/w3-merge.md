# W3 real-run results: merge, fuse, quantize, train

Workstream W3 of `docs/qa/real-run-test-plan.md` (PR #247). Run on 2026-11-28 in the cloud container
(Linux, CPU only), commit `ad975ec`. Every number below comes from an archived run; the folders are linked in section 3.

## 1. Headline

- **The engine has no merge, quantize-job or training compute yet.** `POST /v1/nexus/jobs/merge` (and quant-convert and
  connector training) accept a valid request and then end the job as `failed` with "no reviewed production backend is
  available in this build" (`production_job.rs`). That refusal is honest and is now tested (RR-W3-051). The `produce_*`
  functions that look like a merge or quantisation write a small JSON file and attach **constant** scores
  (`0.94 -> 0.97`, `passed_threshold: true`, cosine `0.987`); they are called only by unit tests. They are now marked
  with a `SECURITY-WARNING` and must not be wired to a route (finding F1).
- **What does compute, and was tested for real:** `nexus-ollama compile` quantisation policies (f16, q8_0, q4_0,
  ternary), the LoRA delta math, the fidelity gate, composite create/verify/unpack, and the tiny training study.
- **Merging was tested with a NumPy reference merger** (`research/merge-reference/`), an oracle a future backend can be
  compared against. Merged real checkpoints were compiled and generated with `nexus-runtime`.

## 2. Test results

Models (all apache-2.0): `HuggingFaceTB/SmolLM2-135M-Instruct@12fd25f773` (lock entry `smollm2-135m-instruct`),
`HuggingFaceTB/SmolLM2-135M@93efa2f097` (base, downloaded directly with the same TLS settings; add it to
`models.lock.json` in the W1 helper), `sentence-transformers/all-MiniLM-L6-v2` (lock entry).

| Id | What | Result |
|---|---|---|
| RR-W3-010 | q8_0 of SmolLM2, 211 weight tensors, mean cosine vs source | 0.999984 (worst 0.999976), gate threshold 0.999: pass |
| RR-W3-011 | q4_0 | mean 0.996017 (worst 0.994539), threshold 0.98: pass; 117.7 MB vs 270 MB |
| RR-W3-012 | f16 | mean 1.000000, relative MSE 7e-19 |
| RR-W3-013 | ternary-hybrid (post-training, no QAT) | mean **0.879274**, below 0.98, so the gate **holds** it (correct; verdict agrees with the number) |
| RR-W3-020 | two compiles, same policy, byte-identical (QA-11 style) | q8_0 `6f75e756...`, q4_0 `56acb419...`: equal |
| RR-W3-030 | LoRA merged into a real `q_proj` (576x576, rank 8) equals base + runtime adapter | max abs diff 4.8e-7; a 1% scale error is detected (test can fail) |
| RR-W3-040 | corrupted output (cosine 0.33) against every gated policy; missing measurement | all held, never passed |
| RR-W3-050..053 | merge route: no confirmation 422, one input 422, relative path 422, confirmed job ends `failed` with the honest refusal and leaves no artefact | pass |
| RR-W3-060..066 | training consent gate for voice and face data, with the D10 switch on and off, and the locked child-safety rule | pass after fix F2 |
| RR-W3-100..104 | linear, slerp, TIES, DARE merges of base + instruct: arithmetic vs float64 (max rel error 0.0036 / 0.0029, within bf16 rounding), t=0 and t=1 equal the parents exactly, byte-reproducible, DARE seed-dependent | pass |
| RR-W3-110..111 | renamed tensor, changed shape, truncated file: refused, no output written | pass |
| RR-W3-120..121 | good merge cosine to parents 0.9990 (passes 0.98); random weights 0.0005 (fails) | pass |
| RR-W3-130 | merged linear and slerp models, compiled q8_0, greedy "The capital of France is" | "the city of Paris. Paris is the capital of France ..." (coherent); TIES and DARE also coherent |
| RR-W3-131 | merged weights compiled **without** `config.json` | compile succeeds with a guessed architecture; load then fails (finding F7) |
| RR-W3-200..207 | fuse SmolLM2 q8_0 + MiniLM into a `.nxm` v2.1 composite: verify, unpack bit-exact, remove, rollback, flipped byte detected with non-zero exit, older generation refused | pass after fixes F3, F4 |
| RR-W3-300 | tiny CPU training (digits MLP, 2,410 parameters): golden values reproduced, 12 unit tests | pass after fix F5 (about 70 s) |

Reproducibility rows: `UNX-QA-11` is now backed by real byte-identical repeats of a merge (4 methods), a quantisation
(2 policies) and the training study. The existing `scripts/qa11-recipe-reproducibility.py` "re-runs to the same digest"
lines exercise the scaffold (a hash of a JSON description), so they are not evidence of a real merge. `UNX-QA-05`
(image) was not exercised here: it needs an image backend (W5).

## 3. Archived runs

`HistoryTest/runs/2026-11-28_124932Z_w3-quantize_ad975ec`, `..._125057Z_w3-merge_ad975ec`,
`..._125229Z_w3-routes_ad975ec`, `..._125229Z_w3-fuse_ad975ec`, `..._125236Z_w3-train_ad975ec`.

## 4. Findings

| Id | Severity | Status | Finding |
|---|---|---|---|
| F1 | high | fixed 2026-11-28 (real native backends, see [`native-production-backends.md`](../../features/native-production-backends.md)) | No real merge/quantize-job/training backend; `produce_*` scaffolds fabricate scores (CWE-345). Marked in code; a real backend (or the reference merger wrapped as one) is the fix. |
| F2 | medium | **fixed** | The training consent check (`/v1/nexus/production/consent-check`) ignored the owner's D10 switch, so training on voice or face data still demanded consent with the rule off. Now `check_production_consent_switched`; unit test added; RR-W3-062/064. |
| F3 | medium | **fixed** | `nexus-ollama composite-verify` printed `"valid": false` for a tampered container but exited 0, so scripts accepted it (CWE-754). Now exits 1. RR-W3-206. |
| F4 | low | **fixed** | `composite-verify` used the file's folder as the store, not the `--store` the mutating commands wrote the anti-rollback ledger to, so an older copy passed. New optional `--store`. RR-W3-207. |
| F5 | low | **fixed** | `qat_ternary_study.py` needs scikit-learn, which `research/weight-compiler/requirements.txt` did not list. |
| F6 | medium | fixed 2026-12-26 (`RRB-013`) | The runtime cannot load a component of a `.nxm` v2.1 composite for inference (`nexus-runtime run fused.nxm` fails with a segment-bounds error), so selective loading and the partial-load memory check are not testable. |
| F7 | low | fixed (checked 2026-12-26) | `compile` guesses an architecture when `config.json` is missing (wrong KV head count) and fails only at load. Refusing at compile time would be safer. |
| F8 | info | n/a | Post-training ternary of SmolLM2 gets cosine 0.879, so the gate holds it; ternary needs QAT or the hybrid tuning measured by `UNX-RSH-09`. |
| F9 | gap | open (a synthetic adapter on a real base tensor is still the LoRA evidence; the native LoRA merge is tested exactly) | No public LoRA is pinned, so RR-W3-030 uses a synthetic adapter on a real base tensor. No perplexity or task eval of merged models yet (one prompt only). |

F2 touched `unx_routes.rs` (one line) and F3/F4 touched `nexus-ollama/src/main.rs`, both W2 files, in minimal edits.

## 5. Rows W3 believes can be reviewed by W8

`UNX-QA-11` (merge, quantise, training repeat), the fidelity gate rows (`UNX-QA-12`: held below threshold, missing
measurement never passes), `UNX-SEC-18` consent gate with the D10 switch, `UNX-CMP-02` composite create/remove/rollback/
unpack/verify. W3 does not edit `REVIEWED_ROWS`.

## 6. Reproduce

```bash
python3 -I scripts/real/fetch_models.py fetch smollm2-135m-instruct all-minilm-l6-v2   # base: see section 2
cargo build --release -p nexus-ollama -p nexus-runtime
cargo test --release -p nexus-runtime --test real_merge_quant -- --nocapture --test-threads=1
python3 -I tests/real/merge/merge_pipeline.py target/release/nexus-ollama target/release/nexus-runtime
python3 -I tests/real/merge/live_routes.py target/release/nexus-runtime
python3 -I tests/real/merge/fuse_composite.py target/release/nexus-ollama
(cd research/weight-compiler && pip install -r requirements.txt && python3 qat_ternary_study.py --self-check)
```

## 7. Limits

CPU only; 135M-parameter models; no GPU, no Ollama store, no image or speech merges. Safe-by-default scratch folders
are removed after each run; no weights are committed.
