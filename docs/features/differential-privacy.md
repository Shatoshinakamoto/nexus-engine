# Differential privacy for training (DP-SGD and the privacy accountant)

Roadmap row **NT-06** of [`NETWORK-TRAINING-ROADMAP.md`](../roadmap/NETWORK-TRAINING-ROADMAP.md); design section 7 of
[`network-training-design.md`](../architecture/network-training-design.md). Code: `crates/nexus-runtime/src/dp.rs`
(accountant, CSPRNG noise, clipping), `train_native.rs` (`fit_dp`), `lora_train.rs` (`LoraTrainer::step_dp`,
`LoraDp`, LLM LoRA), `lora_job.rs` (the `lora-train` job), `passive_train.rs` (per-model `dp` setting and
privacy budget), `nxu.rs` (`dp_required` check). Commands: [`commands/passive.md`](../commands/passive.md#enable-id),
[`commands/train-lora.md`](../commands/train-lora.md) (`--dp-noise`).
Config: [`configuration/passive-training.md`](../configuration/passive-training.md).

## 1. Overview

A trained adapter can remember things about the rows it was trained on. Before adapters are shared with other
machines (NT-08), training must be able to give a measurable guarantee about that. Differential privacy does this: it
bounds how much any one training row can change the result, and reports the bound as a number, epsilon (ε). Smaller ε
means more privacy. δ is the small chance the bound does not hold.

**Built now:**
- DP-SGD in the native trainer: each row's gradient is clipped to a fixed size, Gaussian noise is added, and batches
  are drawn at random (Poisson sampling), as in Abadi et al. 2016.
- An RDP accountant that turns the settings into ε. It gives the same numbers as Google's `dp-accounting` 0.4.4 on
  every fixed input tested.
- A per-model `dp` setting for passive training, with a privacy budget (`max_epsilon`) that adds up ε across runs and
  stops training on that data once the budget is spent.
- Kept generations carry the ε and clip norm in their signed manifest.
- The `.nxu` verifier can require DP: `VerifyPolicy.max_dp_epsilon` refuses updates without a DP claim at or below the
  limit (`dp_required`); network training sets it from `require_dp` (NT-08).
- DP for LLM LoRA training (2026-12-02): `nexus-runtime train-lora --dp-noise`, the `lora-train` job's `dp_noise`,
  `dp_clip`, `dp_delta` fields (`POST /v1/nexus/jobs/lora-train`) and the desktop Train LoRA card's "Differential
  privacy" switch. Resident and slice-swept training both work. The signed update carries ε, so a `require_dp`
  network accepts it.

- One privacy budget across LLM runs (2026-12-05, `dp_ledger.rs`): every DP `train-lora` run or `lora-train` job is
  recorded under the SHA-256 of its data file; before a run starts, the ε of all earlier runs plus this one is
  composed with the RDP accountant and the run is refused when it would pass `--dp-max-epsilon` / `dp_max_epsilon`
  (default 8). The desktop card has a "privacy budget" field and shows the data's spend after a run.
  Since 2026-12-26 the whole planned run is written to the ledger **before its first step**. Until then a run was written
  only after its update file existed, so a run that the 5 % norm limit refused was missing.

**Not yet:** passive LLM runs (NT-05).

## 2. How it works

```mermaid
flowchart LR
  D[approved rows] --> S[Poisson sample<br/>each row with prob q = batch/rows]
  S --> G[per-row gradient]
  G --> C[clip each to norm C]
  C --> N[sum + Gaussian noise<br/>std = sigma x C]
  N --> U[divide by expected batch,<br/>momentum step]
  U --> A[adapter]
  P[q, sigma, steps, delta] --> ACC[RDP accountant<br/>orders 2..256]
  ACC --> E[epsilon]
  E --> B{budget: sum over runs<br/>at most max_epsilon?}
  B -- yes --> K[keep rule, then signed .nxu<br/>stats.dp_epsilon_milli]
  B -- no --> X[not kept; next run refused]
```

1. **Sampling.** Each step picks every training row independently with probability `q = batch / rows`. This is what
   the accountant assumes; a fixed shuffle would not match the maths.
2. **Clipping.** The gradient of each row is scaled down to norm at most `clip_norm` (C). No row can push the update
   further than that.
3. **Noise.** Noise with standard deviation `noise_multiplier × C` is added to every coordinate of the summed gradient.
   The noise comes from the OS CSPRNG (`ring::rand::SystemRandom`) through Box-Muller, so it cannot be predicted or
   replayed.
4. **Step.** The noisy sum is divided by the expected batch size (`q × rows`) and applied with momentum 0.9.
5. **Accounting.** The accountant computes the Rényi DP of one sampled Gaussian step for orders 2 to 256 (Mironov,
   Talwar and Zhang 2019), multiplies by the number of steps, and converts to (ε, δ) with the bound of Balle et al. 2020.
   It keeps the order that gives the smallest ε.
6. **Composition across runs.** Passive training keeps a list of every DP run on that model (`q`, `sigma`, `steps`) in
   its state. The reported ε is for all runs together: RDP values are added before converting, which is tighter than
   adding the ε values.
7. **Budget.** A run whose total ε would pass `max_epsilon` is not kept (decision `dp_budget_spent`). Once the spent ε
   reaches the budget, the next run is refused before any training.
8. **LLM LoRA (`train-lora`).** The same steps run in `LoraTrainer::step_dp`: one backward pass per sampled example
   (resident or slice-swept), the clip is the L2 norm over every LoRA `A` and `B` matrix together, the noise is added
   to each matrix, and the AdamW optimiser then steps on the privatised gradient. AdamW only post-processes the noisy
   gradient, so the guarantee is unchanged. Every step counts toward ε, including steps whose sample was empty.
   **What counts in the ledger.** The planned steps are booked before the first step. A run that the norm limit refuses,
   or whose training loss does not improve, counts in full. A run that is cancelled or fails counts with the steps it
   started, and a run that stops before its first step does not count. A run whose program is killed counts in full,
   because nothing can correct the entry then. When the ledger cannot be written, the run does not start.
9. **Signing.** A kept generation records `dp_epsilon_milli = ceil(ε × 1000)` (rounded up, so the claim is never lower
   than the true value) and `clip_norm_milli`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A shared adapter reveals rows of the user's data (membership inference, extraction) | Per-row clipping and calibrated Gaussian noise bound each row's influence; ε is reported and budgeted | NTD-01, NIST SP 800-53 PT-2 / SI-12 (minimise personal data), CWE-359 |
| Predictable noise lets an attacker subtract it | Noise and sampling use the OS CSPRNG, never a seeded PRNG | CWE-330, CWE-338, NIST SC-13 |
| Wrong settings make ε look smaller than it is | Every input is range-checked (`noise_multiplier` 0.3 to 20, `clip_norm` up to 100, `delta` up to 0.001, `max_epsilon` 0.1 to 100); any accountant error stops the run instead of reporting a small ε; ε is rounded up when signed | Fail closed (CWE-636), ASVS V5.1 |
| Repeated runs on the same data add up to a weak guarantee | Composition across all runs and a hard budget; the run history is capped (4096 runs) and a longer one is refused | NIST SP 800-226 (DP guidelines) |
| A tampered state file resets the budget | The state is local and written by this runtime only; `TODO(security)`: sign the run history with the node key | accepted risk, see section 6 |
| A peer shares a non-DP adapter where DP is required | `VerifyPolicy.max_dp_epsilon` refuses updates with no DP claim, a claim above the limit, or a zero clip norm (`dp_required`) | Deny by default, NIST AC-3 |

The accountant was checked against a reference implementation, not just against itself: see section 8.

## 4. How to use it

Turn on DP for a passive model with `--dp-noise`:

```bash
# Noise multiplier 1.0, clip 1.0, delta 1e-5, total budget epsilon 8 for this model's data.
nexus-runtime passive enable support-classifier \
  --base /home/<user>/models/classifier.safetensors \
  --dataset /home/<user>/data/approved-tickets.jsonl \
  --batch 16 --epochs 4 --lr 0.02 \
  --dp-noise 1.0 --dp-clip 1.0 --dp-delta 1e-5 --dp-max-epsilon 8

nexus-runtime passive run-once support-classifier   # report shows dp_epsilon (total so far)
nexus-runtime update inspect <state>/support-classifier/<generation>.nxu   # stats.dp_epsilon_milli
```

Or in `passive-training.json`:

```json
{ "id": "support-classifier", "enabled": true, "kind": "mlp_lora",
  "base": "/home/<user>/models/classifier.safetensors",
  "dataset": "/home/<user>/data/approved-tickets.jsonl",
  "batch": 16, "epochs": 4, "lr": 0.02,
  "dp": { "noise_multiplier": 1.0, "clip_norm": 1.0, "delta": 1e-5, "max_epsilon": 8.0 } }
```

Choosing settings:
- `delta` should be below `1 / rows` (the design uses `1 / rows²`).
- More noise, a smaller batch, or fewer epochs give a smaller ε per run. Measured on the 2000-row test set: batch 64,
  5 epochs, noise 1.0 gives ε ≈ 3.56 and accuracy still rises from 52 % to 97 %.
- `max_epsilon` 8 matches the design's default per-model budget. Values above 10 give weak protection.

Library use: `dp::epsilon(q, sigma, steps, delta)`, `dp::epsilon_composed(&runs, delta)`, and
`VerifyPolicy { max_dp_epsilon: Some(8.0), .. }` for `nxu::verify`.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `ring` | 0.17.14 (already pinned) | `SystemRandom` CSPRNG for noise and sampling | No new dependency. Live OSV.dev query 2026-12-01 for `ring` 0.17.14 on crates.io: no known vulnerabilities |
| `dp-accounting` (Python) | 0.4.4 | Reference only, to produce the expected ε values in tests. Not shipped or used at run time | Test tool only |

## 6. Limitations and known risks

- ε is a bound for the rows in the dataset file as a whole. If one person contributes many rows, their protection is
  weaker by that factor; group rows per person before training if that matters.
- The privacy budget lives in the model's local state. Deleting the state folder resets it. Treat the dataset as spent
  when the budget runs out, rather than resetting state.
- The `dp_epsilon_milli` in a received update is the sender's signed claim. The verifier can check it is present and
  low enough, but cannot prove the sender really trained with DP. Robust aggregation (NT-04) and reputation (NT-10)
  limit the damage from a lying peer.
- `update sign --dp-epsilon` lets a user write any claim for an adapter trained elsewhere. Use it only for adapters you
  trained with DP.
- **The loss values are not covered by ε.** The training loss of each step, `first_loss`, `last_loss` and, for passive
  training, `val_loss_before`, `val_loss_after` and the accuracies are computed from your rows without noise. They are
  shown to you and kept in local state only; they are never written into a `.nxu` file. Do not publish them together with
  an adapter you want to call private. The command line, the job report (`dp_loss_note`) and the desktop card say so.
- Passive training keeps its own list of DP runs per model. A run that is stopped by a request, by the daily minutes or
  by the free-space floor is not in that list: its adapter is deleted and no loss value is reported.
- Two DP runs on the same data that start in the same moment (for example a job and the command line) can overwrite each
  other's ledger entry, because there is no lock between programs. Start them one after the other.
- The LLM privacy ledger is matched by the data file's exact bytes. Training on an edited copy of the same rows starts
  a new ledger; keep one data file per data set. Like the passive budget, the ledger is local and unsigned: deleting
  it resets the spend.
- On small data DP costs a lot of learning: on 32 rows, noise 1.0 (ε 8.3) moved the held-out loss 2.57 → 2.13 where
  plain training reached 0.0007 (section 8). Use DP with more rows, or accept a weaker ε.
- `train-lora` with DP computes one backward pass per sampled example, so a DP step costs about `batch` normal steps.
- DP training learns more slowly and less exactly than normal training. The held-out keep rule still applies, so some
  DP runs are not kept (they still spend budget).
- Floating-point noise from Box-Muller has no known exploitable flaw at these sizes, but it is not the discrete
  Gaussian of the strongest published implementations. `TODO(security)`: consider a discrete Gaussian sampler.

## 7. Troubleshooting

| Message | Meaning | Fix |
|---|---|---|
| `the DP noise multiplier must be within 0.3..=20` | Noise too small to mean anything, or absurdly large | Use 0.8 to 2 for most cases |
| `the DP delta must be above 0 and at most 0.001` | δ too large | Use about `1 / rows` or smaller |
| `the privacy budget (max_epsilon) for this model's data is spent` | All runs together reached the budget | Add new approved data under a new model id, or stop training on this data |
| decision `dp_budget_spent` | This run would pass the budget, so it was not kept | Same as above |
| `this run would bring the privacy spend on this data to epsilon ...` | The ledger of this data file has no room for the run. Refused and cancelled runs count too | Use new data, more noise or fewer steps |
| `the privacy ledger ... could not be written` | The folder of `--dp-ledger` is not writable. The run did not start | Fix the folder's rights or name another folder |
| `dp_required` (verify) | Update has no DP claim, a claim above `max_dp_epsilon`, or clip norm 0 | Train with `--dp-noise`, or lower the ε per run |

## 8. Test evidence

- [`2026-12-26_125713Z_lora-dp_d22ddcc`](../../HistoryTest/runs/2026-12-26_125713Z_lora-dp_d22ddcc/RUN.md): 300 private
  training runs and 300 runs with noise alone, to choose a limit for the learning test that random noise does not cross.
  Loss after 30 steps as a share of the start: mean 0.065, standard deviation 0.013, largest 0.115 with the rows; mean 1.35,
  smallest 1.10 with noise alone. The test's limit is 0.5. Before 2026-12-26 it used a batch of 4 and the limit 0.8, and
  about 1 run in 16 failed by chance.
- [`2026-12-02_013352Z_lora-dp_c08c447`](../../HistoryTest/runs/2026-12-02_013352Z_lora-dp_c08c447/RUN.md): LLM LoRA DP, 20 passed
  (`tests/lora_dp.rs` 5, clipping and job settings 6, `desktop_routes` 3 including the DP refusals, `lora_native` 6).
- [`2026-12-02_013610Z_lora-dp-real_c08c447`](../../HistoryTest/runs/2026-12-02_013610Z_lora-dp-real_c08c447/RUN.md) and
  [`2026-12-02_014314Z_lora-dp-real_c08c447`](../../HistoryTest/runs/2026-12-02_014314Z_lora-dp-real_c08c447/RUN.md): `train-lora` on
  Qwen 2.5 0.5B Instruct (F16 `.nexus`), 32 rows (16 paraphrases of one new fact, 16 replay rows), batch 8, 16 steps,
  lr 5e-4, rank 8, held-out loss on 4 unseen paraphrases:

  | Run | ε (δ 1e-5) | Held-out loss | Time |
  |---|---|---|---|
  | No DP | none | 2.565 → 0.0007 | 178-198 s |
  | `--dp-noise 1.0` | 8.26 | 2.565 → 2.133 | 226 s |
  | `--dp-noise 2.0` | 2.82 | 2.565 → 2.363 | 210 s |

  DP still learns, but far less on a set this small: with 32 rows, the noise needed for a useful ε swamps most of the
  signal. Expect DP to pay off on hundreds of rows or more. Both signed updates carry their ε claim.
- [`2026-12-02_013618Z_lora-dp-desktop_c08c447`](../../HistoryTest/runs/2026-12-02_013618Z_lora-dp-desktop_c08c447/RUN.md): desktop UI 237,
  claude-rust core 173, parity 13 and fixtures check.
- [`2026-12-02_014952Z_runtime_c08c447`](../../HistoryTest/runs/2026-12-02_014952Z_runtime_c08c447/RUN.md): `nexus-runtime` lib and bin
  tests, 867 passed, 3 ignored.
- [`2026-12-01_101309Z_dp-accountant_04453c8`](../../HistoryTest/runs/2026-12-01_101309Z_dp-accountant_04453c8/RUN.md):
  Google `dp-accounting` 0.4.4 reference values for five fixed inputs (the script is in the run's notes). The Rust
  accountant test pins these values to within 1e-9.
- [`2026-12-01_101327Z_dp_04453c8`](../../HistoryTest/runs/2026-12-01_101327Z_dp_04453c8/RUN.md): failed, 33 of 34.
  The passive DP test assumed the first run would be the one kept; the noise made the second run the kept one. The
  product code was right; the test was fixed (see the run's notes).
- [`2026-12-01_101919Z_dp_ab7940a`](../../HistoryTest/runs/2026-12-01_101919Z_dp_ab7940a/RUN.md): 34 passed (`dp`,
  `passive_train`, `nxu`, `train_native`), including composition, noise statistics, DP-SGD still learning, the signed
  ε claim, the budget refusal and `dp_required`.
- [`2026-12-01_101920Z_runtime_ab7940a`](../../HistoryTest/runs/2026-12-01_101920Z_runtime_ab7940a/RUN.md): full
  `nexus-runtime` lib and bin tests, 818 passed, 3 ignored.
