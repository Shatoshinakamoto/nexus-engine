# LoRA training on another machine (LTS-3..LTS-8)

> Plan: [AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN](../roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md), section 6,
> rows LTS-3, LTS-4, LTS-5, LTS-7, LTS-8 and the engine side of LTS-6. Commands:
> [`nexus-runtime lora-provider`](../commands/lora-provider.md), [`nexus-runtime lora-accept`](../commands/lora-accept.md),
> [`nexus-runtime lora-compare`](../commands/lora-compare.md), [`nexus-distil`](../commands/nexus-distil.md).
> Configuration: [lora-provider file](../configuration/lora-provider-json.md). Records:
> [distil-record-formats](../files/distil-record-formats.md). Built on the [data hand-over](lora-data-handover.md) and
> [autonomous distillation](autonomous-distillation.md). Security: CWE-862, CWE-345, CWE-400, CWE-459, NIST AC-3, AU-10.

## 1. Overview

You want a LoRA adapter, another machine has the time to train it. This feature is both sides of that job:

- the **provider** switches the service on, says for whom it works and how much of the machine it gives, and the program
  claims, trains and answers jobs by itself;
- the **requester** asks once, gets claims, releases the data to one provider, and accepts the adapter only after measuring
  it on questions the provider never saw.

Nobody has to trust the other side's numbers, and every step is a signed record, failures included.

**Two things it cannot do.** The provider that trains **can read the training data**; encryption protects the way there and
the file, not the training itself. And a small hidden trigger in an adapter can pass every check here. Do not give an
adapter of a stranger tools or secrets.

## 2. How it works

```mermaid
sequenceDiagram
    participant R as Requester
    participant P as Provider (lora-provider)
    R->>R: nexus-distil job: sign the request
    R-->>P: job record into the inbox
    P->>P: allowed? possible? within the caps?
    P-->>R: outbox: signed claim, data key, benchmark proof
    R->>R: nexus-distil claims: compare the claims<br/>nexus-distil release --release-yes: seal the data for one
    R-->>P: sealed package into the inbox
    P->>P: open, check rows, train, measure on the job's held-out rows,<br/>remove the data, sign the result
    P-->>R: outbox: result, adapter, replay receipt
    R->>R: nexus-runtime lora-accept: same bytes? as ordered?<br/>better on rows the provider never saw?
    R->>R: sign the verdict, copy an accepted adapter
```

| Part | Code |
|---|---|
| Claim, result, verdict; which claim wins | `crates/nexus-distil/src/claim.rs`, `offers.rs` |
| Benchmark proof of the provider's machine | `crates/nexus-distil/src/scores.rs` |
| Licences a service may use | `crates/nexus-distil/src/licence.rs` (`may_serve`) |
| One provider step | `crates/nexus-runtime/src/lora_provider.rs` |
| The signed offer for a training board | `crates/nexus-distil/src/advert.rs` |
| The requester's check | `crates/nexus-runtime/src/lora_requester.rs` |
| Which results a second machine repeats; what a disagreement does | `crates/nexus-distil/src/replay.rs` |
| Distance between two adapters | `crates/nexus-runtime/src/lora_compare.rs` |
| Folder for the community hub | `crates/nexus-distil/src/publish.rs` |
| Orders of the desktop | `crates/nexus-runtime/src/lora_orders.rs`, `claude-ui/src/components/LoraOrders.tsx` |
| Minutes used per day, shared with `distil-auto` | `crates/nexus-runtime/src/day_log.rs` |

**Files, not network.** The two programs read and write folders and never open a connection. Move the files as you like (a
shared folder, a stick, `scp`), or let a P2P gateway with a **training board** carry them: `p2pai train` in nexus-p2p-network
posts jobs and claims and brings data and adapters, and `p2pai train provide` does the provider's part by itself. Every file
is signed or named by a signed record, so the way they travel does not have to be trusted.

**Offering the work on a board.** With a `board` section in its file the provider keeps a signed offer in
`outbox/offer.json`: which models, how many hours, how much memory, strangers or not, and for how many credits. The offer
names one board and one account there, so a copy is worth nothing elsewhere. It lives a week unless you say otherwise, is
written again after half of that or when the terms change, and disappears when you switch the service off. It promises
nothing: each job is still judged by the rules below.

**Which jobs a provider takes.** Named requesters (`requesters`) always go first. With `"level": "open"` it also takes
jobs of strangers, but only jobs whose requester marked the data `public`, never more places than `max_open_claims`, and one
job per stranger. A job is refused when the model is not on the list, its licence does not allow the service, the data or
the hours are over the caps, or the machine cannot show the benchmark score the job asks for.

**Which provider a requester gets.** Not by chance and not by who answers first. `nexus-distil claims` orders the claims
that hold by (1) the share of the provider's earlier jobs that you, or requesters you believe, accepted (Wilson 95 % lower
bound), (2) fewer rejected and disputed jobs, (3) a rank that follows from the job and the key, so that every reader gets the same answer.
When the job asks for a benchmark score, a claim counts only with signed proof measured on that provider's own hardware.

**The two checks.** The provider measures the loss on the last `heldout_rows` rows of the data and keeps the adapter when
it falls by at least 1 %. The requester does not use that number. It measures again on its own rows, which must not appear in
the data it sent, and lets the model answer 100 of them without and with the adapter (`--check-answers`). The rule is the
one of an own lesson ([keep or drop](autonomous-distillation.md#how-it-works)).

### Repeating a job

The two checks above show that an adapter helps on your rows. They do not show that it was trained on **your data only**: a
provider could change a few rows, sign a receipt that says otherwise, and still lower the loss. Doing the same training
again on another machine shows it.

1. `nexus-distil repeat RESULT` draws whether an accepted result is repeated. A provider's first job always is. After that
   the share falls with every accepted job, to 1 in 20 at the least. The draw is your signature over the result's content id,
   so the provider cannot know beforehand, and drawing again gives the same answer. The second job looks like any other job.
2. The usual steps follow: claims, release, `lora-accept`. A machine that already delivered this adapter does not get the
   second job.
3. `nexus-runtime lora-compare` measures how far the two weight changes are apart, matrix by matrix, and signs the answer.

**Agrees** means at most 2 % apart in the matrix where they differ most. **Disagrees** cannot say which machine did something
else, so the job then counts for neither of them and the adapter cannot be shared, until a third machine agrees with one.

Why 2 %. The same training gives the same bytes only on the same kind of processor; others round a little differently in every
step. Measured with Qwen2.5-0.5B-Instruct (Q4_K_M), 40 rows, 40 steps, one row per step, on a cloud machine:

| Second training | Distance where they differ most | Over all matrices |
|---|---|---|
| Other mathematics library (last digits of `exp`, `log`, `sin`), 5 steps | 0.16 % | 0.03 % |
| The same, 40 steps | 0.09 % | 0.02 % |
| Program without the AVX-512 matrix kernels, as on an older processor, 40 steps | 0.31 % | 0.05 % |
| **Another real machine**: Windows PC with a Ryzen 9 5900X against the Linux cloud machine, 40 steps ([run](../../HistoryTest/runs/2026-12-26_195500Z_lora-service_e6627d6/RUN.md)) | 0.30 % | 0.05 % |
| Cheating: the last of 40 steps left out | 3.5 % | 2.7 % |
| Cheating: one of 40 answers replaced by a very different one | 73 % | 58 % |

Honest differences did not grow from 5 to 40 steps. One left-out step weighs less in a longer training, by the numbers above
under 2 % from about 70 steps on, so a provider that skips one step of a thousand is not found. A few changed rows are what
the check is for. A changed row that says almost the same as the right one moves the weights less than the one in the table.

What this check cannot do:

- It costs a second training. It is a sample, not a proof for every job.
- Two machines of one person can agree on the same wrong adapter. Name providers you know with `--providers`.
- Two really different machines were compared once (PC check LTS-PC-2, 0.30 %). Processors of other makers and other kinds,
  such as ARM, were not.
- Very long trainings were not measured. If honest machines disagree there, the job is only disputed, nobody is blamed.

### Sharing an accepted adapter

`nexus-distil share` turns an accepted adapter into a folder for `nexus-share pack --kind lora`: the adapter, a README made
from the signed numbers, the licence text and the signed records. Sharing is a second yes: **text that an adapter was trained
on can sometimes be read back out of it**, so without a signed `public` mark on the data the command prints that sentence and
stops until you add `--leak-yes`. Nothing is sent by this step. [Options](../commands/nexus-distil.md#sharing-an-adapter).

### From NEXUS Desktop

Model Workshop › Train LoRA starts with one question, **Where to train**, and says for each answer who can read the data:

| Where | Who can read your training data | What protects it |
|---|---|---|
| This computer | Nobody else | The data never leaves the computer |
| Machines I trust | The machine you choose can read all of it | You name the machines by their keys. The file is encrypted on the way and deleted after the job, but nobody can prove a deletion on another machine |
| The network | A machine you do not know can read it, and may pass it on | Nothing. Only data that you mark as public is accepted |

The desktop does the requester's steps through the runtime server, with the same rules and the same signed records as the
commands. It keeps everything in one owner-only folder, `lora-orders` beside the other settings:

```text
lora-orders/
  keys/ ledger/          your signing key and records
  orders/                private notes: names and paths of your files
  adapters/              accepted adapters
  exchange/out/          what may leave: <job>.json, <job>.nxl with <job>.claim, <job>.verdict.json
  exchange/in/<job>/     what came back: one folder per machine
```

The runtime still opens no connection for this. `p2pai train carry --folder .../lora-orders/exchange` (nexus-p2p-network)
moves the files over a gateway with a training board; without a gateway you copy them yourself.

| State of a job | Meaning | Your step |
|---|---|---|
| Waiting | Signed; no machine that fits has offered yet | Let the files travel |
| Offer | A machine is chosen by the rule above, never by chance | **Send the data**: the second yes. The package is made for this machine only |
| Training | The package is made; no answer yet | Wait. After the claim and the job's hours are over, offers are shown again |
| Adapter here | Result, adapter and receipt arrived | **Check the adapter**. For a job with credits, do it within seven days: a gateway pays the machine after that |
| Accepted, Rejected, No adapter | The signed end | An accepted adapter is a version of the model, switched off. Switch it on in the tab Passive training |

**Remove** takes a job and its files in `exchange` away. Signed records, accepted adapters and your data files stay.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A machine works for others without its owner's wish | `level` is `off` unless the file says otherwise; a missing or broken file counts as `off`, also in the middle of a job | NIST AC-3; CWE-636, CWE-862 |
| Private data reaches a stranger | The job record itself refuses `private` data anywhere but at home and anything but `public` for strangers; checked when signing, claiming, sealing and opening | NIST AC-4; CWE-200 |
| Data goes to the wrong machine | It is sealed to the data key signed by the key that signed the claim | CWE-345, CWE-311 |
| Plain data stays on the provider | Owner-only files in one work folder, only while a job trains; overwritten and removed after the job, after a crash at the next step, and also when the switch is off. The result says `data_wiped`, which is **the provider's word** | CWE-226, CWE-459 |
| Jobs use up the provider | One job at a time; caps on hours per job, minutes per day, memory, data size, open claims, adapter size and free disk; at most two starts per job; a claim that got no data runs out | NIST SC-5; CWE-400, CWE-770 |
| A row reads a file of the provider | Rows are strict pairs of text; a row that names a picture or sound file is refused | CWE-73, CWE-20 |
| A job trains forbidden content | The locked child-safety rule runs on every row: `data_refused` | - |
| The provider sends another or an untrained adapter | Signed result names the exact bytes; adapter and receipt must show the ordered settings and the digest of the sent rows; own measurement on unseen rows decides | NIST SI-7; CWE-345 |
| A crafted adapter file | The runtime's update verifier: size, shapes, finite values, largest change 5 %, base model by SHA-256 | CWE-20, CWE-400 |
| A provider trains on the test | Held-out rows that were in the sent data are refused (`heldout_was_sent`) | CWE-345 |
| A provider makes keys to look good | Only verdicts of requesters you believe count, a provider's own never; proven providers go before new keys; `--providers` limits the choice | CWE-345 |
| A provider trains on changed rows and signs a false receipt | A drawn share of results is trained again by another machine and compared; the provider cannot foresee the draw; a disputed result counts for nobody and cannot be shared | NIST SI-7; CWE-345, CWE-330 |
| A provider sends its old adapter as the "second" one | A machine that already trained the same job is refused (`trained_it_before`) | CWE-345 |
| A click sends data to another machine than the one on the screen | The release names the claim that was shown; when another one would be chosen by now it is refused (`choice_changed`) | NIST AC-4; CWE-367 |
| A program without the owner's token orders, releases or reads jobs | Both routes need the management token; the desktop asks in a system dialog before it signs, sends, checks or removes; a release is a security event | NIST AC-3, AU-2; CWE-306 |
| A request names a file or folder of the server | Jobs are found by comparing ids with the own list; answers name no data file (they do name the exchange folder) | CWE-22, CWE-209 |
| Private text leaves inside a shared adapter | Second yes with a plain warning; only the one who ordered the job can prepare it; the job record with the hash of the data stays at home | NIST AC-4; CWE-200, CWE-862 |
| Somebody denies or edits history | Signed chains; two histories of one key are proof against it, and that key stops counting on both sides | NIST AU-10 |
| Errors tell strangers about the machine | Signed reasons are fixed codes; refusals are shown to the provider's owner only | CWE-209 |

Not solved, by design or yet: the provider can read and keep the data; a hidden trigger in the adapter, when it came with
your own data or when the job was not drawn for a repeat; two providers of one person. Following these controls is not a
certification.

## 4. How to use it

**Provider.** Write [the configuration](../configuration/lora-provider-json.md) and run the step on a timer:

```bash
nexus-distil data-key --key-dir keys                    # shows this machine's key ("signer"): give it to requesters
nexus-runtime lora-provider --config provider.json --every-minutes 5
```

**Requester in NEXUS Desktop.** Model Workshop › Train LoRA › *Machines I trust* or *The network*. You need two `.jsonl`
files with one `{"prompt", "answer"}` object per line: the training data, and other rows for your own check, which never
leave. Give *Your key* (at the bottom of the card) to the owner of a machine you trust, who adds it to `requesters`, and
paste the key of that machine (`nexus-distil data-key`, field `signer`) into the form. Then run the carrier beside the server:

```bash
p2pai train carry --folder ~/.config/nexus/lora-orders/exchange      # the card shows the folder of your system
```

**Requester on the command line.** The job names the model, the data and what it needs. The last `heldout_rows` rows of the data are the ones
the provider measures on; keep other rows for your own check.

```bash
nexus-distil job job-spec.json --ledger ledger --key-dir keys                  # prints job_cid
#   job-spec.json: a complete example is in docs/files/distil-record-formats.md
#   send ledger/<job_cid>.json to the providers' inbox; collect the folder outbox/<job_cid> of each
nexus-distil claims ledger/<job_cid>.json from-provider-a from-provider-b --ledger ledger --key-dir keys
nexus-distil release ledger/<job_cid>.json from-provider-a from-provider-b --data train.jsonl \
  --out <job_cid>.nxl --ledger ledger --key-dir keys --release-yes
#   send <job_cid>.nxl to the inbox of the provider named in "pick"; collect its outbox/<job_cid> again
nexus-runtime lora-accept --job ledger/<job_cid>.json --from from-provider-a --model base.gguf \
  --data train.jsonl --heldout my-own-rows.jsonl --ledger ledger --key-dir keys --out accepted.nxu --check-answers 100
```

**A second opinion, and sharing.**

```bash
nexus-distil repeat <result_cid> --ledger ledger --key-dir keys        # signs a second job when the draw says so
#   claims, release and lora-accept again for that job, then
nexus-runtime lora-compare --first <result_cid> --first-adapter accepted.nxu --second <second_cid> \
  --second-adapter second.nxu --ledger ledger --key-dir keys
nexus-distil share <result_cid> --adapter accepted.nxu --title "Unit conversions" --base-name Qwen/Qwen2.5-0.5B-Instruct \
  --base-licence apache-2.0 --licence-file LICENSE --out to-share --ledger ledger --key-dir keys --leak-yes
```

An accepted adapter is a file. Nothing switches it on; `nexus-runtime run base.gguf --adapter accepted.nxu --chat --prompt "..."` uses it.

## 5. Dependencies

No new package. The provider and the requester use the workspace's own crates and the packages listed on the page of the
[data hand-over](lora-data-handover.md#5-dependencies), at the same versions.

## 6. Limitations and known risks

| Limit | What to do |
|---|---|
| **The provider can read the data**, and nobody can prove that it was deleted | Mark data `private` unless you accept that; name only machines you trust |
| These programs do not use the network | Move the files yourself or use `p2pai train` with a gateway that has a training board |
| CPU training only. A job that asks for graphics memory is refused (`no_gpu_offered`) | - |
| Plain LoRA jobs only. A job with a teacher (`distil`) is refused; lessons at home use [`distil-auto`](../commands/distil-auto.md) | - |
| Power is checked before a job starts, not while it runs | Set `max_hours_per_job` low on a laptop |
| Memory: the caps cover the weights the trainer holds; the working memory comes on top (see "Measured") | Leave a margin in `max_ram_mb` |
| Jobs of the desktop are not repeated on a second machine and not prepared for sharing by a click | Use `nexus-distil repeat` and `share` with `lora-orders/ledger` and `lora-orders/keys` |
| Each job is claimed once. After a lost claim the requester signs a new job | - |
| The adapter is valid for 720 hours, the most the verifier allows. After that `lora-accept` and the runtime refuse it | Check it in time |
| A machine that offers a benchmark score needs one key for its benchmark cards and its ledger | Copy the benchmark key file to `keys/distil-ed25519.pk8` before the first step, on the same machine only |
| Older programs stop at the new record kinds, and at jobs that name `heldout_rows` | Update both sides |

## 7. Troubleshooting

In the desktop: **Waiting** with a reason such as "no claim holds" means that files arrived and none fits; the card names
the reason per machine. *The job folder is in use* means that a check or a command works on the same ledger.

The provider's step prints `state` and, for every file it left alone, a `reason`:
[list with fixes](../commands/lora-provider.md#reasons). The requester's codes are on the page of
[`lora-accept`](../commands/lora-accept.md#codes) and [`lora-compare`](../commands/lora-compare.md#codes), those of the choice,
of `repeat` and of `share` on the page of [`nexus-distil`](../commands/nexus-distil.md#output-and-exit-codes).

## 8. Measured

One run of the gate [`lts_service_real.sh`](../commands/lts-service-real.md) with Qwen2.5-0.5B-Instruct (Q4_K_M) on a cloud
machine with 4 processor cores (2026-12-26): 160 GSM8K rows, 24 of them held out for the provider, 40 steps, rank 8,
learning rate 0.0002, and 24 rows of the requester that the provider never saw.

| What | Value |
|---|---|
| Training, with the provider's own measurement | 5.1 minutes, memory peak 10.7 GiB |
| Provider's held-out loss | 0.8928 before, 0.6087 after |
| Requester's check, loss and 24 answers without and with the adapter | 8.4 minutes, memory peak 7.3 GiB |
| Requester's held-out loss | 0.9254 before, 0.6616 after (29 % lower) |
| Requester's answers | 15 of 24 right before, 13 after (3 gained, 5 lost): `no_clear_difference` |
| Largest change of a weight matrix | 2.0 % (the cap is 5 %) |

So the service works and the loss falls, but **this short training did not make the answers better**. Showing a gain needs
far more questions ([sample sizes](../commands/nexus-distil.md)) and a longer training.

## 9. Test evidence

| Run | What it shows | Result |
|---|---|---|
| [`2026-12-26_134434Z_lora-service_b736f35`](../../HistoryTest/runs/2026-12-26_134434Z_lora-service_b736f35/RUN.md) | The whole service with a real model, one requester and two provider machines (section 8) | pass |
| [`2026-12-26_142417Z_runtime_e692ed2`](../../HistoryTest/runs/2026-12-26_142417Z_runtime_e692ed2/RUN.md) | The whole `nexus-runtime` package, with `tests/lora_service.rs` (6 passed) | 3,642 passed, 19 failed: 14 at the free-space guard of a nearly full test machine, 5 without their downloaded models |
| [`2026-12-26_144923Z_runtime_1f7120b`](../../HistoryTest/runs/2026-12-26_144923Z_runtime_1f7120b/RUN.md) | The 7 test programs with those 14 tests again, with free space | 102 passed, 0 failed |
| [`2026-12-26_145318Z_runtime_6bc547f`](../../HistoryTest/runs/2026-12-26_145318Z_runtime_6bc547f/RUN.md) | The 5 real-model tests again, with their models | 5 passed, 0 failed |
| [`2026-12-26_142415Z_distil_e692ed2`](../../HistoryTest/runs/2026-12-26_142415Z_distil_e692ed2/RUN.md) | The `nexus-distil` package: claims, choice, offers, hand-over, records | 86 passed, 0 failed |
| [`2026-12-26_134000Z_distil_fcc3447`](../../HistoryTest/runs/2026-12-26_134000Z_distil_fcc3447/RUN.md) | The `nexus-distil` package on the owner's Windows PC, one state earlier (before the offer for a training board) | 74 passed, 0 failed |
| [`2026-12-26_195500Z_lora-service_e6627d6`](../../HistoryTest/runs/2026-12-26_195500Z_lora-service_e6627d6/RUN.md) | The same training on the owner's Windows PC, compared with the cloud machine's adapter (LTS-PC-2) | pass: 0.30 % apart, limit 2 % |
| [`2026-12-26_194500Z_distil_e6627d6`](../../HistoryTest/runs/2026-12-26_194500Z_distil_e6627d6/RUN.md) | The `nexus-distil` package on the owner's Windows PC | 106 passed, 0 failed |
| [`2026-12-26_210544Z_distil_51eb04a`](../../HistoryTest/runs/2026-12-26_210544Z_distil_51eb04a/RUN.md) | `nexus-runtime` after the repairs of 26 December: a job on a full drive waits, finished jobs free their place, copied outboxes | 1,909 passed, 0 failed, 13 need a real model or a PC |
| [`2026-12-26_172244Z_lora-service_e98924c`](../../HistoryTest/runs/2026-12-26_172244Z_lora-service_e98924c/RUN.md) | `nexus-runtime` with `lora-compare` and the repeat of a job (LTS-7) | 1,878 passed, 0 failed, 13 need a real model or a PC |
| [`2026-12-26_171343Z_distil_e98924c`](../../HistoryTest/runs/2026-12-26_171343Z_distil_e98924c/RUN.md) | `nexus-distil` with `repeat` and `share` (LTS-5, LTS-7) | 103 passed, 0 failed |
| [`2026-12-26_181328Z_lora-service_64beeaf`](../../HistoryTest/runs/2026-12-26_181328Z_lora-service_64beeaf/RUN.md) | `nexus-runtime` with the orders of NEXUS Desktop (LTS-8): from an order to a checked adapter, and the route in a real server process | 1,881 passed, 0 failed, 13 need a real model or a PC |
| [`2026-12-26_182324Z_desktop_64beeaf`](../../HistoryTest/runs/2026-12-26_182324Z_desktop_64beeaf/RUN.md) | The window's choice, form and job list; the desktop core's actions and dialogs | 51 core tests and all window tests passed |

Marked invalid: [`2026-12-26_135908Z_runtime_b736f35`](../../HistoryTest/runs/2026-12-26_135908Z_runtime_b736f35/RUN.md). The disk was full while the tests were built; no test ran. [`2026-12-26_174333Z_lora-service_d615c74`](../../HistoryTest/runs/2026-12-26_174333Z_lora-service_d615c74/RUN.md): too little free disk again, 6 tests met the free-space guard; repeated as `…181328Z…` above. And [`2026-12-26_171409Z_lora-service_e98924c`](../../HistoryTest/runs/2026-12-26_171409Z_lora-service_e98924c/RUN.md): the
compiler ran out of memory; no test ran.
