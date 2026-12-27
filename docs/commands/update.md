# `nexus-runtime update`: sign, verify, inspect, combine and compress `.nxu` model updates

Feature page: [`features/nxu-updates.md`](../features/nxu-updates.md). Format: [`files/nxu-format.md`](../files/nxu-format.md).

```text
nexus-runtime update sign    --adapter A.safetensors --base B.safetensors --out X.nxu --arch FAMILY --alpha N [options]
nexus-runtime update verify  X.nxu --base B.safetensors|B.nexus [--arch FAMILY] [--max-rel-norm R] [--max-mib N] [--require-pq] [--trusted-pq-key SHA256]...
nexus-runtime update inspect X.nxu [--max-mib N]
nexus-runtime update replay  X.nxu --model M --data D.jsonl [--lr R] [--batch N] [--seed N] [--role ROLE]... [--sweep] [--max-resident-mb MB] [--max-mib N] [--receipt X.nxr]
nexus-runtime update aggregate --inbox DIR --base B.safetensors|B.nexus --arch FAMILY --out Y.nxu [options]
nexus-runtime update pack   X.nxu --out X.nxz [--stride 1|2|4] [--against PREV.nxu] [--max-mib N]
nexus-runtime update unpack X.nxz --out Y.nxu [--against PREV.nxu] [--max-mib N]
```

**Privileges:** a normal user. Never run as root or administrator: the key file is created owner-only in the user's
profile. Offline only; no network access.

**Output:** JSON on stdout. On success `{"ok": true, ...}`, exit code 0. On refusal `{"ok": false, "refusal": "<code>"}`,
exit code 1, and a one-line error on stderr. Reason codes are listed in [`files/nxu-format.md`](../files/nxu-format.md).

**Free space:** `sign`, `aggregate`, `pack` and `unpack` keep the free-space floor of
[`growth-limits`](growth-limits.md) on the drive of the output: 10 GiB unless you change it
(`nexus-runtime growth-limits --set-min-free-gib N`, 0 = off; `NEXUS_GROWTH_MIN_FREE_GIB` wins over the file). When the
file would not fit above the floor, or the free space or the limits file cannot be read, the command writes nothing,
prints `disk-floor:` with the figures and ends with exit code 1.

**Environment:** `NEXUS_REQUIRE_PQ=1` makes every command here refuse files without an ML-DSA-65 signature
(`pq_required`), also the commands that have no option for it; `sign --classical` then refuses to write one.
`NEXUS_UPDATE_KEY` names the signing key file. Its ML-DSA-65 companion `mldsa65.pk8` (NTI-91) lives in the same folder
and is created with the same owner-only rules. When it is unset, the key is `update-signing/ed25519.pk8` in the folder of
the growth-limits policy file: `%APPDATA%\nexus\` on Windows, `$XDG_CONFIG_HOME/nexus/` (or `~/.config/nexus/`)
elsewhere, or the folder of `NEXUS_GROWTH_LIMITS` when that is set.

## `update sign`

Signs a LoRA adapter for a base model into a new `.nxu`. PEFT names (`base_model.model.` prefix) are accepted. The
signer verifies its own output against the base before writing and never overwrites an existing file.

| Option | Type | Default | Allowed | What it does / security note |
|---|---|---|---|---|
| `--adapter` | path | required | `.safetensors` with `<target>.lora_A.weight` / `.lora_B.weight` | Untrusted input, read through the bounds-checked reader. |
| `--base` | path | required | single-file `.safetensors` | Hashed (SHA-256) and shape-checked. |
| `--out` | path | required | must not exist | Written via `.part` + hard link (CWE-59). |
| `--arch` | string | required | `[a-z0-9._-]`, 1-32 | Base family id in the manifest. |
| `--alpha` | number | required | above 0, at most 1000 | LoRA alpha; scaling is alpha / rank. |
| `--rows` | integer | 0 | 0 to 1e12 | Claim only. |
| `--steps` | integer | 0 | 0 to 1e12 | Claim only. |
| `--dp-epsilon` | number | none | 0 to 1e6 | Claim only; the network mode will rely on its own accountant. |
| `--clip-norm` | number | 0 | 0 to 1e6 | Claim only. |
| `--parent` | hex | none | 64 lowercase hex | Provenance chain. |
| `--lifetime-days` | integer | 30 | 1 to 30 | Validity window (replay limit, CWE-294). |
| `--key` | path | see Environment | file path | Created on first use, together with `mldsa65.pk8` next to it: owner-only (Unix 0600, folder 0700; Windows a protected DACL for your account only). A key file that others can read or change is refused (`signing-key-file-not-private` / `pq-key-file-not-private`). **Keep both private**: anyone with them can sign as you. |
| `--classical` | flag | off | | Write format **v1** (Ed25519 only) for peers older than NTI-91. Off = format **v2**, hybrid Ed25519 + ML-DSA-65 (NTI-91). **Security:** v1 has no post-quantum signature; use only for old peers. |

Every `.nxu` that NEXUS writes is format v2 unless `--classical` is given here. The commands (`update sign`,
`update aggregate`, `train-lora`, `passive run-once`) and network rounds do so since 2026-12-12. The jobs of the
runtime server (LoRA training and aggregate, which the desktop starts), its passive training loop and signing in the
desktop do so only since 2026-12-26: files they made before carry the Ed25519 signature alone, and a peer that
requires the ML-DSA-65 signature refuses them.

## `update verify`

Runs every verifier check. Use this before using an update from anyone.

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `FILE` | path | required | regular file, no symlink | The untrusted update. |
| `--base` | path | required | single-file `.safetensors`, or `.nexus` (since 2026-12-06) | The base you trust. A `.nexus` base is hashed and read through the runtime's own bounded loader. |
| `--arch` | string | none | family id | Also require this family. With a `.nexus` base it must equal the family the file records, or the update is refused `wrong_base`. |
| `--max-rel-norm` | number | 0.05 | above 0, at most 1 | Cap of the relative change per target. Raising it weakens the poisoning bound. |
| `--max-mib` | integer | 256 | 1 to 4096 | Largest file read (checked before reading). |
| `--require-pq` | flag | off, or `NEXUS_REQUIRE_PQ` | | Refuse files without an ML-DSA-65 signature (format v1) with `pq_required` (NTI-91). Turn on once every signer you accept writes v2. The key of that signature may be any key; name the ones you accept with `--trusted-pq-key`. |
| `--trusted-pq-key` | SHA-256, repeatable | none | 64 lowercase hex characters | Accept only files signed with one of these ML-DSA-65 keys, otherwise `peer_not_trusted`; a v1 file is refused with `pq_required`. `update inspect` and `update verify` print the value as `pq_key_sha256`. Get it from the signer over a channel you trust, not from the file you want to check (CWE-347, NIST IA-3). |

The output names the ML-DSA-65 key as `pq_key_id` (short) and `pq_key_sha256` (the value to pin) for v2 files (also in
`update inspect`).

## `update replay`

Re-runs the training an update claims and checks that it gives the **same adapter bytes** (roadmap NT-16). Native
LoRA training is bit-reproducible on one machine, across thread counts and resident or swept mode
([`research/nt12-verifiable-training.md`](../research/nt12-verifiable-training.md)), so a match shows the update is
exactly what honest training on that data with those settings produces. Use it on rounds trained from public or
shared data, or between your own machines. It costs as much as the original training.

Rank, alpha, step count and number format are read from the update; the rest must be the original run's.

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `FILE` | path | required | regular file | The update to check (untrusted; authenticated first). |
| `--model` | path | required | `.nexus` or GGUF | The base. Its SHA-256 must equal the update's base, checked before any training. |
| `--data` | path | required | JSONL | The training data the update claims. |
| `--lr` | number | 0.001 | (0, 1] | Original learning rate (`--lr auto` runs cannot be replayed). |
| `--batch` | integer | 4 | 1 to 64 | Original batch size. |
| `--seed` | integer | 1 | any | Original initialisation seed. |
| `--role` | string, repeatable | trainer default | LoRA roles | Original roles. |
| `--sweep` | flag | off | | Replay slice-swept (same bytes, less memory). |
| `--max-resident-mb` | integer | none | MiB | Memory budget, as for `train-lora`. |
| `--max-mib` | integer | 256 | 1 to 4096 | Largest update file read. |
| `--receipt` | path | none | file, at most 16 KiB | Signed replay receipt from `train-lora --receipt` ([format](../files/replay-receipt.md)). Its lr, batch, seed and roles replace the flags above; the data must have the SHA-256 it names. |

With a receipt (roadmap NT-17), only the data is needed: the receipt is signed by the update's own key and names the
update's body hash, steps, rank and alpha, so it cannot be moved to another update or edited. A receipt is a claim;
only a replay that gives the same bytes proves anything.

Output: the trainer's own report line, then `{"replay": {"ok": true|false, "claimed_body_sha256": ..., "replayed_body_sha256": ...}}`.
Exit code 0 on a match, 1 otherwise. Refused before training: a forged or expired file, a different base, an update
trained with differential privacy (its noise comes from the OS CSPRNG and cannot be reproduced, by design), mixed
number formats.

Security: the replay trains into a fresh owner-only temp folder with a throw-away key and deletes it afterwards; the
throw-away key signs nothing that leaves that folder. Measured 2026-12-07: different machines do NOT give the same
bytes (AMD Ryzen 9 5900X on Windows vs Intel Xeon on Linux differ at the 7th digit of the first loss), so replay only
verifies on the same CPU and OS class as the trainer ([run](../../HistoryTest/runs/2026-12-07_193220Z_nt-pc-pass_6e29c12/RUN.md)).

```bash
nexus-runtime update replay round.nxu --model base.nexus --data public-rows.jsonl --lr 5e-4 --batch 2
# With a receipt written by train-lora --receipt round.nxr
nexus-runtime update replay round.nxu --model base.nexus --data public-rows.jsonl --receipt round.nxr
```

Evidence: [`HistoryTest/runs/2026-12-07_071511Z_nt16-update-replay_024bf12`](../../HistoryTest/runs/2026-12-07_071511Z_nt16-update-replay_024bf12/RUN.md).

## `update inspect`

Checks structure, canonical form, manifest, signature, validity and body hash, then prints the manifest and tensor
table. It does **not** check the update against a base: use `verify` for that.

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `FILE` | path | required | regular file | The untrusted update. |
| `--max-mib` | integer | 256 | 1 to 4096 | Largest file read. |

## `update aggregate`

Combines the verified updates in a folder into one new signed `.nxu` (roadmap NT-04; feature page
[`features/robust-aggregation.md`](../features/robust-aggregation.md)). Every input goes through the full verifier first;
refused files are listed in `refused_files` with their reason code. The output is re-verified before it is written.

| Option | Type | Default | Allowed | What it does | Security note |
|---|---|---|---|---|---|
| `--inbox` | path | required | folder | Only `*.nxu` regular files directly in it are read, sorted by name. | Links and other files refused (CWE-59). |
| `--base` | path | required | single-file `.safetensors`, or `.nexus` (since 2026-12-26) | The base every update must be for. `train-lora` makes updates for `.nexus` files, so use the same file here. | Checked by hash and shapes. A `.nexus` base is read through the runtime's own bounded loader. |
| `--arch` | string | required | family id | Required of inputs, written to the output. | With a `.nexus` base it must equal the family that the file records, or the command refuses with `wrong_base`. |
| `--out` | path | required | must not exist | Output `.nxu`. | Never overwrites. |
| `--method` | string | `trimmed-mean` | `trimmed-mean`, `median`, `multi-krum` | Robust combination. | Any other value refused. |
| `--trim` | number | 0.2 | 0 to below 0.5 | Fraction trimmed from each end per coordinate (`trimmed-mean`): rounded down, but at least one update per end when above 0. | 0 is a plain mean of the clipped deltas: weak against bad updates. |
| `--krum-f` | integer | 1 | needs `2f + 3` updates | Bad updates Multi-Krum assumes. | Set at least the number of bad updates you expect. |
| `--rank` | integer | 8 | 1 to 64 | Output rank (lowered to the smallest target side). | |
| `--min-updates` | integer | 3 | at least 3 | Fewest updates that must count. | |
| `--reference` | path | none | `.nxu` for the same base | Your own trusted update: weights by cosine similarity, away = 0. | Verified with a 100 % norm cap (your own file). |
| `--max-rel-norm` | number | 0.05 | above 0, at most 1 | Verifier cap for inputs and output. | Raising it weakens the poisoning bound. |
| `--max-files` | integer | 256 | 1 to 4096 | Most `.nxu` files in the inbox (more = refused). | CWE-400 |
| `--max-mib` | integer | 256 | 1 to 4096 | Largest input file. | CWE-400 |
| `--key` | path | `NEXUS_UPDATE_KEY` or per-user | | Signing key for the output. | Created owner-only on first use. |

## `update pack`

Losslessly compresses a signed `.nxu` into a `.nxz` (roadmap NT-13; feature page
[`features/compressed-updates.md`](../features/compressed-updates.md), format [`files/nxz-format.md`](../files/nxz-format.md)).
The input's structure and signature are checked first, so junk is never packed. One DEFLATE pass; a second pass gains
nothing (measured). Prints `update_id`, `codec`, `stride`, `nxu_bytes`, `nxz_bytes` and `ratio`.

| Option | Type | Default | Allowed | What it does | Security note |
|---|---|---|---|---|---|
| `FILE` | path | required | regular file | The signed `.nxu`. | Size-capped read, links refused (CWE-59). |
| `--out` | path | required | must not exist | Output `.nxz`. | Never overwrites. |
| `--stride` | integer | 2 | 1, 2, 4 | Byte-shuffle group: 2 for BF16/F16 tensors, 4 for F32, 1 for none. | Only affects ratio. |
| `--against` | path | none | an earlier `.nxu` | Send only the XOR difference from this file (round delta); the receiver must hold the same file. | Its SHA-256 goes in the header. |
| `--max-mib` | integer | 256 | 1 to 4096 | Largest input file. | CWE-400 |

## `update unpack`

Turns a received `.nxz` back into the exact `.nxu` bytes. The declared size is checked against `--max-mib` before any
decoding, the stream must decode to exactly that size, the SHA-256 must match, and the result must pass the `.nxu`
structure and signature checks before it is written. On refusal it prints `{"ok": false, "error": "...wire_<code>"}`
or the `.nxu` reason and writes nothing. Run `update verify` on the output to check it against your base.

| Option | Type | Default | Allowed | What it does | Security note |
|---|---|---|---|---|---|
| `FILE` | path | required | regular file | The untrusted `.nxz`. | Size-capped read, links refused. |
| `--out` | path | required | must not exist | Output `.nxu`. | Never overwrites. |
| `--against` | path | none | the previous `.nxu` | Needed for a round delta; its SHA-256 must equal the one in the header. | Wrong file = `wire_missing_previous`. |
| `--max-mib` | integer | 256 | 1 to 4096 | Largest `.nxz` and largest decoded `.nxu`. | Decompression-bomb cap (CWE-409). |

## Examples

```bash
# Basic
nexus-runtime update inspect shared.nxu

# Compress for the network, then a round delta, then receive both
nexus-runtime update pack round1.nxu --out round1.nxz
nexus-runtime update pack round2.nxu --out round2.nxz --against round1.nxu
nexus-runtime update unpack round2.nxz --out got2.nxu --against round1.nxu

# Common: sign, then verify before passing it on
nexus-runtime update sign --adapter run1/adapter.safetensors --base models/base.safetensors \
  --out run1.nxu --arch qwen2 --alpha 16 --rows 5000 --steps 400
nexus-runtime update verify run1.nxu --base models/base.safetensors --arch qwen2

# Advanced: stricter cap, separate project key, DP claim, provenance chain
NEXUS_UPDATE_KEY=$HOME/.config/nexus/update-signing/lab.pk8 \
nexus-runtime update sign --adapter gen2.safetensors --base base.safetensors --out gen2.nxu \
  --arch llama --alpha 8 --dp-epsilon 8 --clip-norm 1 --parent "$(sha256sum gen1.nxu | cut -d' ' -f1)" --lifetime-days 7
nexus-runtime update verify gen2.nxu --base base.safetensors --max-rel-norm 0.02

# Aggregate received updates with Multi-Krum, then verify the result
nexus-runtime update aggregate --inbox inbox/ --base base.safetensors --arch llama --out round.nxu \
  --method multi-krum --krum-f 2 --rank 4
nexus-runtime update verify round.nxu --base base.safetensors --arch llama

# The same for updates that train-lora made for a .nexus model
nexus-runtime update aggregate --inbox inbox/ --base model.nexus --arch qwen2 --out round.nxu
```

## In the desktop app and over HTTP (2026-11-30)

For `.nexus` models, NEXUS Desktop offers `verify`, `inspect` and `aggregate` in **Models › Model Workshop › Updates
(.nxu)** (feature page [`features/desktop-native-runtime.md`](../features/desktop-native-runtime.md)). The runtime
routes behind it are management routes (token and local origin):

| Route | Same as | Notes |
|---|---|---|
| `POST /v1/nexus/updates/verify` | `update verify FILE --base M` | The base is a `.nexus` model (name in the models folder or absolute path), not a `.safetensors`. `max_rel_norm` above 0 to 1. Read-only. |
| `POST /v1/nexus/updates/inspect` | `update inspect FILE` | Also accepts a finished job's id. |
| `POST /v1/nexus/jobs/aggregate` | `update aggregate --inbox DIR --base M --arch <model's family>` | Runs as a job (cancel, caps, production record). Takes listed files and/or an inbox; inbox links, folders and oversized files are left out and named in `skipped`. The family is the model's own. The key is the runtime's (`NEXUS_UPDATE_KEY` or the per-user key). Needs `confirmed: true`; the desktop asks first. |

`update aggregate` and the job share one implementation (`crates/nexus-runtime/src/aggregate_job.rs`), so both verify,
combine and sign the same way. `sign`, `pack` and `unpack` are also in the desktop (Model Workshop › Sign and send updates),
through `POST /v1/nexus/tasks/nxu-sign`, `/v1/nexus/updates/pack` and `/v1/nexus/updates/unpack`. `replay` is
command-line only.

The test-only example `cargo run -p nexus-runtime --release --example peer_updates -- MODEL.nexus SOURCE.nxu OUT_DIR N`
writes N copies of a verified update, each with a tiny change and signed by its own throwaway key. The desktop
click-through uses it to get updates from "different peers". It is not part of the product and never touches your key.
