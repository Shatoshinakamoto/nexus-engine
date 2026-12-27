# Benchmark record formats and data files (`nexus-bench`)

> Feature: [network-benchmark-scoring](../features/network-benchmark-scoring.md). Security: CWE-345/347 (signed
> canonical records), CWE-20/400 (strict limits), NIST SI-7, SI-10. Added 2026-12-21 (NBS-1, NBS-3, NBS-20), requested
> by the owner's network benchmark scoring ask (thread "Plan network benchmark scoring and universal score").

All records are canonical JSON (keys sorted, no spaces, integers only; the RFC 8785 subset in
`nexus_share::canonical`). Raw values are stored as integers in **millionths** of the registry unit (`*_micro`),
so one value has exactly one signed text. Signatures use the shared hybrid envelope (`sig.public_key`,
`sig.signature`, optional `sig.pq_alg` = `ml-dsa-65`, `sig.pq_public_key`, `sig.pq_signature`) with the format id as
the signing domain. A signed result can travel with its model or adapter in a community package; for an adapter,
`model_cid` is then the id of the adapter file
([share-package-format, section 4d](share-package-format.md#4d-signed-test-records-evidence-kinds-lora-and-model-csh-28)).

## `nexus-bench-result-v1` (written by a provider after a run)

| Field | Type | Rule |
|---|---|---|
| `format` | string | `nexus-bench-result-v1` |
| `model_cid` | string | CID of the exact artefact (one quantisation / merge / base + adapter) |
| `model_name` | string | 1..200 chars, no control characters |
| `benchmark` | string | registry id `[a-z0-9-]`, ≤ 64 |
| `benchmark_version` | string | must equal the registry version to be scored |
| `data_sha256` | hex | SHA-256 of the benchmark pack's item data |
| `config` | object | `shots` ≤ 1000, `chain_of_thought`, `tools`, `thinking` (≤ 32), `temperature_milli` ≤ 5000, `seed`, `harness` id, `harness_version` |
| `value_micro` | int | \|v\| ≤ 10^15 |
| `ci_low_micro`, `ci_high_micro` | int, optional | both or neither; must contain the value |
| `n_items` | int | 1..10,000,000 |
| `item_scores_micro` | int array, optional | ≤ 20,000 and exactly `n_items` long when present |
| `hardware` | string | hardware class id (`cpu-avx2-16g`, `gpu-24g`) |
| `created_at` | string | `YYYY-MM-DDTHH:MM:SSZ` |
| `usage` | object, optional | speed and usage facts (NBS-12), signed with the record, never scored: `wall_ms` 1..30 days in ms, `prompt_tokens` and `completion_tokens` ≤ 10^12, optional `first_token_ms_p50` ≤ 30 days, optional `peak_memory_mib` 1..64 TiB; unknown keys refused |
| `sig` | object | hybrid signature |

## `nexus-bench-host-v1` (host card: a node's own results on its hardware; NBS-43)

Written by `nexus-bench host sign`, read by `nexus-bench host check`. Canonical JSON, signed like a result record.

| Field | Type | Rule |
|---|---|---|
| `format` | string | `nexus-bench-host-v1` |
| `node_key` | 64 hex | The provider's Ed25519 key; the card must be signed by it |
| `model_cid` | CID | The one model the card is about |
| `hardware` | id, up to 48 characters | Same coarse class as in the results; never a host name or serial number |
| `results` | 1 to 64 CIDs | The node's own result records, sorted, no repeats |
| `issued_at`, `expires_at` | UTC time | At most 30 days apart |
| `sig` | object | Ed25519, optionally with ML-DSA-65 |

## Queue records (jobs between peers without a server; NBS-32, NBS-36)

Four small signed records, each at most 512 KiB (the Go reader accepts 32 KiB; a hybrid-signed one has about 11 KB).
The id of a record is the CID (raw codec) of its signed bytes. Rules: `crates/nexus-bench/src/decentral.rs`, `tally.rs`
and `parts.rs`; feature page: [network-benchmark-scoring](../features/network-benchmark-scoring.md). Every one has a
`format`, UTC times as `YYYY-MM-DDTHH:MM:SSZ`, and `sig` as in the other records. Unknown fields are refused.

| `nexus-bench-job-v1` | Rule |
|---|---|
| `model_cid`, `pack_cid` | CID of the model file and of the signed benchmark pack |
| `benchmark` | registry id |
| `tier` | `quick`, `standard` or `full` |
| `shards` | 1..256 |
| `needs` | `disk_mb`, `ram_mb`, `vram_mb` (0..67108864) and `modality` (`text`, `vision`, `image`, `video`, `audio`, `retrieval`, `omni`) |
| `verify_permille` | 0..1000: share of results that another provider runs again |
| `posted_at` | the submitter's own clock; order comes from witnesses |
| `listing_cid` | CID, optional: the catalog listing that started an automatic job |

| `nexus-bench-witness-v1` | Rule |
|---|---|
| `job_cid`, `seen_at` | the job and when the signer first saw it |

| `nexus-bench-claim-v1` | Rule |
|---|---|
| `job_cid`, `shard` | the shard, counted from 0 |
| `role` | `primary` (first run), `verify` or `tiebreak` (run it again) |
| `node_key` | 64 hex: the key that will sign the result; the claim counts only when this key signed it |
| `claimed_at`, `expires_at` | at most one hour apart; a longer lease is a newer claim |
| `result_cid` | for `verify` and `tiebreak` only: the result being checked |
| `ticket` | for `verify` only, 128 hex: the draw (signature over the result's CID) that won |

| `nexus-bench-part-v1` | Rule |
|---|---|
| `job_cid`, `shard` | which shard of which job the result is, counted from 0 |
| `role` | `primary`, `verify` or `tiebreak` |
| `result_cid` | the signer's own result record |
| `created_at` | when the signer wrote this record; not used to choose between runs |
| `checks` | for `verify` and `tiebreak` only: the result that was run again; never `result_cid` itself |
| `ticket` | for `verify` only, 128 hex: the draw that won for `checks` |

A result names no job, so the part record is what lets anyone put the shards of a job together. It counts only when its
signer also signed the result, the result has the job's model and benchmark, and the signer did not post the job. Test
vectors for every rule, for draws, for agreement and for a whole job in shards:
`crates/nexus-bench/tests/data/part-vectors.json`, written by `crates/nexus-bench/tests/job_parts.rs` and read by the Go
reader's tests in nexus-p2p-network.

## `nexus-bench-import-v1` (written by an importer for a published number)

| Field | Type | Rule |
|---|---|---|
| `format` | string | `nexus-bench-import-v1` |
| `model_id` | string | model as the source names it (≤ 200) |
| `model_cid` | string, optional | catalog CID for open-weight models |
| `source_benchmark` | string | the benchmark name exactly as the source writes it (≤ 120) |
| `benchmark`, `benchmark_version` | string | mapped registry id; version as stated or `unstated` |
| `value_micro`, `ci_low_micro`, `ci_high_micro`, `n_items` | int | as for results; `n_items` optional |
| `config` | object | all optional: `shots`, `tools`, `thinking`, `pass_k` (1..1000), `judge`, `notes` (≤ 300) |
| `source` | object | `url` (https, no user info or port), `publisher`, `title`, `published` (`YYYY-MM-DD`, optional), `retrieved_at`, `sha256` of the fetched page or file, `locator` (table / row / quote), `licence` |
| `tier` | string | `I1` independent, `I2` self-reported, `I3` community claim (never scored) |
| `created_at`, `sig` | | as for results |

Citation text (`nexus-bench cite`): `Publisher, "Title", published DATE, retrieved DATE, URL (licence; badge)`.

## `crates/nexus-bench/data/benchmarks-v1.json` (registry, compiled in)

`{"format":"nexus-bench-registry-v1","scoring_version":"NBS-2026.4","benchmarks":[...]}`; each entry: `id`,
`version`, `title`, `axis` (one of 19 axes), `signatures` (model types), `metric` (`accuracy`, `error`, `rating`,
`elo`, `winrate`), `floor`, `ceiling`, optional `human`, `tier` (`core`, `hard`, `extreme`, `preference`), `harness`
(`import-only` when the network cannot run it), `url` (https), `quality_milli` (250..1000), `unit`.

- **Why each entry is there:** the NBS suite v1 from the benchmark catalog
  ([benchmark-catalog-2026-12.md](../research/benchmark-catalog-2026-12.md)), built from the 2026-12-21 Hugging Face
  card survey plus the hard and extreme lists; all 101 entries were added 2026-12-21 for NBS-1.
- **Changing it:** any change of a floor, ceiling, quality factor or weight changes scores, so it needs a new
  `scoring_version` and a CHANGELOG entry; reviewers check the chance floor against the benchmark's paper. Entries
  are refused at load if bounds are not finite, equal, or in the wrong order for the metric (error metrics need
  floor > ceiling > 0), if the quality factor is outside 250..1000, or the URL is not https.
- **Risk of mistakes:** a wrong floor inflates or deflates every model on that benchmark equally; a wrong axis moves
  weight between axes. The unit tests load the file, so a malformed edit fails the build.

## `crates/nexus-bench/data/profiles-v1.json` (weights, compiled in)

`power_p_milli` (500 = p 0.5), `beta_milli` (250), `tau_milli` (500), the 8 breadth `families`, and per model type a
`family` and axis weights in thousandths (0 = shown, not counted). Same change rules as the registry. Load refuses
unknown types, axes or families, a type with no positive weight, and constants out of range (no division by zero,
CWE-369).

## `crates/nexus-bench/data/source-map-v1.json` (importer name map, compiled in)

`{"format":"nexus-bench-source-map-v1","sources":{"<source>":{...}}}`. Per source: `publisher`, `title`, `url`
(https), `licence`, `independent` (exact `Source` names or links of independent leaderboards: rows Epoch collected
from them are I1, all other second-hand rows I2), and `benchmarks` (`name` as the source writes it, registry
`benchmark` id, registry `version`). A unit test checks every mapped id and version against the registry and that no
Artificial Analysis entry exists.

| Source | Entries (added 2026-12-21, NBS-21/24, network benchmark scoring thread) | Why |
|---|---|---|
| `epoch` (CC BY 4.0) | GPQA diamond, FrontierMath-Tiers-1-3-v2-Private, Aider polyglot, ARC-AGI-2, BBH, GSM8K, HellaSwag, MMLU, Winogrande, TriviaQA, Terminal Bench | Same benchmark as the registry entry; "MATH level 5", "SimpleQA Verified" and others are different sets and stay unmapped |
| `epoch` independent list | Stanford HELM, Stanford CRFM Leaderboard, Aider LLM Leaderboards (+ link), Terminal-Bench v2 Leaderboard (+ link) | Leaderboards that run the models themselves |
| `huggingface` (quote with citation) | `dataset id#task id`: Idavidrein/gpqa#diamond, TIGER-Lab/MMLU-Pro#mmlu_pro, cais/hle#hle, SWE-bench/SWE-bench_Verified#swe_bench_%_resolved, MathArena/aime_2026, MathArena/hmmt_feb_2026, MMMU/MMMU_Pro#mmmu_pro_vision, harborframework/terminal-bench-2.0#terminalbench_2, allenai/IFBench_test#prompt_level_loose, likaixin/ScreenSpot-Pro#overall | The most common entries in a 127-repo sample that match a registry benchmark; MTEB single tasks (ArguAna, ...) are not the registry's averages and stay unmapped |
| `huggingface` model-index (added 2026-12-22, NBS-21) | `mi:librispeech_asr\|clean\|test\|wer`, `mi:librispeech_asr\|other\|test\|wer` | The registry's LibriSpeech WER entries; the most common non-MTEB card results in a 100-repo sample of `model-index` cards (MTEB single tasks and Common Voice / FLEURS per-language results are not registry entries) |
| `lmarena` (CC BY 4.0) | text, vision, text_to_image, image_edit, text_to_video | The five arena configs that match registry entries; `overall` category only |

Changing it: a new mapping must be the same item set as the registry entry (check the source's description); a
wrong mapping puts another benchmark's numbers under our id. Adding a name to `independent` raises trust from 0.6 to
0.85 for those rows, so it needs evidence that the leaderboard runs the evaluations itself.

## `nexus-bench-scores-v1` (scores export for catalog search; NBS-26)

Written by `nexus-bench export`, read by the community hub index. Unsigned, derived data: accept it only from a
local producer you trust (or re-run export from signed records). Strict reader `export::ScoresFile::parse`.

| Key | Type | Meaning |
|---|---|---|
| `format` | `"nexus-bench-scores-v1"` | |
| `scoring_version` | text | Registry scoring version used |
| `created_at` | `YYYY-MM-DDTHH:MM:SSZ` | |
| `models[].model` | text ≤ 200 | Artefact CID (matches the hub manifest CID) or `name:<key>` / `id:<id>` |
| `models[].names` | ≤ 16 texts | Names the records use |
| `universal`, `universal_network`, `peak` | 0..1000, optional | All-evidence U, network-verified-only U, peak view |
| `quality_milli`, `breadth_milli`, `imported_milli` | 0..1000 | Q, B, imported share |
| `benchmarks` | int | Benchmarks counted |
| `types[]` | ≤ 32 of `{signature, score, coverage_milli, provisional}` | Type scores |
| `score_per_gib`, `tokens_per_second` | number ≥ 0, optional | Value view figures (NBS-12) |

## `nexus-bench-hardware-v1` (scores per model and hardware class; NBS-55)

Written by `nexus-bench host export`, read by catalog pages that show "this model on hardware like mine" (asked by
the community hub, its row CSH-31). A second export beside `nexus-bench-scores-v1`, in its own file, because readers
of the scores file refuse unknown fields. Unsigned, derived data: accept it only from a local producer you trust, or
run the export again from signed records. Reference reader: `hardware::HardwareFile::parse`
(`nexus-bench host export-check FILE`). Example, written by the real binary and checked byte for byte by
`scripts/real/nbs_hardware_export_check.sh`: `crates/nexus-bench/tests/data/hardware-export-v1.json`. No signer key,
record id, host name or address is in the file.

| Key | Type | Meaning |
|---|---|---|
| `format` | `"nexus-bench-hardware-v1"` | |
| `scoring_version` | text ≤ 32 | Registry scoring version used |
| `created_at` | `YYYY-MM-DDTHH:MM:SSZ` | The clock that ages and card expiry were measured against |
| `max_age_days` | 1..3650 | A signer's newest result older than this counted for nobody |
| `min_items` | 1..10,000,000 | A signer's newest result with fewer items than this counted for nobody |
| `admitted_only` | bool | `true`: only signers on the producer's admitted list counted. `false`: every signer counted, so host numbers and middle values can be moved with fresh keys |
| `cards_only` | bool | `true`: only results listed on a live host card of their signer counted |
| `models[]` | ≤ 200,000, sorted by `model`, each once | |
| `models[].model` | CID | Model CID as in the results (matches the hub manifest CID) |
| `models[].hardware[]` | 1..64, most `hosts` first, then by `class`; each class once | The classes with the most hosts are kept |
| `hardware[].class` | `[a-z0-9-]{1,48}`, no leading `-` | The hardware text of the results (`gpu-24g`). Each provider sets it; match it as text |
| `hardware[].hosts` | int ≥ 1 | Different signer keys with at least one counted result on this class |
| `hardware[].hosts_with_card` | 0..`hosts` | Of those, signers with a live host card for this model and class that lists a counted result. Equals `hosts` when `cards_only` |
| `hardware[].peak_memory_mib` | 1..67108864, optional | Peak memory of the middle host among those that reported one (each host's largest over its counted results); of two the larger. A claim |
| `hardware[].memory_hosts` | 0..`hosts` | Hosts that reported a peak memory; `peak_memory_mib` is present exactly when this is above 0 |
| `hardware[].benchmarks[]` | 1..4096, sorted by `benchmark`, each once | |
| `benchmarks[].benchmark` | registry id | |
| `benchmarks[].title`, `unit` | text ≤ 200 / ≤ 32, no control characters | From the registry, for display |
| `benchmarks[].lower_is_better` | bool | `true` for error metrics (WER, FID) |
| `benchmarks[].hosts` | 1..class `hosts` | Signers whose newest result counts for this benchmark |
| `benchmarks[].value_micro` | int, millionths of the unit | The middle host's value; with an even number of hosts the worse middle one |
| `benchmarks[].gap_milli` | 0..1000 | `value_micro` on the registry's scale from floor to ceiling, more is always better (plan 6.2). One bar scale for every kind of metric |
| `benchmarks[].worst_micro`, `best_micro` | int | Worst and best host value; `value_micro` lies between them |
| `benchmarks[].min_items` | file `min_items`..10,000,000 | Fewest items any counted result of this row has; treat small runs as noisy |
| `benchmarks[].newest` | time, not after `created_at` + 5 min | Newest counted result |
| `benchmarks[].tokens_per_second` | number 0..1e15, three decimals, optional | Generated tokens per wall-clock second of the middle host among those that signed usage facts; of two the slower. A claim |
| `benchmarks[].speed_hosts` | 0..`hosts` | Hosts that signed usage facts; `tokens_per_second` is present exactly when this is above 0 |

Rules a reader can rely on (the reference reader enforces them): unknown fields are refused at every level; every
list is sorted and free of doubles as stated; counts never exceed the counts above them. Change = new format name.

How entries get in: one signer is one host. Of a signer's results for the same model, class and benchmark only the
newest counts (at the same second the worse one, the rule of `host check`); if that one is too old, dated in the
future, has too few items, or (with `cards_only`) is not on a live card, the signer does not count for that
benchmark. Results on another
version of a benchmark than the registry's, and benchmarks the registry does not know, are left out.

Risks of misreading it: `hosts` of 1 or 2, or `admitted_only: false`, is weak evidence, so show such rows as
provisional; speed and memory are provider claims that nobody can re-run, so never route by them; the class text is
the provider's own, so `gpu-24g` on two hosts need not be the same card. To change who counts, the producer changes
its `--admitted` list and runs the export again; the file itself is never edited by hand.

## `nexus-bench-evidence-v1` (one line per verified result, for records kept elsewhere; NBS-48)

Written by `nexus-bench evidence`, read by stores that keep their own records about models and want to cite a
benchmark result without copying the signature check (asked by nexus-database for model lineage, its row NXDB-73).
One JSON object per line (JSON Lines), at most **4,096 bytes** per line, no line break inside a line. Unsigned,
derived data: a line is only as good as whoever ran the command, so trust a line your own `nexus-bench` made, or
fetch the signed record it names and run `evidence` on it again. Reference reader: `evidence::EvidenceLine::parse`
(`nexus-bench evidence-check FILE`). Shared examples, good and refused, for readers written elsewhere:
`crates/nexus-bench/tests/data/evidence-vectors.json` (written by this crate, compared byte for byte with the real
binary by `scripts/real/nbs_evidence_check.sh`).

| Key | Type | Meaning |
|---|---|---|
| `format` | `"nexus-bench-evidence-v1"` | A reader refuses any other value |
| `kind` | `"result"` | A result record measured by its signer. Other kinds may follow under this format; a reader refuses a kind it does not know |
| `record_sha256` | 64 lower-case hex | SHA-256 of the signed record file, byte for byte. The proof: anyone holding the record can check the line |
| `record_id` | CID (raw codec) | The same bytes as the rest of nexus-bench names them (host cards, queue records). Must carry `record_sha256` |
| `signer` | 64 lower-case hex | Ed25519 public key that signed the record |
| `model_cid` | CID | Content id of the benchmarked model file (what `nexus-share cid` prints) |
| `benchmark` | registry id, `[a-z0-9-]{1,64}`, no leading `-` | |
| `value_micro` | whole number, -10^15..10^15 | Raw value in millionths of the benchmark's unit (`510000` = 0.51). Never a fraction |
| `direction` | `"higher"` or `"lower"` | Which way is better; `lower` for error metrics (WER, FID) |
| `items` | 1..10,000,000 | Items the value was measured on; treat small runs as noisy |
| `hardware_class` | `[a-z0-9-]{1,48}`, no leading `-` | The signer's own text (`gpu-24g`), not something that was measured |
| `time_ms` | 0..253402300799000 | Time the record states, milliseconds since 1970-01-01 UTC, always whole seconds. The signer's own clock |
| `benchmark_version` | text 1..32 | Version of the benchmark; always the version the writer's registry scores |
| `settings_sha256` | 64 lower-case hex | SHA-256 over the canonical JSON of `{"format":"nexus-bench-settings-v1","benchmark","benchmark_version","data_sha256","config"}` of the record. Equal values = same items and same run settings: compare two values only then |
| `model_sha256` | 64 lower-case hex, optional | Plain SHA-256 of the model file. Present only when the writer was given the file (`--model-file`) **and** its content id equals `model_cid`. Without it the entry is not bound to a file |

Rules a reader can rely on (the reference reader enforces them): every key above except `model_sha256` is present;
numbers are whole; a known key appears once; `record_id` and `record_sha256` name the same bytes. **Unknown keys
are ignored**, so a later writer may add a key. A key is never removed or given another meaning, and no value rule
is loosened, without a new format name.

The vector file (`nexus-bench-evidence-vectors-v1`) is test data, not a wire format: `line_format`,
`max_line_bytes`, `cases[]` (`name`, `record` = the signed result as text, `model_file_text` = the model file's
content when the case binds one, `line` = the exact line the writer gives), `line_with_an_unknown_field` (`line`,
`reads_like_case`: a reader must accept it and read the same values as that case) and `refused_lines[]` (`name`,
`line`, `error` = the reference reader's code). Its keys are throwaway test keys made from fixed seeds. It changes
only together with the writer (`NBS_WRITE_EVIDENCE_VECTORS=1 cargo test -p nexus-bench --test evidence_vectors`),
and readers elsewhere are told first.

What a line does not say: that the value was confirmed by another node (see `queue tally`), that the signer is one
you admit, or that the hardware text is true. Risks of misreading it: a line without `model_sha256` names the model
only by content id, so a store that knows files by SHA-256 must show it as not bound; two lines with different
`settings_sha256` are different measurements, not a change of the model.

## Hugging Face `.eval_results/*.yaml` export (`nexus-bench hf-eval-results`; NBS-25)

Written for a publisher's own Hugging Face pull request (format: https://huggingface.co/docs/hub/eval-results).
A YAML list; every string is a JSON-quoted scalar (no anchors, tags or extra keys can be injected).

| Key | Value |
|---|---|
| `dataset.id`, `dataset.task_id` | From the reviewed `huggingface` entries of `source-map-v1.json` (`dataset#task_id`); never from a record |
| `value` | The run's value as a fraction (registry unit `fraction` only), up to six decimals |
| `date` | Run date `YYYY-MM-DD` |
| `source.url`, `source.name` | The person's `--source-url`; `"NEXUS network signed run"` |
| `notes` | Model CID, items scored, shots, chain of thought, tools, thinking, temperature, harness, hardware, item-data SHA-256, provider key |

Not written: `verifyToken`, `dataset.revision`. Our own Hugging Face importer reads the file back as tier I2 (a repo
owner's claim), which is how Hugging Face shows it too.

## `crates/nexus-bench/data/model-aliases-v1.json` (`nexus-bench-model-aliases-v1`, compiled in; NBS-24)

Read by `score::model_key_import` (via `aliases.rs`) to join imported models that have no CID.
`{"format":..., "publisher_orgs":[{"org","why"}], "aliases":[{"name","same_as","why"}]}`. An `org` is a plain
Hugging Face owner name (letters, digits, `-_.`); a repo id `org/name` of a listed org is keyed by `name` alone.
Aliases map one name key to another, one level only (a target may not itself be an alias), no duplicates.

| Entry | Why | Added |
|---|---|---|
| orgs `deepseek-ai`, `google`, `meta-llama`, `microsoft`, `mistralai`, `MiniMaxAI`, `moonshotai`, `nvidia`, `openai`, `Qwen`, `thinkingmachines`, `zai-org` | The original publishers' own Hugging Face orgs; 39 of 80 sampled eval-result repos only joined Epoch AI / LMArena names after dropping these owners | 2026-12-22, NBS-24, network benchmark scoring thread |
| `Llama 3 8B Instruct` → `Meta-Llama-3-8B-Instruct`, `Llama 3 70B Instruct` → `Meta-Llama-3-70B-Instruct` | LMArena drops the "Meta-" of Meta's release name | same |
| `Llama 3.1 405B Instruct (BF16)` → `Llama-3.1-405B-Instruct` | Meta's official weights are BF16; the FP8 variant stays separate | same |

Changing it: add an org only when it is the model's original publisher (a fine-tuner's or re-uploader's org would
merge different artefacts); add an alias only with evidence that both names are the same weights, date and setting.
Risk: a wrong entry mixes two models' scores in one report.

## `crates/nexus-bench/data/vendor-maps/*.json` (`nexus-bench-vendor-map-v1`, reviewed vendor-page mappings; NBS-22)

One file per vendor page. Read by `nexus-bench import vendor --map` and `scripts/research/nbs_fetch_vendor.py`.

| Key | Type | Required | Meaning |
|---|---|---|---|
| `format` | `"nexus-bench-vendor-map-v1"` | yes | |
| `id` | slug `[a-z0-9-]{1,64}` | yes | File name of the download and prefix of record names |
| `url` | https URL | yes | The page (pin a commit or dated version where the site allows it); the only URL the fetcher opens |
| `publisher`, `title` | text ≤ 120 / ≤ 300 | yes | Citation |
| `published` | `YYYY-MM-DD` | no | Citation |
| `licence` | text ≤ 64 | yes | `quote-with-citation` for vendor pages (plan 7.3: store the number, link and hash, never a page copy) |
| `page_sha256` | 64 lower-case hex | yes | Digest of the page the mapping was reviewed against; any other page is refused |
| `tables[]` | 1..32 | yes | `label_header` (header of the column with row labels), `layout` (`benchmarks_in_rows` or `models_in_rows`), `models[]` (`name` as on the page, `model_id`, `tier` `I2` or `I3` — `I1` refused, optional `thinking`), `benchmarks[]` (`name` as on the page, registry `benchmark` and `version`, `scale` `percent` / `fraction` for fraction and win-rate units, `raw` for all others, optional `shots`, `pass_k`, `notes`), `ignore[]` (row labels and headers that are not scores) |

Names are compared on letters and digits only, case-folded (`**DeepSeek R1**` = `DeepSeek-R1`).

| File | Entries | Why | Added |
|---|---|---|---|
| `deepseek-r1-readme.json` | DeepSeek-R1 card at Hugging Face commit `56d4cbbb`: R1 and V3 columns of the main table (11 benchmarks, I2), the six R1-Distill rows of the distilled-model table (4 benchmarks, I2); competitor columns and rows ignored; DROP, FRAMES, AlpacaEval 2.0, ArenaHard (its GPT-4-1106 baseline differs from the registry's), Codeforces, CNMO, CLUEWSC, C-Eval and C-SimpleQA are not registry benchmarks and stay in the review queue; AIME cons@64 ignored (a different config from pass@1) | First real vendor page; open model with both table layouts | 2026-12-22, NBS-22, network benchmark scoring thread |

Changing a mapping: run `nexus-bench vendor tables` on the new page, check every mapped name is the same item set
and config as the registry entry, update `page_sha256`, and have the change reviewed like code. Risks: a wrong
column or row mapping attaches a vendor's number to the wrong model or benchmark; marking another vendor's model I2
would count a third party's claim as self-reported (use I3 or ignore it).

## `nexus-bench-pack-v1` (benchmark pack manifest, `pack.json`; NBS-2)

A pack folder holds `pack.json` (canonical, signed by the pack publisher) and, when the dataset licence allows it,
`items.jsonl`. A provider fetches both by CID before a job. `sealed.jsonl` is written only on the builder's machine
(owner-only) and goes to the sealed item vault (NBS-19), never to peers.

| Field | Type | Rule |
|---|---|---|
| `format` | string | `nexus-bench-pack-v1` |
| `benchmark`, `benchmark_version` | string | registry id and exactly the registry version; `import-only` benchmarks are refused |
| `title` | string | 1..200 chars, no control characters |
| `dataset` | object | `source_url` + `licence_url` (https), `revision` (≤ 128), `sha256` of the source file as downloaded, `licence` (SPDX id on the licence list) |
| `harness` | object | `name` = the registry's harness, `version`, `source_url` (https), `commit` (40 or 64 hex), `licence` (allowed for harnesses) |
| `scorer` | object | `kind`: `exact_match`, `choice`, `numeric`, `regex`, `code_tests`, `judge`, `metric`; `params`: ≤ 32 text settings |
| `items` | object | `mode` `included` (with `cid`, the UnixFS CIDv1 of `items.jsonl`) or `pointer` (no `cid`); `count` 1..1,000,000; `bytes` ≤ 8 GiB; `sha256` of the normalised JSONL |
| `sealed` | object, optional | `count`, `sha256` of the sealed JSONL; refused for pointer-only licences |
| `created_at`, `sig` | | as for results |

Items JSONL: one JSON object per line with a unique string `id` (1..128 chars, no control characters), at most
1 MiB per line. The normal form is compact JSON with sorted keys and one `\n` per line; `pack verify` refuses a file
that is not already in normal form, so one item set has exactly one digest. Pointer packs carry no items: the
provider downloads the source at `dataset.revision`, checks `dataset.sha256`, rebuilds the items with the pinned
harness and must reach `items.sha256`.

Sealed share: with `--sealed-permille N` an item is held out when SHA-256(salt ‖ id) mod 1000 < N, with a fresh
random 32-byte salt that is never stored, so the held-out set cannot be predicted or recomputed from the ids.

## `nexus-bench-irt-v1` (IRT fit, `nexus-bench irt fit`; NBS-14)

Unsigned and reproducible: anyone with the same records gets a byte-identical file. Integers only (millionths).
`{"format","fitter","input_sha256","axes":[{"axis","anchors"?:{"low","high"},"iterations","converged",
"models":[{"model","theta_micro","anchored_micro","n_items"}],"item_sets":[{"set":{"benchmark","data_sha256",
"n_items","seed"},"models","alpha_micro":[..],"beta_micro":[..]}]}]}`. `input_sha256` is the SHA-256 of the
canonical response matrix the fit used. Read back with checks: known axes, alpha in 0.05..8, beta in -12..12,
theta in -8..8, anchored in 0..1, lists as long as `n_items`, at most 500 item sets and 20,000 items per set.

## `nexus-bench-irt-selection-v1` (Quick items, `nexus-bench irt select`; NBS-14)

`{"format","base":{"benchmark","data_sha256","n_items","seed"},"indices":[ascending positions],"seed","irt_sha256"}`.
`seed` = the first 6 bytes (big-endian, at least 1) of SHA-256 over the canonical JSON of `format`, `base`,
`indices` and `irt_sha256`; a Quick run's record carries it in `config.seed`, which binds the record to these items.

## `nexus-bench-model-dates-v1` (model dates for the quality review; NBS-28)

`{"format":"nexus-bench-model-dates-v1","models":{"<model key>":"YYYY-MM-DD"}}`: the release date or stated
training cut-off of each model (from the catalog or the model card). At most 100,000 models; keys 1..512 characters;
dates checked (years 1990..2999). Pack items may carry an optional `date` (`YYYY-MM-DD`, e.g. a contest date);
other values are ignored.

## `nexus-bench-quality-v1` (quality review output; NBS-28)

Printed by `nexus-bench quality`; not signed and not a scoring input. See [nexus-bench](../commands/nexus-bench.md)
for the fields.

## `crates/nexus-bench/data/rubrics-v1.json` (`nexus-bench-rubrics-v1`, judge rubrics, compiled in; NBS-13)

`rubrics[]`: `id`, `title`, `scale_lo`, `scale_hi` (whole numbers, span at most 100), `needs_reference`,
`instruction`. Records bind the SHA-256 of a rubric's canonical JSON, so any wording change is a new rubric hash and
old records stop verifying against it: change a rubric only by adding a new id (`-v2`). Entries (added 2026-12-22 for
NBS-13, by the benchmark-scoring thread): `answer-correctness-v1` (final answer against a reference; GSM8K-style
calibration), `helpfulness-v1` (single-answer 1-10), `creative-writing-v1` (creative writing benchmarks, NBS-5).

## `nexus-bench-judge-commit-v1` and `nexus-bench-judge-reveal-v1` (judge records; NBS-13)

Commit (signed before the judge learns whose output it graded): `format`, `rubric`, `rubric_sha256`,
`judge_model_cid`, `judge_family` (id, e.g. `qwen2`), `item` (id, 1-96), `output_sha256` (the graded text),
`commitment` = SHA-256(`NEXUS-BENCH-JUDGE-COMMIT-V1\0` salt `\0` grade `\0` output_sha256 `\0` rubric_sha256 `\0`
item `\0`), `created_at`, `sig`. Reveal: `format`, `commit_sha256` (SHA-256 of the commit's exact bytes), `score`,
`salt` (64 hex, 32 CSPRNG bytes), `candidate_model_cid` (absent for calibration items), `candidate_family`
(`calibration` exactly when the CID is absent), `created_at` (not before the commit's), `sig`. Both are canonical
JSON signed like result records (v1 Ed25519 or v2 hybrid with the format as domain). A pair verifies only if one key
signed both, the reveal names the commit's bytes and opens its commitment, the grade is on the rubric's scale and the
judge's family differs from a named candidate's (NBS-D6). The judge's secret file (`commit_sha256`, `score`, `salt`)
stays on the judge's machine, owner-only.

## Import review list (NBS-23; written by the nexus-p2p-private master, read by `--reviews`)

`{"list": "<canonical JSON>", "sig": "<128 hex>"}`. `list` = `{"approved": [digest, ...], "issued_at": <Unix ms>,
"rejected": [{"digest", "reason"}, ...], "v": 1}`, sorted, canonical; `sig` = Ed25519 over
`"NEXUS-BENCH-IMPORT-REVIEWS-V1\n" + list` with the master's hub authority key. `digest` = SHA-256 (hex) of an import
record's canonical bytes. Reasons: `wrong_model`, `wrong_version`, `wrong_benchmark`, `wrong_config`, `wrong_value`,
`bad_source`, `duplicate`, `other`. A digest in both lists, an unknown reason or field, or a non-canonical list is
refused. At most 4 MiB. Any reviewer key can sign a list in this format; which keys count is each client's choice
([bench-review-trust](bench-review-trust.md), NBS-37).

## `crates/nexus-bench/data/pack-licences-v1.json` (licence gate, compiled in)

`{"format":"nexus-bench-pack-licences-v1","licences":[{"spdx","dataset","harness"}]}`. `dataset` is `redistribute`
(items may be packed and seeded) or `pointer` (only digests; items stay at the source). `harness` says whether code
under that licence may be pinned and run by providers. A licence that is not listed is refused (fail closed).

| Entries (added 2026-12-21, NBS-2, network benchmark scoring thread) | `dataset` | `harness` | Why |
|---|---|---|---|
| Apache-2.0, BSD-2-Clause, BSD-3-Clause, MIT, CC0-1.0, Unlicense | redistribute | yes | Permissive; attribution is kept in the manifest |
| CC-BY-4.0, CC-BY-SA-4.0, CDLA-Permissive-2.0, ODC-By-1.0 | redistribute | no | Data licences that allow sharing with attribution (SA: the pack keeps the same licence) |
| CC-BY-NC-4.0, CC-BY-NC-SA-4.0 | pointer | no | Non-commercial: providers may earn credits, so the network does not redistribute the items |
| CC-BY-ND-4.0 | pointer | no | Normalising the items could count as a derivative |
| GPL-2.0/3.0 (-only, -or-later), AGPL-3.0 (-only, -or-later), MPL-2.0 | pointer | yes | Fine to run as harness code; datasets under them are fetched from the source rather than re-shared |

Changing it: adding a licence, or moving one from `pointer` to `redistribute`, is a legal decision; it needs the
licence text read and the owner's OK. Too broad an entry would let the network redistribute data it may not share.
