# `nexus-bench`

> Feature: [network-benchmark-scoring](../features/network-benchmark-scoring.md). Formats:
> [bench-record-formats](../files/bench-record-formats.md). Security: CWE-347 (signatures), CWE-400 (caps),
> CWE-732 (owner-only key), NIST SI-7 / SC-12.

Lists the benchmark registry and weight profiles, signs and verifies benchmark result and import records, scores
a folder of records, and prints citations. Runs as a normal user; it needs no privileges and makes no network
connections.

```
usage:
  nexus-bench registry [--axis AXIS] [--signature SIG]
  nexus-bench profiles
  nexus-bench key --key-dir DIR [--pq]
  nexus-bench sign-result FILE --key-dir DIR --out FILE [--pq]
  nexus-bench sign-import FILE --key-dir DIR --out FILE [--pq]
  nexus-bench verify PATH... [--require-pq]
  nexus-bench score PATH... [--model KEY] [--view all|network] [--rounds N]
                    [--admitted HEX[,HEX]] [--tolerance PERMILLE] [--require-pq]
  nexus-bench sheet PATH... --out FILE [--model KEY] [--target ID=N[,ID=N]] [--require-pq]
  nexus-bench cite FILE [--require-pq]
  nexus-bench block PATH... --model KEY [--base KEY] [--compare N] [--view all|network] [--rounds N]
                    [--admitted HEX[,HEX]] [--tolerance PERMILLE] [--readme FILE --out FILE] [--require-pq]
  nexus-bench import epoch|lmarena|huggingface DIR --key-dir DIR --out-dir DIR [--retrieved-at TIME] [--pq]
  nexus-bench import vendor PAGE --map FILE --key-dir DIR --out-dir DIR [--review FILE] [--retrieved-at TIME] [--pq]
  nexus-bench vendor tables PAGE
  nexus-bench export PATH... --out FILE [--rounds N] [--admitted HEX[,HEX]] [--tolerance PERMILLE] [--require-pq]
  nexus-bench hf-eval-results PATH... --model CID --source-url URL --out FILE
                    [--admitted HEX[,HEX]] [--tolerance PERMILLE] [--require-pq]
  nexus-bench pack build SPEC --items FILE --out-dir DIR --key-dir DIR [--sealed-permille N] [--pq]
  nexus-bench pack verify DIR [--require-pq]
  nexus-bench irt fit PATH... --out FILE [--min-models N] [--iterations N] [--anchor AXIS=LOW,HIGH]... [--require-pq]
  nexus-bench irt select --irt FILE --benchmark ID [--data SHA256 --n N --seed S] --k N --out FILE
  nexus-bench irt estimate RECORD --irt FILE --selection FILE [--require-pq]
  nexus-bench quality PATH... [--packs DIR] [--irt FILE] [--model-dates FILE] [--min-models N] [--require-pq]
  nexus-bench judge rubrics
  nexus-bench judge prompt --rubric ID --question FILE --answer FILE [--reference FILE]
  nexus-bench judge commit --rubric ID --judge-model CID --judge-family F --item ID --answer FILE --reply FILE
                    --key-dir DIR --out FILE --secret-out FILE [--pq]
  nexus-bench judge reveal --commit FILE --secret FILE (--candidate CID --candidate-family F | --calibration)
                    --key-dir DIR --out FILE [--pq]
  nexus-bench judge verify COMMIT REVEAL [--require-pq]
  nexus-bench judge calibrate DIR --gold FILE [--require-pq]
  nexus-bench reviews FILE --reviews-key HEX
  nexus-bench reviews FILE... --reviews-trust TRUST
  nexus-bench queue sign-job|sign-witness|sign-claim|sign-part FILE --key-dir DIR --out FILE [--pq]
  nexus-bench queue verify PATH... [--require-pq]
  nexus-bench queue order PATH... [--witnesses K] [--require-pq]
  nexus-bench queue winner PATH... --job CID --shard N [--role primary|verify|tiebreak] [--now TIME]
                    [--exclude HEX[,HEX]] [--admitted HEX[,HEX]] [--result-cid CID --permille N] [--require-pq]
  nexus-bench queue draw --result-cid CID --permille N --key-dir DIR
  nexus-bench queue tally PATH... [--admitted HEX[,HEX]] [--tolerance PERMILLE] [--require-pq]
  nexus-bench queue parts PATH... [--job CID] [--admitted HEX[,HEX]] [--tolerance PERMILLE] [--require-pq]
  nexus-bench host sign PATH... --key-dir DIR --out FILE [--days N] [--now TIME] [--pq] [--require-pq]
  nexus-bench host verify PATH... [--require-pq]
  nexus-bench host check PATH... --model CID --benchmark ID --min VALUE [--min-items N] [--max-age-days N]
                    [--confident] [--confirmed N --admitted HEX[,HEX] [--tolerance PERMILLE]] [--now TIME] [--require-pq]
  nexus-bench host pick PATH... (--candidates FILE | --models-dir DIR) --key HEX --benchmark ID --min VALUE
                    [--hardware TEXT] [--min-items N] [--max-age-days N] [--confident] [--now TIME] [--require-pq]
  nexus-bench host export PATH... --out FILE [--admitted HEX[,HEX]] [--cards-only] [--min-items N] [--max-age-days N]
                    [--now TIME] [--require-pq]
  nexus-bench host export-check FILE
  nexus-bench evidence PATH... [--model-file FILE] [--require-pq]
  nexus-bench evidence-check FILE
  nexus-bench api-check FILE
  nexus-bench connectome [--neurons N] [--ticks N]
  nexus-bench router-compare [--repetitions N] [--seed N]
  nexus-bench meta-metrics [--cal-items N] [--mae-micro N] [--agreement-micro N] [--alias LABEL]
  nexus-bench distill-gate --rubric ID --score N [--draft-banner] [--cal-items N] [--mae-micro N] [--agreement-micro N] [--min-score N]
PATH is a file or a folder (its *.json files, not its sub-folders).
Commands that score results also read job and part records: the shards of one job then count as one run. With --admitted
(keys you trust) results that at least two of these keys contradict are left out.
Review lists for published scores: verify, score, sheet, cite, block, export, hf-eval-results, irt fit, irt estimate, quality
take [--reviews FILE --reviews-key HEX [--reviewed-only]] (NBS-23): imports that the master's signed list rejected are
refused, and with --reviewed-only unreviewed imports too; or
[--reviews FILE]... --reviews-trust TRUST [--reviewed-only]: several reviewers' lists, your own trusted
reviewer keys and quorums (docs/files/bench-review-trust.md).
An option that a command does not take, an option without its value or given twice, and a wrong number of arguments
stop the tool with exit code 2 before any file is read. Write ./-name for a file whose name starts with a dash.
```

The tool prints this text when it is started without arguments; a test keeps both equal
(`crates/nexus-bench/tests/cli_options.rs`).

## The command line is checked first (NBS-56)

Every command has its own list of options (`COMMANDS` in `crates/nexus-bench/src/cli.rs`). Anything outside the list
stops the tool with exit code 2 before a file is read, a key folder is made or a record is signed. Standard error
names the mistake and shows the help lines of that command:

```
$ nexus-bench verify records/ --requir-pq
error: unknown option "--requir-pq"
usage:
  nexus-bench verify PATH... [--require-pq]
```

| Message | When | Why it is not skipped |
|---|---|---|
| `unknown option "..."` | The command does not take this option: a typing mistake (`--requir-pq`), one dash (`-require-pq`), `--out=FILE` (write `--out FILE`), or an option of another command | A mistyped `--require-pq` would drop the post-quantum requirement, and the caller would never know (CWE-636) |
| `option "..." needs a value` | The next word is missing or is another option | `--out --pq` would write a file named `--pq` without the post-quantum signature. A value may start with one dash (`--min -5`) |
| `option "..." given more than once` | Two values for one option. Exceptions: `--anchor` (one per axis) and `--reviews` together with `--reviews-trust`. A switch may be repeated | One of the two values would be dropped |
| `an argument is missing`, `unexpected argument "..."` | Too few or too many files | `cite a.json b.json` would show only the first |

A file whose name starts with a dash is written as `./-name`. Two options that exclude each other
(`--calibration` with `--candidate`, or two `--anchor` for the same axis) also give exit code 2, with the whole help
text.

## Options

| Option | Argument | Default | Used by | What it does |
|---|---|---|---|---|
| `--axis` | axis name | all | `registry` | Only benchmarks on this axis (`coding`, `math`, `perception`, ...) |
| `--signature` | model type | all | `registry` | Only benchmarks that score this type (`t2t`, `it2t`, `t2i`, ...) |
| `--target` | `ID=N[,ID=N]`, repeatable by comma | none | `sheet` | Adds a Targets sheet: for each benchmark id, whether the mean reaches N in the direction that is better for it |
| `--key-dir` | folder | required | `key`, `sign-*`, `import`, `pack build` | Holds `bench-ed25519.pk8` (created owner-only on first use) and, with `--pq`, `mldsa65.pk8` beside it. `key` only makes the missing files and prints the public key as `key`: for `p2pbench --advert-key`, which needs the file before the first result is signed |
| `--out` | file | required | `sign-*`, `sheet`, `block` with `--readme` | Where the signed record / sheet / filled README is written; never overwrites an existing file |
| `--pq` | switch | off | `key`, `sign-*`, `import`, `pack build` | Adds an ML-DSA-65 signature (hybrid, FIPS 204); `key` makes that key too |
| `--require-pq` | switch | off (or `NEXUS_REQUIRE_PQ`) | every command that reads signed files (see the synopsis) | Refuse records without the ML-DSA-65 signature. Not the same as `--pq`, which signs: each is refused where only the other has a meaning |
| `--model` | model key | all (`score`), required (`block`) | `score`, `block` | Score only this model / render its block (artefact CID, `name:<name key>` or `id:<vendor id>`; `score` prints the keys) |
| `--compare` | 0..N | 3 | `block` | How many other models with the closest score on the model's strongest type go in the comparison table |
| `--readme` | file | none | `block` | A Markdown description holding exactly one `<!-- nexus-bench:start -->` ... `<!-- nexus-bench:end -->` pair; the block replaces the text between them, everything else is kept byte for byte |
| `--base` | model key | none | `block` | Adds a "Versus base model" table (type scores and shared benchmarks, with the difference); the caller picks the base from the catalog lineage, never from a publisher's claim |
| `--source-url` | https URL ≤ 400 | required | `hf-eval-results` | Where the signed run can be checked (e.g. its HistoryTest folder or the hub listing); written as `source.url`. Must pass the shared https check (no credentials, private hosts or ports) |
| `--view` | `all` \| `network` | `all` | `score`, `block` | `network` counts only network runs (N1/N2) |
| `--out-dir` | folder | required | `import`, `pack build` | Where signed import records go, one file per record, named `<source>--<benchmark>--<content hash>.json`; existing files are kept |
| `--map` | file | required | `import vendor` | A reviewed `nexus-bench-vendor-map-v1` mapping (see [bench-record-formats](../files/bench-record-formats.md)); checked against the registry before the page is read |
| `--review` | file | none | `import vendor` | Also write the review queue to this new file (it is always in the printed report) |
| `--retrieved-at` | `YYYY-MM-DDTHH:MM:SSZ` | now (UTC) | `import` | Retrieval time written into every citation |
| `--items` | file | required | `pack build` | Items JSONL (one object per line with a unique string `id`); a plain file, links refused |
| `--sealed-permille` | 0..500 | 0 | `pack build` | Hold out about N/1000 of the items as the sealed share (`sealed.jsonl`, owner-only); refused for pointer-only licences |
| `--rounds` | 0..2000 | 200 | `score`, `block` | Bootstrap rounds for the 95 % interval; 0 = no interval |
| `--admitted` | 64-hex keys, comma separated | none | `score`, `block`, `export`, `hf-eval-results` | Keys you trust. For a shard their runs come before anybody else's, and a result (or a shard) that at least two of them contradict is left out (`rejected_by_reruns`) or replaced by their re-run. Without it all keys are alike and no re-run takes a result out, because fresh keys are free (CWE-345) |
| `--tolerance` | 0..1000 | 950 | the same | Share of items, in permille, that must be equal for two runs to agree |
| `--out` | file | required | `irt fit`, `irt select` | The new IRT or selection file (never overwrites) |
| `--min-models` | 1..10000 | 3 | `irt fit` | An item set is fitted only when at least this many models ran it |
| `--iterations` | 1..10000 | 300 | `irt fit` | Newton rounds (the fit stops earlier when every step is below 1e-6) |
| `--anchor` | `AXIS=LOW,HIGH` (model keys) | none | `irt fit` | Anchor models of an axis: LOW maps to 0 and HIGH to 1 on the anchored scale; repeat per axis. Without anchors the anchored value is sigmoid(theta) |
| `--irt` | file | required | `irt select`, `irt estimate` | An IRT file from `irt fit` (checked: strict fields, ranges, ≤ 64 MiB) |
| `--benchmark` | registry id | required | `irt select` | Benchmark to choose Quick items for |
| `--data`, `--n`, `--seed` | SHA-256, int, int | the benchmark's item set that most models ran | `irt select` | Name the fitted item set exactly (all three or none) |
| `--k` | 1..items in the set | required | `irt select` | How many Quick items to choose (the plan's Quick tier: about 100) |
| `--packs` | folder | none | `quality` | One sub-folder per pack (`pack.json`, and `items.jsonl` when included); manifests are verified and items checked against their digest before their `id` / `date` fields are read |
| `--model-dates` | file | none | `quality` | `nexus-bench-model-dates-v1`: model key -> release or training cut-off date (`YYYY-MM-DD`) for dated windows |
| `--min-models` | 1..100000 | 10 | `quality` | Fewest scored models before saturation and spread are judged |
| `--irt` | file | none | `quality` | Adds the mean item discrimination per benchmark |
| `--selection` | file | required | `irt estimate` | A selection from `irt select`; its seed must match the record's `config.seed` |

`sign-*` reads an unsigned record (any JSON layout); an empty `created_at` is set to the current UTC time.
`import` reads a folder made by `scripts/research/nbs_fetch_sources.py` (`epoch/` = unzipped Epoch AI data,
`lmarena/` = `<config>__latest__<offset>.json` pages, `huggingface/` = `<owner>__<name>.json` per repo) and prints `written`, `already_present` and the `skipped`
reasons (`benchmark_not_mapped`, `duplicate_row`, `no_model`, `no_score`, `value_out_of_range`, `ambiguous_scale`
(a card `model-index` value at or below 1 for a fraction unit), `card_results_capped` (more than 5,000 card
metrics), ...). It makes no
network connections.
`import vendor` (NBS-22) reads one downloaded vendor page (Markdown or HTML, ≤ 8 MiB, plain file) whose SHA-256 must
equal the mapping's `page_sha256` (else `error: page_changed`: the page moved on since review), turns each mapped
table cell into a signed import record (tier from the mapping: I2 for the publisher's own models, I3 for numbers it
gives for others; records named `vendor-<map id>--<benchmark>--<content hash>.json`), and prints a `review` list:
`unmapped_benchmark` / `unmapped_model` (a row or column the mapping neither maps nor ignores), `bad_value` (a cell
that is not one plain number, such as `90.8 (91.0)`), `value_out_of_range`, `row_not_found`, `column_not_found`,
`table_not_found`. Nothing on the review list is imported. Other errors: `bad_vendor_map*`, `unknown_benchmark:<id>`,
`bad_scale_for_unit:<id>`, `duplicate_name:<name>`, `page_too_big`, `page_not_utf8`.
`export` (NBS-26) loads and verifies every record under PATH (refused files are counted, not exported), scores each
model in both views and writes `--out` (new file only) in the `nexus-bench-scores-v1` format, for the community hub
index; it prints `written`, `models` and `refused`. `--rounds` defaults to 0 here (no interval needed for search).
`vendor tables` prints a page's SHA-256 and each table's header and row labels, for writing or re-reviewing a
mapping. Pages are downloaded by `scripts/research/nbs_fetch_vendor.py --map FILE --out DIR` (URL only from the
mapping; https with a host name, no IP literal, port, user info or internal name; redirects only to https on the
same host; ≤ 8 MiB; exit 0 = page matches the review, 3 = page changed, 1 = error).
`pack build` reads a pack spec (benchmark, version, title, dataset, harness, scorer; see
[bench-record-formats](../files/bench-record-formats.md)), applies the licence gate before copying anything, writes
the new folder `--out-dir` (it must not exist; on any error everything written is removed) with `pack.json`,
`items.jsonl` (redistributable licences only) and `sealed.jsonl` (when asked), and prints the manifest's `items` and
`sealed`. `pack verify` checks the signature, the registry and licence rules, then re-reads `items.jsonl` and
`sealed.jsonl` against their counts, SHA-256 and CID. Pack errors: `licence_not_allowed`, `licence_forbids_packing`,
`harness_licence_not_allowed`, `harness_mismatch`, `version_mismatch`, `import_only_benchmark`, `duplicate_item_id`,
`bad_item_id`, `item_not_object`, `line_too_long`, `not_normalised`, `items_digest_mismatch`, `items_cid_mismatch`,
`items_missing`, `items_not_allowed`, `sealed_digest_mismatch`.
`irt fit` (NBS-14) reads verified result records with per-item scores; records of the same benchmark, pack digest,
item count and seed form an item set whose items line up position by position. It fits a 2PL model per axis
(deterministic: the same records give a byte-identical file) and prints the file's SHA-256, how many records it
used and refused, and per axis the models, item sets and convergence. `irt select` picks the items that together
carry the most information over the axis's range of abilities and writes a selection whose `seed` (derived from the
selection and the IRT file's digest) a Quick run must carry (`scripts/bench/nbs_adapters.py run --selection`).
`irt estimate` checks that the record is a run of exactly that selection and prints `theta`, its standard error,
`full_score` (estimated mean item score over the whole set), `quick_mean` and the anchored value. IRT errors:
`nothing_to_fit`, `too_many_sets`, `too_many_models`, `bad_anchors`, `bad_irt`, `unknown_item_set`, `bad_k`,
`bad_selection`, `selection_from_another_fit`, `record_is_not_this_selection`, `not_a_result`.
`quality` (NBS-28) prints `{"review": {...}, "refused": [...]}`: per benchmark the scored models, the lowest g
among the top 10 %, `saturated` (that value ≥ 0.95 with at least `--min-models` models), the spread of g, the IRT
mean discrimination, contamination checks and flags, the current and proposed `quality_milli` with reasons, and
`status` (`legacy_next_version` when saturated); and `gaps`, one line per model and check (`sealed_gap`: public
minus sealed items; `dated_gap`: items dated on or before the model's date minus items after it), flagged when the
gap is at least 0.05 and 2.576 standard errors. It changes nothing: a new `quality_milli` goes into the registry
only through a reviewed scoring-version change. Errors: `bad_model_dates`, `too_many_packs`, `items_digest_mismatch`,
pack and IRT errors as above.
`judge` (NBS-13): `rubrics` prints the compiled-in rubric pack; `prompt` prints the blinded judge prompt for one
answer (question, answer and reference fenced as data; the candidate's name never appears); `commit` reads the
judge's reply, takes the grade from its last `Score: N` line, and writes a signed `nexus-bench-judge-commit-v1` that
holds only a hash of (32-byte CSPRNG salt, grade, answer hash, rubric hash, item) plus an owner-only secret file
(`--secret-out`, created new, mode 0600) with the grade and salt; `reveal` signs the grade and salt once the candidate
is named (`--candidate CID --candidate-family F`, or `--calibration` for items with known grades), refusing a
same-family pair before anything is written; `verify` prints the verdict of one pair; `calibrate DIR --gold FILE`
verifies every `<name>.commit.json` / `<name>.reveal.json` pair and prints `{"calibration": {n, missing, mae_micro,
exact_permille, within_one_permille, pass}, "refused": [...]}` (pass = at least 10 items and mean error at most 0.15 of
the scale). Gold file: JSON Lines `{"item": ID, "score": N}`. Judge errors: `unknown_rubric`, `reference_required`,
`text_too_long`, `not_utf8`, `no_score`, `score_out_of_range`, `bad_commit`, `bad_reveal`, `judge_mismatch`,
`wrong_commit`, `commitment_mismatch`, `reveal_before_commit`, `same_family`, `secret_for_another_commit`,
`bad_secret`, `mixed_judges`, `not_calibration`, `bad_gold`, `no_items`.
`--reviews FILE --reviews-key HEX [--reviewed-only]` (NBS-23; the commands named in the synopsis): `FILE` is the master's
signed import review list (`GET /v1/bench/import-reviews` of nexus-p2p-private's master registry) and `HEX` the
master's Ed25519 public key (64 hex, pin it; never take it from the same download). The list is verified first and a
bad list stops the run (`reviews_bad_key`, `reviews_too_big`, `reviews_bad_json`, `reviews_bad_signature`,
`reviews_not_canonical`, `reviews_bad_list`). Then an import record the list rejected is refused as
`rejected_in_review:<reason>`, and with `--reviewed-only` an import the list does not approve is refused as
`not_reviewed`. Result records are not affected. `nexus-bench reviews FILE --reviews-key HEX` verifies a list and
prints `{"ok", "approved", "rejected", "issued_at"}`. One key judges one list: a second `--reviews` or a second file
with `--reviews-key` is refused (exit 2).
`--reviews FILE [--reviews FILE]... --reviews-trust TRUST [--reviewed-only]` (NBS-37; the same commands):
several signed lists (1 to 64 files, same format and 4 MiB cap), judged by your own trust file `TRUST` with up to 32
reviewer keys, `approve_quorum` and `reject_quorum` ([format and rule](../files/bench-review-trust.md)). The refusals per
import are the same as above. `--reviews-trust` given twice, together with `--reviews-key`, or without a list is a usage
error (exit 2). Everything else that is wrong stops the run (exit 1): `trust_not_a_file_or_too_big`, `trust_bad_json`,
`trust_bad_format`, `trust_no_reviewers`, `trust_too_many_reviewers`, `trust_bad_key`, `trust_duplicate_key`,
`trust_bad_name`, `trust_bad_quorum`, `trust_quorum_unreachable`, `reviews_too_many_lists`,
`reviews_quorum_unreachable` (fewer reviewers with a list than a quorum needs), and with the position of the list file
after a colon `reviews_not_trusted_or_changed:N` (no trusted key signed exactly this text), `reviews_bad_json:N`,
`reviews_bad_signature:N`, `reviews_not_canonical:N`, `reviews_bad_list:N`. A trusted reviewer without a list gives a
warning on stderr. `nexus-bench reviews FILE... --reviews-trust TRUST` prints `{"ok", "approve_quorum",
"reject_quorum", "approved", "rejected", "undecided", "reviewers": [{"key", "name", "issued_at", "approved",
"rejected"}]}`; the outer counts are the quorum result, `issued_at` is `null` for a reviewer without a list.

```bash
nexus-bench reviews alice.json bob.json --reviews-trust trust.json          # check the lists first
nexus-bench score records/ --reviews alice.json --reviews bob.json --reviews-trust trust.json --reviewed-only
```

Folders are read one level deep (`*.json`, sorted), at most 20,000 files, each at most 512 KiB; links are refused.

## Environment

- `NEXUS_REQUIRE_PQ`: `1`/`true`/`yes`/`on` = require ML-DSA-65; unset/`0`/`false`/`no`/`off` = off; any other value
  counts as on (fail closed).

## Jobs in several shards (NBS-36)

When job and part records lie beside the results, `score`, `block`, `export`, `hf-eval-results`, `irt fit` and `quality`
put the shards of each job together and count the job as one run; its shard results no longer count on their own. `score`
also prints `jobs`, one entry per job (`job_cid`, `shards`, `have`, `complete`, `n_items`, `value_micro`,
`ci_low_micro`, `ci_high_micro`, `producers`, `results`, `reproduced`, `config`, `created_at`, and `usage` when every shard
ran on one hardware class). A job with missing shards gives the note `job_incomplete`; `hf-eval-results`, `irt fit` and
`quality` use complete jobs only. Rules and threats:
[feature page](../features/network-benchmark-scoring.md#jobs-in-several-shards-nbs-36).

## Queue commands (NBS-32/33/36)

They work on local files only. Rules: [feature page](../features/network-benchmark-scoring.md).

| Option | Argument | Default | Used by | What it does and its security effect |
|---|---|---|---|---|
| `--key-dir` | folder | required | `sign-*`, `draw` | Node signing key folder; keep it private |
| `--out` | file | required | `sign-*` | Signed record; never overwrites a file |
| `--pq` | switch | off | `sign-*` | Adds the ML-DSA-65 signature |
| `--require-pq` | switch | off (or `NEXUS_REQUIRE_PQ`) | `verify`, `order`, `winner`, `tally`, `parts` | Refuses records without ML-DSA-65 |
| `--witnesses` | 1..64 | 2 | `order` | Independent witnesses a job needs. 1 lets a single peer place a job |
| `--job`, `--shard` | CID, number | required | `winner` | Which shard to decide |
| `--job` | CID | every job | `parts` | Print only this job |
| `--role` | `primary`, `verify`, `tiebreak` | `primary` | `winner` | Which kind of claim competes |
| `--now` | UTC time | current time | `winner` | Time used for claim expiry |
| `--exclude` | 64-hex keys, comma separated, upper or lower case | none | `winner` | Keys that may not take the role: the submitter and nodes that already ran the shard |
| `--admitted` | 64-hex keys, comma separated, upper or lower case | every key | `winner`, `tally` | Only these keys compete (`winner`) or vote (`tally`). **Without it a flood of new keys can win or outvote honest peers** (CWE-345) |
| `--admitted` | the same | nobody | `parts` | Keys you trust: their runs of a shard come first, and only their re-runs may take a run out. Without it a stranger's key with a lucky rank can come first (CWE-345) |
| `--tolerance` | 0..1000 | 950 | `tally`, `parts` | Share of items, in permille, that must be equal for two runs to agree. Lower accepts more difference and makes a wrong result easier to confirm |
| `--result-cid` | CID | required for `verify`, `tiebreak`, `draw` | `winner`, `draw` | The published result being checked |
| `--permille` | 0..1000 | required for `verify`, `draw` | `winner`, `draw` | The job's `verify_permille` |

`verify` exits 1 when any file is bad. `order` and `winner` skip and count bad records. `draw` prints `node_key`,
`ticket` and `wins`; the ticket goes into the verify claim. Extra error codes: `bad_key_list`, `bad_result_cid`,
`bad_ticket`, `missing_permille`, `bad_witnesses`, `bad_args`, `bad_expiry`, `bad_role`, `bad_shard`.

`tally` reads jobs, claims and results and prints this peer's own verdict for every result (`unchecked`,
`confirmed`, `rejected` or `disputed`, with `votes_for`, `votes_against`, `strikes` and, when rejected,
`replaced_by`: the re-run record that stands instead) and a standing for every key (`confirmed`, `rejected`,
`disputed`, `unchecked`, `checks`, `strikes`). Rule: [feature page](../features/network-benchmark-scoring.md).
It also prints `unused_claims` and `unused_parts` (claims and part records that gave no vote or don't fit their job and
result) and `skipped_unverified` (files that are no valid job, claim, witness, part record or result). It changes nothing and contacts nobody: two peers with the same records,
the same `--admitted` list and the same `--tolerance` print the same answer. Without `--admitted` every key
votes, which is only safe for a test. A tolerance above 1000 is `bad_args`; more than 100,000 records of one kind
is `too_many_records` (both exit 1).

`sign-part` signs a `nexus-bench-part-v1` record ([fields](../files/bench-record-formats.md)); an empty `created_at` is set
to the current time. Sign it with the key that signed the result, or nobody will use it. `parts` reads jobs, part records
and results and prints `jobs` as described above.

```bash
nexus-bench queue sign-part part.json --key-dir ~/.config/nexus/bench --out records/part.json
nexus-bench queue parts records/ --admitted KEY1,KEY2,KEY3
nexus-bench queue sign-job job.json --key-dir ~/.config/nexus/bench --out records/job.json
nexus-bench queue order records/ --witnesses 3
nexus-bench queue draw --result-cid bafkrei... --permille 200 --key-dir ~/.config/nexus/bench
nexus-bench queue tally records/ --admitted KEY1,KEY2,KEY3
nexus-bench queue tally records/ --admitted KEY1,KEY2,KEY3 --tolerance 1000 --require-pq
```

## Host commands (NBS-43/44)

`host sign` makes this node's card from its own signed results for one model on one hardware class. `host check` reads
cards and results from files or folders and lists the peers that meet a minimum score.

| Option | Argument | Default | Used by | What it does and its security effect |
|---|---|---|---|---|
| `--key-dir` | folder | required | `sign` | Node key folder; results of another key are refused (`result_of_another_node`) |
| `--out` | file | required | `sign` | The card; never overwrites a file |
| `--days` | 1..30 | 7 | `sign` | Life of the card; short is safer because hardware and settings change |
| `--pq` | switch | off | `sign` | Adds the ML-DSA-65 signature |
| `--require-pq` | switch | off (or `NEXUS_REQUIRE_PQ`) | all | Refuses records without ML-DSA-65 |
| `--now` | UTC time | current time | `sign`, `check` | Time used for expiry and age |
| `--model` | CID | required | `check` | The model to serve |
| `--benchmark` | registry id | required | `check` | For example `gsm8k` |
| `--min` | number in the registry unit | required | `check` | Worst accepted value, inclusive (`0.75` = 75 %). For error metrics such as WER it is the largest accepted value |
| `--min-items` | 1..10000000 | 100 | `check` | Smaller runs are refused as too noisy |
| `--max-age-days` | 1..3650 | 30 | `check` | Older results are refused |
| `--confident` | switch | off | `check` | The lower end of the 95 % interval must reach `--min`; needs 0/1 item scores |
| `--confirmed` | 0..64 | 0 | `check` | How many admitted peers must agree. **0 accepts the peer's own word** (CWE-345) |
| `--admitted` | 64-hex keys, comma separated, upper or lower case | required with `--confirmed` | `check` | Whose results may confirm. Given without `--confirmed`, this and `--tolerance` would do nothing, so the call is refused (`missing_confirmed`, exit 1). Without `--admitted`, `--confirmed` gives `missing_admitted` |
| `--tolerance` | 1..1000 | 950 | `check` | Share of equal item scores, in permille, that counts as agreement |

`check` prints `peers`, `refused` (each with a reason) and `skipped_files`, and exits 1 when no peer passes. Reasons:
`card_not_live`, `no_result`, `newest_result_not_listed`, `result_too_old`, `too_few_items`, `no_interval`,
`below_minimum`, `not_confirmed`. It never judges speed.

```bash
nexus-bench host sign my-results/*.json --key-dir ~/.config/nexus/bench --out card.json --days 14
nexus-bench host check records/ --model bafkrei... --benchmark gsm8k --min 0.75
nexus-bench host check records/ --model bafkrei... --benchmark gsm8k --min 0.75 --confident --confirmed 2 --admitted KEY1,KEY2,KEY3
```

### Local pick (NBS-47)

`host pick` answers "which is the smallest model installed here that is good enough?". It reads this computer's own
signed results (files or folders) and a list of installed models, and names the smallest model whose **own newest
result on this computer** meets the minimum, by the same rule as `host check` (items, age, optional interval). No
card is needed: a computer does not need a card to believe its own records.

| Option | Argument | Default | What it does and its security effect |
|---|---|---|---|
| `--key` | 64 hex | required | This computer's result-signing public key (`sign-result` prints it as `key`). **Only results signed by it count**, so a record copied from another computer never lifts a model (CWE-345) |
| `--models-dir` | folder | one of the two is required | Every plain weight file directly in the folder is a candidate: `.gguf`, `.safetensors`, `.nexus`, `.nxm` and `.dbrt`, the same types as the runtime's own pick. Each file is hashed to its content id (the value `nexus-share cid` and `p2pbench own` give), so a file name alone never stands for a model. A model folder in the NXDB format (with a `model.nxdbp` file) is a candidate too; its id comes from its checked catalog, and its layers are not hashed again. Links, other folders and other files are skipped (CWE-59); at most 1,000 candidates. Hashing reads every weight file once: about 6 seconds per GB |
| `--candidates` | file | one of the two is required | JSON list `[{"name": "...", "model_cid": "bafy...", "bytes": N}]` from a caller that already knows the content ids. Names of 1..200 characters without control characters; unknown fields, bad ids and more than 10,000 entries are refused (`bad_candidates`, `too_many_candidates`). **The caller vouches for these ids**: use `--models-dir` when in doubt |
| `--benchmark`, `--min`, `--min-items`, `--max-age-days`, `--confident`, `--now`, `--require-pq` | | as `host check` | Same meaning as in `host check` |
| `--hardware` | text | any | Count only results measured on this hardware text (for a computer that changed its GPU) |

It prints `pick` (`name`, `model_cid`, `bytes`, `met`) or `null`, `refused` (every candidate that did not pass, with the
reason; larger models that also pass are not listed) and `skipped_files`. Exit 1 when no model passes. Equal sizes go
to the name that sorts first. Confirmation by other peers is not part of this command: it judges what this computer
measured itself.

```bash
nexus-bench host pick my-results/ --models-dir ~/models --key "$MY_BENCH_KEY" --benchmark gsm8k --min 0.5
nexus-bench host pick my-results/ --models-dir ~/models --key "$MY_BENCH_KEY" --benchmark gsm8k --min 0.5 --confident --max-age-days 14
nexus-bench host pick my-results/ --candidates installed.json --key "$MY_BENCH_KEY" --benchmark mmlu-pro --min 0.4 --hardware gpu-24g
```

### Scores per hardware class (NBS-55)

`host export` answers "what did hosts measure for each model on each kind of hardware?". It reads signed results and
host cards (files, or folders one level deep, `*.json`) and writes one `nexus-bench-hardware-v1` file for catalog
pages: per model and hardware class the number of hosts, and per benchmark the middle host's value, the worst and
best value, speed and memory. Fields: [bench-record-formats](../files/bench-record-formats.md). It is a second file
beside the scores export (`export`), which stays as it is.

How a result counts: the registry knows its benchmark and version; of one signer's results for the same model, class
and benchmark only the **newest** counts (at the same second the worse one); that newest result must be at most
`--max-age-days` old, not dated in the future and have at least `--min-items` items, or the signer does not count for
that benchmark (no older run steps in). One signer is one host. The middle host decides a row; of two middle hosts
the worse.

| Option | Argument | Default | What it does and its security effect |
|---|---|---|---|
| `--out` | file | required | The export; never overwrites a file (`out_exists_or_unwritable`) |
| `--admitted` | 64-hex keys, comma separated, upper or lower case | every signer | Only these signers count, and the file says so (`admitted_only`). **Without it anyone can add hosts and move the middle value with fresh keys** (CWE-345): use it for anything shown to the public |
| `--cards-only` | switch | off | A result counts only when a live host card of its signer, for the same model and class, lists it. Shows what hosts that serve the model **now** measured; a card that leaves out the signer's newest run gives nothing |
| `--min-items` | 1..10000000 | 100 | Fewest items a signer's newest result must have, the same default as `host check`. Four easy questions must not put "100 %" on a page; the file records the limit (`min_items`) |
| `--max-age-days` | 1..3650 | 30 | Age limit of a signer's newest result, the same default as `host check` (CWE-613) |
| `--now` | UTC time | current time | The clock for ages and card expiry; it becomes the file's `created_at` |
| `--require-pq` | switch | off (or `NEXUS_REQUIRE_PQ`) | Refuses records without ML-DSA-65 |

It prints `written`, `format`, `models`, `classes`, `rows`, `results` and `cards` (verified inputs), `skipped_files`
(not a valid card or result) and `left_out`, which says why verified results did not count: `unknown_benchmark`,
`other_version`, `not_admitted`, `superseded` (an older run of a signer), `stale` (too old, dated in the future, or
not a real date), `too_few_items`, `not_on_card` (with `--cards-only`) and `classes_cut` (a model keeps its 64
classes with the most hosts). No result at all gives a valid file with an empty `models` list and exit 0, so look at the counts.

`host export-check FILE` is the reference reader: it applies every check a consumer must make (unknown fields,
ranges, order, counts that can't be true) and prints a summary, or one of `bad_hardware_file`,
`bad_hardware_format`, `bad_hardware_entry` with exit 1. Files over 64 MiB and links are refused. **Passing says the
file is well formed, not that it is true**: it is unsigned, so take it only from a producer you trust or run the
export yourself.

Speed (`tokens_per_second`) and memory are the hosts' own signed claims. They are shown, never used to choose a peer.
The hardware class is a text each provider sets (`--hardware` of the adapters); a page matches it as text.

```bash
# Basic: everything in a folder of records
nexus-bench host export records/ --out hardware.json
# Common: only signers you admit, and check the file the way a reader would
nexus-bench host export records/ --out hardware.json --admitted KEY1,KEY2,KEY3
nexus-bench host export-check hardware.json
# Advanced: only what hosts with a live card measured, 14 days at most, ML-DSA-65 required
nexus-bench host export records/ cards/ --out serving-now.json --cards-only --max-age-days 14 --require-pq
```

### Evidence lines for records kept elsewhere (NBS-48)

`evidence` answers "which signed record says what about this model?" for a store that keeps its own records about
models, such as the lineage record of a merged or grown model in nexus-database (its row NXDB-73). It verifies every
signed result under the paths (files, or folders one level deep, `*.json`, in name order) with the same verifier as
`verify`, and prints one `nexus-bench-evidence-v1` line per result on standard output, in the order given, and
nothing else. Fields: [bench-record-formats](../files/bench-record-formats.md). The store keeps the lines as they are
and needs no signature code of its own.

What gets a line: a result record that its signer measured, for a benchmark and benchmark version this registry
scores. An imported (published) number, a host card or a queue record is another kind of record and is refused
(`bad_json`). A result on another version of the benchmark is refused (`other_version`), because its value can't be
set beside today's values.

**All or nothing.** When any input is refused, no line is printed; the command stops with exit 1 and
`error: <code>: "<file>"` on standard error (the file name with control characters escaped), so a caller never
stores half a list by mistake.

| Option | Argument | Default | What it does and its security effect |
|---|---|---|---|
| `--model-file` | file | none | The model the records are about. It is read once, in a stream, for both of its ids, and only after every record verified (a refused record never costs a pass over a large model); **every** record in the call must name this file as its model (`model_cid` equal to the file's content id), or the call stops with `model_mismatch`. Each line then carries `model_sha256`, the file's plain SHA-256, which lets a store that knows its files by SHA-256 bind the entry to a file. A link, a folder or a special file is refused (`not_a_file`, CWE-59); a file whose size changed while it was read is refused (`model_changed`, CWE-367). May be given once. Named `--model-file` because `--model` means a model key in `score` and `block` |
| `--require-pq` | switch | off (or `NEXUS_REQUIRE_PQ`) | Refuses records without ML-DSA-65 (`pq_required`) |

Limits: 1,000 result files per call (`too_many_files`), 512 KiB per result (`too_big`), links refused
(`not_a_file`). The model file has no size limit and is hashed in a stream, so a large model costs time, not memory (a 491 MB
model took about 20 s in a debug build on a cloud CPU).

Errors of `evidence`: the verifier's codes (`bad_json`, `not_canonical`, `unsigned`, `bad_signature`, `pq_required`,
shape codes), `unknown_benchmark`, `other_version`, `bad_time` (the record's time is no real date),
`model_mismatch`, `model_changed`, `not_a_file`, `unreadable`, `too_big`, `too_many_files`.

`evidence-check FILE` is the reference reader. It reads a text file of lines (at most 64 MiB and 100,000 lines;
blank lines and a Windows line ending are not part of a line), applies every check a consumer must make, and prints
`ok`, `format`, `lines` and `with_model_sha256` (how many lines are bound to a model file). At the first refused
line it stops with exit 1 and `error: <code> (line N)`:

| Code | Meaning |
|---|---|
| `evidence_line_too_long` | More than 4,096 bytes; checked before anything is parsed |
| `bad_evidence_line` | Not a JSON object, a field missing or of the wrong type, a fraction where a whole number belongs, or a known field given twice |
| `bad_evidence_format` | `format` is not `nexus-bench-evidence-v1`. A line of another format is refused, never half-read |
| `unknown_evidence_kind` | `kind` is not `result` |
| `bad_evidence_entry` | A value breaks a rule: a hash that is not 64 lower-case hex digits, a record id that does not carry the stated SHA-256, a bad content id, benchmark id or hardware text, a value, item count or time out of range, a direction other than `higher` or `lower` |
| `no_evidence_lines`, `too_many_lines`, `too_large` | The file holds no line, more than 100,000 lines, or more than 64 MiB |

Unknown fields are ignored, so a later version may add a field. **Passing says a line is well formed, not that it is
true**: a line is unsigned and derived. Trust a line only when your own `nexus-bench` made it; otherwise fetch the
signed record it names (`record_sha256`), check its hash and run `evidence` on it again.

Compare two values only when their `benchmark` and `settings_sha256` are equal (same items, same run settings);
`hardware_class` is the signer's own text, and `time_ms` the signer's own clock.

```bash
# Basic: one line per signed result in a folder
nexus-bench evidence my-results/ > evidence.jsonl
# Common: bind the lines to the model file (adds its plain SHA-256), then read them back the way a store must
nexus-bench evidence my-results/ --model-file ~/models/merged.gguf > evidence.jsonl
nexus-bench evidence-check evidence.jsonl
# Advanced: named records only, ML-DSA-65 required, appended to the lines kept beside a lineage record
nexus-bench evidence run-gsm8k.json run-mmlu-pro.json --model-file merged.gguf --require-pq >> lineage.evidence.jsonl
```

## Two commands that measure no model and no router

**`router-compare [--repetitions N] [--seed N]`** prints a plan: the order in which the NEXUS proxy, 9router and
OmniRoute would take turns in a fair comparison (1 to 1,000 rounds, 30 by default; the same seed, 42 by default, gives
the same order). It starts and tests no router. The output says `"measured": false` and `"planned_rounds"`;
`schedule_sample` shows the first six rounds. No program runs the comparison yet, so the desktop page "OmniRoute"
shows "Not tested" for all three.

**`meta-metrics [--cal-items N] [--mae-micro N] [--agreement-micro N] [--alias LABEL]`** computes the calibrated judge
trust multiplier `w_judge_micro` (`U41`, `RUBRIC-01..03`), reports the compiled-in `rubrics-v2` count, and emits
clarifications when callers pass `MEA` (typo for `MAE`) or `MRA` (`MRR` vs Multi-Rater Agreement). It never mixes
grader meta-metrics into candidate task scores.

**`distill-gate --rubric ID --score N [--draft-banner] [--cal-items N] [--mae-micro N] [--agreement-micro N] [--min-score N]`**
evaluates one candidate distillation/SFT training sample against a calibrated v2 rubric (`w_judge` from MAE +
Multi-Rater Agreement, refusing uncalibrated judges and capping `spatial-cad-blueprint-v2` at `3` when the draft-only
PE disclaimer banner is missing).

**`connectome [--neurons N] [--ticks N]`** times the sparse simulator of spiking neurons (1 to 100,000 neurons, 64 by
default; 1 to 10,000 ticks, 32 by default). The network is a plain ring that the command makes itself. It reads no
connectome data set, and the output says `"graph": "synthetic_ring"`. Do not quote its numbers as a result on brain
data.

## Output and exit codes

JSON on stdout (`score` prints `reports`, `notes` and `refused`; `cite` prints one line; `block` prints Markdown, or
`{"written": FILE}` with `--readme`; `hf-eval-results` prints `written`, `entries`, `skipped`, `refused`).
`hf-eval-results` (NBS-25, opt-in NBS-D8) writes Hugging Face `.eval_results` YAML for one model CID: per benchmark
that the reviewed source map links to a Hugging Face benchmark dataset, the newest verified network result, as a
fraction, with the run setup, item-data digest and provider key in `notes`. Imported numbers are never exported and
no `verifyToken` is written (that badge is Hugging Face's own). Errors: `bad_source_url`, `no_results`. `block` errors: `model_not_found`, `no_markers`, `bad_markers` (more than one
pair, or end before start), `out_exists_or_unwritable`. Errors are fixed codes on
stderr (`error: bad_signature`). Exit 0 = ok, 1 = refused or failed (including any bad file in `verify`), 2 = usage.

## Security notes

- Keep `--key-dir` private; anyone with the key can sign results in your name. The tool refuses a key file that
  others can read.
- `score` never counts I3 claims or records that fail verification; refused files are listed with their error.
- `--require-pq` is recommended once all providers sign with `--pq`.
- `pack build`: keep `sealed.jsonl` private and hand it only to the sealed vault; publishing it ends its use as a
  held-out set. Never add a licence to `pack-licences-v1.json` without reading it.
- `block` escapes every text that comes from a record (model names, citations, titles) for Markdown and HTML, and
  writes links only as `https` autolinks, so a hostile record cannot inject HTML, images or script into a model
  page (CWE-79). Imported numbers are always labelled `Imported` and footnoted to their source.

## Examples

```bash
# Basic: what does the registry hold for coding?
nexus-bench registry --axis coding
# Common: sign a provider run and score a folder
nexus-bench key --key-dir ~/.config/nexus/bench --pq   # makes both keys, or shows the public key of existing ones
nexus-bench sign-result run.json --key-dir ~/.config/nexus/bench --out records/run-1.json --pq
nexus-bench score records/
# Advanced: one model, network-verified view, more bootstrap rounds, PQ required
NEXUS_REQUIRE_PQ=1 nexus-bench score records/ --model bafkrei... --view network --rounds 1000
# Markdown block for a model page (NBS-25), printed or filled into a README copy
nexus-bench block records/ --model name:claude35sonnet20241022 --compare 3
nexus-bench block records/ --model name:claude35sonnet20241022 --readme README.md --out README.new.md
# Opt-in: the network's results for a Hugging Face pull request on your own repo.
nexus-bench hf-eval-results records/ --model bafy... --source-url https://example.org/nexus/runs/1 --out nexus.yaml
# Benchmark pack with a 10 % sealed share, then verify it
nexus-bench pack build ifeval-spec.json --items ifeval.jsonl --out-dir packs/ifeval --key-dir ~/.config/nexus/bench --sealed-permille 100 --pq
# IRT (NBS-14): fit, choose 100 Quick GSM8K items, run them, estimate the full score
nexus-bench irt fit records/ --out irt.json --anchor math=bafkrei...low,bafkrei...high
nexus-bench irt select --irt irt.json --benchmark gsm8k --k 100 --out gsm8k-quick.json
python3 -I scripts/bench/nbs_adapters.py run --adapter gsm8k --pack packs/gsm8k --selection gsm8k-quick.json ...
nexus-bench irt estimate runs/gsm8k-quick/result.json --irt irt.json --selection gsm8k-quick.json
# Quality review for the next scoring version (NBS-28)
nexus-bench quality records/ --packs packs/ --model-dates model-dates.json --irt irt.json
# A vendor's model card (NBS-22): download, look at its tables, import the reviewed cells
python3 -I scripts/research/nbs_fetch_vendor.py --map crates/nexus-bench/data/vendor-maps/deepseek-r1-readme.json --out /tmp/vendor
nexus-bench vendor tables /tmp/vendor/deepseek-r1-readme.page
nexus-bench import vendor /tmp/vendor/deepseek-r1-readme.page --map crates/nexus-bench/data/vendor-maps/deepseek-r1-readme.json --key-dir ~/.config/nexus/bench --out-dir records/ --review review.json
nexus-bench pack verify packs/ifeval --require-pq
# Judge (NBS-13): blinded prompt, commit before the candidate is named, reveal after, then calibrate
nexus-bench judge prompt --rubric answer-correctness-v1 --question q.txt --answer a.txt --reference ref.txt > prompt.txt
nexus-bench judge commit --rubric answer-correctness-v1 --judge-model JUDGE_CID --judge-family qwen2 --item item-1 \
  --answer a.txt --reply reply.txt --key-dir ~/.config/nexus/bench --out item-1.commit.json --secret-out item-1.secret.json
nexus-bench judge reveal --commit item-1.commit.json --secret item-1.secret.json --candidate MODEL_CID \
  --candidate-family llama3 --key-dir ~/.config/nexus/bench --out item-1.reveal.json
nexus-bench judge calibrate cal/ --gold cal/gold.jsonl
```

## `api-check`: a saved developer answer

`nexus-bench api-check FILE` (plan row NBS-40) checks a saved `nexus-bench-api-v1` answer of a gateway (the developer API
for Hugging Face models of nexus-p2p-network, `docs/files/nexus-bench-api-v1.md` there) without the network:

- the model's content id follows from the repo, commit and file digests in the answer;
- the shard count fits the results, and every result is of the asked benchmark;
- the job score, when there is one, is the mean over all items of all shards (within one millionth of rounding).

```bash
curl -s -H "Authorization: Bearer $KEY" https://gw.example/v1/bench/hf/bj_0f3c... > answer.json
nexus-bench api-check answer.json
```

It prints `{model_cid, suite, model_checked, shards_finished, shards_total, value_micro}`; `model_checked` is false when the
answer carries no file list. A refusal exits 1 with `bad_json`, `wrong_format`, `bad_field`, `model_mismatch`,
`shard_mismatch`, `score_mismatch` or `too_large` (over 4 MiB). It takes no options.

It does not check signatures: download each `record_url` and run `nexus-bench verify` on it for that.

## `sheet`: results that anyone can recalculate

`nexus-bench sheet PATH... --out FILE.nxs [--model KEY] [--target ID=N]` (row OMS-E2) verifies the records like `score` does and
writes their raw values as an [`.nxs` sheet](../files/nxs-sheet-format.md): one table per model and benchmark with each
run, a Summary with mean and standard error (`mean(se)` with `nexus-sheet print --concise`), the targets, and imported
scores with the day they were read. The tool writes no derived number, only the formula, so a reader does not have to
trust the average. Records that fail verification are counted as refused and left out. Names and citations are written
as text, never as formulas (CWE-94).

The shards of one benchmark job are not runs of the whole benchmark, so `sheet` leaves them out and says how many
(`shards_left_out`). `score` puts the shards of a job together.

```sh
nexus-bench sheet results/ --out results.nxs --target gsm8k=0.8
nexus-sheet print results.nxs --concise
```
