# `csh_proof_check.sh`: signed test records that travel with an adapter (CSH-28, CSH-31)

`scripts/real/csh_proof_check.sh` takes what a real lesson and a real benchmark run measured, lets four people sign it,
packs it with the adapter, and reads it on another computer with the real `nexus-share`, `nexus-runtime` and
`nexus share proof` (see [features/community-sharing-hub.md](../features/community-sharing-hub.md), section 4h). Its two
questions: does the other computer show exactly the numbers of the reports, and can anybody get a wrong, changed or
foreign record past the checks? Security references: CWE-22, CWE-200, CWE-306, CWE-345, CWE-347, CWE-494, NIST AU-10,
NIST SI-7.

## Synopsis

```
bash scripts/real/csh_proof_check.sh NEXUS_RUNTIME_BIN NEXUS_SHARE_BIN NEXUS_BIN NEXUS_DISTIL_BIN NEXUS_BENCH_BIN MODEL.gguf LESSON_DIR
```

Privileges: an ordinary user (never root). No GPU. No network beyond loopback port 18439. Everything is written to a
private temporary folder that is removed on exit; `HOME` and the community folder point into it for the run, so your own
settings, keys, items and models are not touched. The management token and all signing keys are made for the run.

## Arguments

| Name | Type | Default | Allowed | What it does | Security note |
|---|---|---|---|---|---|
| `NEXUS_RUNTIME_BIN` | path | required | a built `nexus-runtime` | the runtime of the other computer | started with `serve` on loopback only |
| `NEXUS_SHARE_BIN` | path | required | a built `nexus-share` | packs, verifies and installs | signs with a throwaway key |
| `NEXUS_BIN` | path | required | a built `nexus` (`cargo build -p claude-rust-core --bin nexus` inside `claude-rust/`) | `nexus share proof`, `use`, `stop`, `installed` | gets the token through the environment |
| `NEXUS_DISTIL_BIN` | path | required | a built `nexus-distil` | signs plan, result and checks | throwaway keys |
| `NEXUS_BENCH_BIN` | path | required | a built `nexus-bench` | signs the benchmark result | throwaway key |
| `MODEL.gguf` | path | required | the model that learned in the lesson | the adapter is used with it | linked or copied, only read |
| `LESSON_DIR` | path | required | the folder described below | what was measured before this run | only read; step 9 alone uses one made-up result, for the view by hardware |

| File in `LESSON_DIR` | Where it comes from |
|---|---|
| `adapter.nxu`, `run.json` | `nexus-runtime distil --out adapter.nxu --report run.json`; the adapter must have been kept |
| `again.json` | the report of the same command, run a second time with the same settings |
| `models.json` | the [model list](nexus-distil.md#model-list) with teacher and student |
| `scores/` | the signed benchmark results of both models that let `nexus-distil plan` choose this pair |
| `bench.json` | `result.unsigned.json` of `scripts/bench/nbs_adapters.py run`, asked while the model answered with this adapter, with `--model-cid` = the id that `nexus-share cid adapter.nxu` prints |

The script takes no flags and reads no settings from the environment. It needs `bash`, `curl`, `python3` (standard
library only) and the usual core utilities.

## What it checks

1. **Four signers.** A trainer signs the plan and the result, a second person imports both and signs a check with their
   own second run, a tester signs the benchmark result, and a publisher signs the package.
2. **Packing.** The review counts four records, and `verify --require-pq` accepts every one on arrival.
3. **The other computer.** Before the download only the number of records is known. The search with `with_proof=true`
   finds this item and not the same adapter without records. After the install, losses, rows, score and range are equal
   to the numbers in the reports, each with the key that signed it. The second person's key is a stranger's until it is
   in `bench_known_keys`.
4. **Use.** The adapter with its records is used with the model like any other.
5. **No praise of one's own.** A check by the trainer's key and one by the publisher's key are shown as records that do
   not count.
6. **Post-quantum only.** With `NEXUS_REQUIRE_PQ=1` the check without such a signature does not count; the others do.
7. **Refused when packing**: the good result of another model, one changed digit, an unsigned result, a lesson whose
   adapter was dropped, a home path inside a signed record, a note among the records, one record under two names, and a
   check without its training result. Nothing half-made is left behind.
8. **After the install**: a changed record is noticed (409). Without the token there is no answer; an address that is
   none gives 422, and an unknown item 404.
9. **Scores by hardware** (CSH-31): without record sharing nothing is claimed; the read needs the token. With sharing on, the
   real benchmark result is held, but its 30 questions are too few to show. A second result over 1,319 questions, made up by
   the gate and signed with a throwaway key, is shown for the adapter as one computer like this one.

## Exit codes and output

- `0` and a last line `PASS`: every check passed. Each check prints `ok <name>`. One line shows the measured numbers as
  the other computer sees them.
- `1`: the first failed check prints `FAIL <name>` with the answer and the end of the runtime's log.

## Examples

```bash
# Basic: build the programs, then run with a lesson folder that you have already.
# (--release: without optimised machine code a lesson takes hours.)
cargo build --release -p nexus-runtime --bin nexus-runtime
cargo build -p nexus-share --bin nexus-share -p nexus-distil --bin nexus-distil -p nexus-bench --bin nexus-bench
(cd claude-rust && cargo build -p claude-rust-core --bin nexus)
bash scripts/real/csh_proof_check.sh target/release/nexus-runtime target/debug/nexus-share claude-rust/target/debug/nexus \
  target/debug/nexus-distil target/debug/nexus-bench ~/models/qwen2.5-0.5b-instruct-q4_k_m.gguf ./lesson
```

```bash
# Advanced: make the lesson folder (about 15 minutes for each run on 4 cores). The rows come from the training set of
# GSM8K, the questions from its test set.
python3 -I scripts/real/dst_rows_gsm8k.py --out rows --heldout 60 --train 600
python3 -I scripts/bench/nbs_adapters.py fetch gsm8k --out-dir gsm/src
python3 -I scripts/bench/nbs_adapters.py items gsm8k --src gsm/src --out-dir gsm/items
for n in run again; do
  nexus-runtime distil --student small.gguf --teacher big.gguf --train rows/train.jsonl --heldout rows/heldout.jsonl \
    --benchmark gsm/items/items.jsonl --text reference --steps 40 --out "$n.nxu" --report "lesson/$n.json"
done
mv run.nxu lesson/adapter.nxu
# Then use the adapter with the model (`nexus share use`, or Model Workshop) and ask the benchmark questions:
nexus-bench pack build gsm/items/spec.json --items gsm/items/items.jsonl --out-dir gsm/pack --key-dir keys
python3 -I scripts/bench/nbs_adapters.py run --adapter gsm8k --pack gsm/pack --endpoint http://127.0.0.1:11434 \
  --model small --model-cid "$(nexus-share cid lesson/adapter.nxu)" --limit 30 --seed 1 --hardware my-pc --out-dir bench
cp bench/result.unsigned.json lesson/bench.json
```

## Troubleshooting

- `error: nobody_is_proven_better` in step 1: the results in `scores/` do not show that the teacher is better than the
  student. `nexus-distil pairs scores/ --models models.json` says what is missing.
- `error: different_job`: `again.json` was made with other rows, settings or models than `run.json`.
- `error: gate_not_passed`, or `run.json` says `"kept": false`: the lesson did not help. Use more steps or rows.
- `FAIL the training shows the numbers ...`: a fault of the runtime. Compare both lines that are printed.
- `FAIL the adapter with its records is used ...` with `does_not_fit`: `MODEL.gguf` is not the student of this lesson.
- Port 18439 is in use: stop the other program, or wait for an earlier run of this script to end.

Test evidence: [`2026-12-26_190331Z_share_31256c5`](../../HistoryTest/runs/2026-12-26_190331Z_share_31256c5/RUN.md)
(pass, 43 checks); before step 9 was added: [`2026-12-26_143353Z_share_5231bc4`](../../HistoryTest/runs/2026-12-26_143353Z_share_5231bc4/RUN.md)
(pass, 34 checks).
