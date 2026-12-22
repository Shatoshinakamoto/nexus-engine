# Real measurement scripts (2026-12-07)

Four scripts that turn roadmap measurements into archived numbers. All are development tools under
`scripts/`: nothing in the product reads them, and none of them writes model weights into the repository.
Every run is recorded with `scripts/history_test.py` (see [`history-test.md`](history-test.md)).

| Script | Roadmap item | What it measures |
|---|---|---|
| `scripts/real/llamacpp_vs_nexus_decode.py` | NXLLM N3 (llama.cpp baseline) | Decode tok/s of `nexus-runtime run` and `llama-bench` on the same GGUF file with the same threads. |
| `scripts/real/nxllm_fidelity_report.py` | NXLLM N1 (fidelity report, exit gate) | Converts one GGUF with several policies; weight cosine/MSE, perplexity delta vs the source and decode tok/s. |
| `scripts/real/sd_reference_compare.py` | `UNX-QA-05` | Renders the diffusers DDIM reference from the identical NEXUS noise and compares pixels (max/mean difference, PSNR, SSIM). |
| `scripts/unx-parity-status.py` | page 07 status | Derives a state for every `PAR`/`BR`/`DR` row from the page-09 tasks; writes `docs/roadmap/universal-nxm/07-parity-status.md`. |
| `scripts/fill-qa01-digests.py` | `UNX-QA-01` | Fills the corpus's per-file SHA-256 from the pinned Hugging Face revisions (see [`verify-qa01-corpus.md`](verify-qa01-corpus.md)). |

Required privileges: an ordinary user. None of them needs root, a GPU or a network listener. Only
`fill-qa01-digests.py` and the first fetch of models use the network.

## `llamacpp_vs_nexus_decode.py`

Synopsis: `python3 -I scripts/real/llamacpp_vs_nexus_decode.py MODEL.gguf [MODEL.gguf ...] --nexus-bin PATH --llama-bench PATH [options]`

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `MODEL.gguf` | path, repeatable | required | GGUF files | Each file is run by both engines. |
| `--nexus-bin` | path | required | `nexus-runtime` binary | NEXUS side; threads set through `NEXUS_MATVEC_THREADS`. |
| `--llama-bench` | path | required | llama.cpp `llama-bench` | Baseline; run with `-p 0 -n TOKENS -t THREADS -r REPS -o json`. |
| `--tokens` | integer | 128 | 1..4096 | New tokens per run (greedy). |
| `--threads` | integer | 4 | 1..256 | Same for both engines. |
| `--reps` | integer | 3 | 1..20 | NEXUS median of this many runs; llama-bench average of the same count. |
| `--out` | path | none | new file | JSON copy of the rows. |

NEXUS decode tok/s = (generated - 1) / ((total_ms - ttft_ms) / 1000), so load and prefill are left out.
The llama.cpp build used on 2026-12-07 is tag `b13055` (commit `f45516e`), built from source with its
defaults (`cmake -B build && cmake --build build --target llama-bench llama-cli llama-perplexity`).

## `nxllm_fidelity_report.py`

Synopsis: `python3 -I scripts/real/nxllm_fidelity_report.py SOURCE.gguf --runtime PATH --compiler PATH --text FILE --out-json NEW --out-md NEW [options]`

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `SOURCE.gguf` | path | required | GGUF file | The source model, also the perplexity baseline. |
| `--runtime` | path | required | `nexus-runtime` | Runs `nxn perplexity` and `run --json`. |
| `--compiler` | path | required | `nexus-ollama` | Runs `compile --policy P` into a temporary folder. |
| `--text` | path | required | UTF-8, at most 64 KiB | Evaluation text; the committed one is `tests/fixtures/nxllm/eval-ljspeech-lj001.txt` (LJSpeech-1.1 chapter LJ001 transcripts, public domain). |
| `--policies` | comma list | `q8_0,q4_0,ternary-hybrid,ternary-all` | those plus `f16` | Conversions to measure. |
| `--ppl-tokens` | integer | 512 | 2..4096 | Tokens scored for perplexity. |
| `--decode-tokens` | integer | 128 | 2..1024 | New tokens per decode run. |
| `--reps` | integer | 3 | 1..10 | Decode runs per variant (median reported). |
| `--out-json`, `--out-md` | path | required | must not exist | Reports; never overwritten. |

Converted files live only in the temporary folder and are deleted after they are measured.

## `sd_reference_compare.py`

Synopsis: `python -I scripts/real/sd_reference_compare.py --model-dir DIR --nexus-png PNG --prompt TEXT [--negative TEXT] --size 512 --steps 25 --guidance 7.5 --seed 42 --out-json NEW --out-png NEW`

Needs a separate virtual environment with `torch` (CPU), `diffusers`, `transformers` and `scikit-image`
(2026-12-07: torch 2.9.1, diffusers 0.35.2, transformers 4.57.3). It rebuilds the NEXUS starting noise
(SplitMix64 + Box-Muller from the seed) so both engines start from the same latents, loads the pipeline
with no safety checker or feature extractor (the NEXUS picture already passed the NEXUS gates; the reference
picture is only compared, never shown or shared), and reports both truncating and rounding conversions
against the stated tolerance (max difference at most 2/255, SSIM at least 0.99).

Options added 2026-12-08: `--lora FILE.safetensors=WEIGHT` (repeatable; diffusers `load_lora_weights` +
`set_adapters`; use the PEFT layout - diffusers 0.35-0.38 refuses the text-encoder half of kohya files; for a
kohya file give WEIGHT = alpha/rank), `--also-compare NAME=PNG` (repeatable; extra pictures compared with the
reference, e.g. the base picture to show an adapter's effect).

**Reference venv version (SECURITY):** diffusers 0.35.2 has two HIGH advisories (GHSA-7wx4-6vff-v64p /
CVE-2026-45804 and GHSA-98h9-4798-4q5v / CVE-2026-44513, `trust_remote_code` bypass via custom pipelines; fixed in
0.38.0). Use diffusers 0.38.0 or later (upgraded 2026-12-08; the LoRA comparison gave identical numbers, run
`2026-12-08_101356Z_unx-run09-lora-reference_2d35387`). The scripts never pass `custom_pipeline` or
`trust_remote_code` and load only local, pinned folders offline.

## `make_test_lora.py`

Synopsis: `python -I scripts/real/make_test_lora.py --model-dir SD_DIR --out NEW.safetensors [--format kohya|peft]
[--rank 4] [--scale 0.05] [--alpha 2.0] [--seed 1]`. Writes a synthetic, seeded random LoRA over the U-Net
attention q/k/v/out and the text-encoder q/v of the given SD folder (shapes read from its safetensors). The same
seed gives the same values in both layouts (kohya file at weight 1 = PEFT file at weight alpha/rank). Test
fixture only: it has no style and no licence questions.

## `pix2pix_reference.py`

Synopsis: `python -I scripts/real/pix2pix_reference.py --model-dir PIX2PIX_DIR --input PNG (--seed N | --noise NPY)
--nexus PNG --instruction TEXT --steps 20 --out NEW.json --save NEW.png [--clip-dir DIR --caption-before TEXT
--caption-after TEXT]`. Runs diffusers' InstructPix2Pix from the NEXUS starting noise and reports pixel
difference, SSIM and (with a CLIP folder) the CLIP direction of the edit.

## `clip_score.py`

Synopsis: `python -I scripts/real/clip_score.py --clip-dir DIR --pairs PAIRS.json [--out NEW.json]`.
`PAIRS.json` is `[{"png": path, "prompt": text}, ...]` (1..=64). Scores each picture against its own prompt and
every other prompt (decoys) with transformers CLIP, offline: mean CLIP score, mean margin over the best decoy, and
retrieval (share whose own prompt scores highest). Exit 0 on success. Works with transformers 4.57 and 5.27 (the newer
release returns an output object instead of the feature tensor). `DIR` needs the CLIP weights, `config.json`,
`preprocessor_config.json` and `tokenizer.json` in one folder: with the pinned downloads, copy the files of
`clip-vit-base-patch32/0_CLIPModel` and `clip-vit-base-patch32-tokenizer/tokenizer.json` together.

## `nxllm_n5_studies.py`

Synopsis: `python3 -I scripts/real/nxllm_n5_studies.py --model HF_DIR --data WIKITEXT_DIR --out DIR [options]`
(reference venv: torch 2.9.1 CPU, transformers 4.57.3, pyarrow 26.0.1). NXLLM N5 research studies with a fixed
fidelity budget of at most +5% held-out perplexity: (A) dense FFN -> MoE by balanced k-means clustering of neurons,
least-squares routers, then router / router+FFN KL distillation; (B) attention -> gated linear recurrence (an SSM in
recurrent form) on chosen layers, stage-1 output matching then stage-2 KL distillation. Offline only
(`HF_HUB_OFFLINE=1`); weights load with `use_safetensors=True` (no pickle, CWE-502).

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--model` | dir | required | HF safetensors checkpoint (Llama layout) | Teacher and student. |
| `--data` | dir | required | `test.parquet`, `train.parquet` (WikiText-2 raw) | Eval and training text; only SHA-256 is recorded. |
| `--out` | dir | required | any | Writes `results.json` and `study.log`. |
| `--study` | choice | `both` | `moe`, `ssm`, `both` | Which study to run. |
| `--windows`, `--seq` | integer | 40, 256 | 1..400, 16..1024 | Perplexity windows x tokens. |
| `--bs`, `--steps` | integer | 4, 150 | 1..16, 0..5000 | Training batch and steps per stage. |
| `--experts`, `--topk` | integer(s) | 8, `4 2` | 2..64, 1..experts | MoE split and active experts. |
| `--kmeans-iters`, `--calib-batches` | integer | 8, 8 | - | Clustering rounds; router-fit batches. |
| `--ssm-layers` | integer(s) | `1 3` | 1..64 | Numbers of attention layers replaced (spread evenly, never layer 0). |
| `--seed` | integer | 0 | - | Torch seed. |

## `nxllm_n9_measured_tune.py`

Synopsis: `python3 -I scripts/real/nxllm_n9_measured_tune.py --gguf F --runtime PATH --ollama PATH --text FILE --out NEWDIR --target-tps N [options]`.
NXLLM N9 exit-gate harness: saves the analytic `/v1/nexus/tune-for-device` plans (target and 600B @ 100 tok/s) from
a loopback server with a random token (never written out), then measures every runnable candidate (source GGUF and
`compile --policy P`, each at each `NEXUS_MATVEC_THREADS`): perplexity (`nxn perplexity`), decode tok/s and peak
RSS. Each trial picks the lowest-perplexity candidate inside all budgets, confirms it with a fresh run, and must
reject `--infeasible-tps`.

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--gguf`, `--runtime`, `--ollama`, `--text` | path | required | - | Model, binaries, eval text (at most 64 KiB). |
| `--out` | dir | required | must not exist | `n9-measured-tune.json` and `.md`. |
| `--target-tps` | number | required | 0..10000 | Throughput target. |
| `--max-ppl-delta-pct` | number | 5 | 0..1000 | Quality budget vs the source GGUF. |
| `--max-rss-mib` | number | 4096 | 64.. | Memory budget (peak RSS of a decode run). |
| `--policies` | list | `q8_0 q4_0 ternary-hybrid` | compiler policies | Converted candidates. |
| `--threads` | integers | `2 4` | 1..64 | `NEXUS_MATVEC_THREADS` values. |
| `--trials`, `--reps` | integer | 3, 3 | 1..10 | Independent trials; decode runs per measurement. |
| `--decode-tokens`, `--ppl-tokens` | integer | 48, 512 | 8..512, 64..8192 | Measurement sizes. |
| `--infeasible-tps` | number | 1000 | - | Deliberately unreachable target that must be rejected. |
| `--port` | integer | 48910 | 1024..65535 | Loopback port of the preflight server. |

Exit code 0 with `gate.pass` in the JSON telling whether every check held.

## `unx-parity-status.py`

Synopsis: `python3 -I scripts/unx-parity-status.py [--check]`. Without options it writes the generated page;
`--check` exits 1 when the page is out of date (part of `scripts/script-sweep.py`). The rules are in the
script header and on the generated page. Exit codes: 0 written or current, 1 stale.

## Security

- Child processes are started from argument lists, never a shell (CWE-78), and each has a timeout (CWE-400).
- Every numeric option is range-checked (CWE-20); report files are created new, never overwritten (CWE-73).
- Reports name model files, never full paths, users or hosts (CWE-200).
- The reference comparison turns off the diffusers safety checker only to compare pixels of a prompt that
  already passed the NEXUS prompt and output gates; it is a lab tool, not a way to produce pictures for use.

## Examples

```bash
# Basic: decode speed of one GGUF on 4 threads.
python3 -I scripts/real/llamacpp_vs_nexus_decode.py qwen.gguf --nexus-bin target/release/nexus-runtime \
  --llama-bench ../llama.cpp/build/bin/llama-bench
# Common: the N1 fidelity report, archived.
python3 scripts/history_test.py run --area nxllm-n1-fidelity --kind bench -- \
  python3 -I scripts/real/nxllm_fidelity_report.py qwen-q8_0.gguf --runtime target/release/nexus-runtime \
  --compiler target/release/nexus-ollama --text tests/fixtures/nxllm/eval-ljspeech-lj001.txt \
  --out-json fid.json --out-md fid.md
# Advanced: refresh the page-07 status after page-09 rows change, then the census.
python3 -I scripts/unx-parity-status.py && python3 -I scripts/master-roadmap-inventory.py
```

## Troubleshooting

- `llama-bench` not found: build llama.cpp first; the script does not download anything.
- `nxn perplexity` says "text file must be a regular file of at most 64 KiB": shorten the text or drop the symlink.
- The SD reference fails with "Can't load image processor": update the script (it passes `feature_extractor=None`).
- Numbers differ between runs on the cloud box: compare only within one run; container restarts change timing.
