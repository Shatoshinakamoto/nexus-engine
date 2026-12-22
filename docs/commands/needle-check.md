# `scripts/real/needle_check.py` - long-context needle check

**Purpose.** A change that makes long contexts cheaper (a smaller key/value store, compaction, window reclaim) must not
make the model forget what it read. This script checks that in the simplest honest way: it plants one fact, the
needle, at a chosen depth of a long filler document, asks the model for it, and records whether the reply holds the
answer. The same prompts are sent under each setting, and `compare` says whether a setting lost a fact that the
baseline still found.

It was added on 2026-12-22 for PC check `BML-PC-3` (compressed latent KV on an MLA model,
`NEXUS_KV_DTYPE=f16|int8c` against the default `f32`). The steps of that check are in
[TPU big-model lessons](../research/tpu-big-model-lessons.md#bml-pc-3-steps); the settings are described in
[KV store](../features/kv-store.md).

This is test tooling. No crate, package, desktop app or container image reads it.

**Synopsis.**

```
python3 -I scripts/real/needle_check.py run     --endpoint http://127.0.0.1:PORT --model NAME --label LABEL --out FILE
                                                [--context-tokens N [N ...]] [--depths P [P ...]]
                                                [--max-tokens N] [--request-timeout SEC]
python3 -I scripts/real/needle_check.py compare --base FILE --cand FILE [FILE ...]
python3 -I scripts/real/needle_check.py prompt  --lines N --depth P [--out FILE]
```

**Privileges.** An ordinary user. No root. `run` talks to a model server on the same machine and writes one result
file; `compare` and `prompt` use no network.

## What each sub-command does

| Sub-command | What it does | Network |
|---|---|---|
| `run` | Measures on the endpoint how many tokens one filler line costs (two short requests with a one-token answer, using the endpoint's own `usage.prompt_tokens`). Then, for every context length and every depth, it builds the document, sends it with the question to `/v1/chat/completions` (greedy: `temperature` 0, no streaming) and records whether the reply holds the answer. Prints a table and writes the result file. | loopback only |
| `compare` | Reads a baseline result file and one or more candidate files of the same model. A candidate fails when it did not find a needle that the baseline found. Files from another model, with other cases or with other prompts are refused. It also shows the candidate's KV store size in percent of the baseline, when both files hold it; that number is information and does not change the verdict. | no |
| `prompt` | Prints the exact prompt of one case, so you can read what the model is given, or writes it to a file for another tool. Its size and SHA-256 go to stderr. | no |

The document is a made-up station log, one line per entry:

```
Log entry 00004: station Cedar reported cloudy skies, wind 2 km/h, reading 934 units.
The access code for vault 7 is 48213.
Log entry 00005: station Larch reported rainy skies, wind 14 km/h, reading 509 units.
```

The question is `What is the access code for vault 7? Answer with the number only.` and a reply counts as found when
it holds `48213`. Every line is computed from its line number alone, so the document is the same on every machine,
and no filler line can hold the answer (readings have three digits; the builder also checks it).

## Options

| Sub-command | Option | Type | Default | Allowed | Meaning |
|---|---|---|---|---|---|
| run | `--endpoint` | URL | required | `http://127.0.0.1:PORT`, `http://localhost:PORT`, `http://[::1]:PORT` | The model server. Only the host and port; `/v1/chat/completions` is added. |
| run | `--model` | text | required | 1 to 200 of `A-Z a-z 0-9 . _ : / @ + -`, starting with a letter or digit | Model id the endpoint knows. For a GGUF in `--models-dir` it is the file name without `.gguf`. |
| run | `--label` | text | required | 1 to 32 of `A-Z a-z 0-9 . _ -` | Name of the setting under test, for example `f32`, `f16`, `int8c`. Stored in the result file and shown by `compare`. |
| run | `--out` | path | required | a file in an existing folder | Result file (JSON). An existing file is replaced. |
| run | `--context-tokens` | whole numbers | `2000 8000 16000` | 1 to 8 different values, each 200 to 200000 | Prompt sizes in tokens. Each prompt ends just below its target. |
| run | `--depths` | whole numbers | `10 50 90` | 1 to 9 different values, each 0 to 100 | Where the needle goes, in percent of the document (0 first line, 100 last line). |
| run | `--max-tokens` | whole number | `32` | 1 to 4096 | Output budget per case. Raise it for a model that thinks before it answers. |
| run | `--request-timeout` | seconds | `7200` | 1 to 86400 | Longest wait for one reply. A 16,000-token prompt on a CPU can take many minutes. |
| compare | `--base` | path | required | result file, at most 4 MiB | The baseline setting. |
| compare | `--cand` | paths | required | 1 to 8 result files | The settings under test. |
| prompt | `--lines` | whole number | required | 1 to 20000 | Filler lines. |
| prompt | `--depth` | whole number | required | 0 to 100 | Needle position in percent. |
| prompt | `--out` | path | none (print) | a file in an existing folder | Write the text to this file instead of printing it. An existing file is replaced. Use it when another program reads the text: a shell may change line ends or add a byte order mark on the way. |

There are no short forms.

**Security implications of the options.** `--endpoint` is the only option that reaches the network, and it accepts
loopback addresses only: the script cannot be pointed at another machine. There is no option that turns this off, that
follows redirects, that sends a key or that changes TLS behaviour. `--out` replaces exactly the file you name without
asking; keep it inside a folder of your own.

## Environment, exit codes, output

**Environment variables.** None are read. `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` are ignored on purpose: the
request to the loopback endpoint never goes through a proxy.

**Exit codes.**

| Code | Meaning |
|---|---|
| 0 | `run`: every case was sent and the result file was written (whether the needle was found is in the file). `compare`: no candidate lost a needle. `prompt`: printed. |
| 1 | `compare`: a candidate did not find a needle that the baseline found. |
| 2 | Wrong options, or `compare` files that are unreadable or not from the same model, cases and prompts. |
| 3 | The endpoint could not be reached, answered with an HTTP error, or sent something that is not the expected JSON. No result file is written. |

**Output.** `run` prints one line per case and writes a JSON file with the schema `nexus-needle-check-v1`:

| Field | Meaning |
|---|---|
| `label`, `model`, `endpoint`, `max_tokens`, `created_utc` | The run's settings. |
| `needle`, `question`, `answer` | The fixed texts, so a file made with another version is recognised. |
| `calibration` | The two calibration sizes, their token counts, tokens per line and tokens of the fixed parts. |
| `cases[]` | Per case: `context_tokens` (target), `depth_percent`, `lines`, `needle_after_line`, `prompt_sha256`, `prompt_tokens` and `completion_tokens` (as the endpoint reported them), `seconds` (wall time of the request), `found`, `reply` (at most 200 printable characters), `telemetry`. |
| `cases[].telemetry` | Numbers that `nexus-runtime serve` reports for the request, when it sends them: `kv_cache_bytes` (size of the key/value store after the request), `tokens_per_sec` (decode speed; rough here, because the answer is only a few tokens long), `ttft_ms` (time to the first token, which is the prefill) and `total_ms`. Empty for other servers. |
| `found`, `total` | Needles found and cases sent. |

Every file is UTF-8 with LF line ends, on Windows too, so the same prompt has the same SHA-256 on every machine.

Errors are one line on stderr, starting with `ERROR` (exit code 2) or `UNKNOWN` (exit code 3).

## Examples

The numbers in the comments show the form of the output. They are not measurements.

```bash
# Basic: read the prompt of a small case.
python3 -I scripts/real/needle_check.py prompt --lines 6 --depth 50

# Common: one setting. Start the runtime first, with the setting under test in its environment.
NEXUS_KV_DTYPE=int8c nexus-runtime serve --models-dir ~/models --host 127.0.0.1 --port 11500 &
python3 -I scripts/real/needle_check.py run --endpoint http://127.0.0.1:11500 \
  --model DeepSeek-Coder-V2-Lite-Instruct-Q4_K_M --label int8c --out needle_int8c.json
#   model DeepSeek-Coder-V2-Lite-Instruct-Q4_K_M  label int8c  endpoint http://127.0.0.1:11500
#   calibration: 27.5 tokens per line, 61.0 tokens for the fixed parts
#    context  depth  lines prompt_tok  seconds   kv_MiB  found  reply
#       2000    10%     70       1986     41.2     33.7  yes    48213
#       ...
#   found 9 of 9; result written to needle_int8c.json

# Common: the verdict. f32 is the baseline; f16 and int8c must find every needle that f32 found.
python3 -I scripts/real/needle_check.py compare --base needle_f32.json --cand needle_f16.json needle_int8c.json
#   baseline f32 against int8c:
#    context  depth  baseline  candidate  kv_bytes
#      16000    90%       yes         no     27.1%  LOST
#   baseline found 9, candidate found 8, lost 1
#   FAILED  a candidate lost a needle that the baseline found

# Common: a long text for another tool. The SHA-256 on stderr is the same on every machine.
python3 -I scripts/real/needle_check.py prompt --lines 400 --depth 50 --out text.txt

# Advanced: a quick look with short contexts and more depths.
python3 -I scripts/real/needle_check.py run --endpoint http://127.0.0.1:11500 --model my-model --label quick \
  --out quick.json --context-tokens 500 1000 --depths 0 25 50 75 100

# Advanced: a model that thinks before it answers needs room for the thinking.
python3 -I scripts/real/needle_check.py run --endpoint http://127.0.0.1:11500 --model qwen3-0.6b --label f32 \
  --out needle_f32.json --context-tokens 2000 --max-tokens 512
```

## Security

| Threat | Control | Standard |
|---|---|---|
| The script is pointed at another machine, a cloud metadata address or a file | `--endpoint` passes only `http://` with a loopback host (`127.0.0.0/8`, `localhost`, `::1`) and a port; no path, query, user name | CWE-918, NIST SP 800-53 SC-7 |
| The server redirects the request somewhere else | Redirects are refused, not followed | CWE-601, CWE-918 |
| A proxy in the environment carries the local request off the machine | The opener is built with an empty proxy map | CWE-918 |
| A huge or endless reply | At most 1 MiB is read; a per-request timeout; caps on context length, lines and number of cases | CWE-400, CWE-770 |
| A reply with wrong types | Every field used is type-checked and range-checked; a reply that cannot be read ends with exit code 3 and no result file. Of the runtime's extra numbers only four known keys are kept, and only as finite numbers from 0 to 1e15 | CWE-20 |
| Terminal escape sequences or forged lines in a reply or a result file | Text is made printable ASCII and cut before it is printed or stored | CWE-150, CWE-117 |
| Options with shell or path characters | Allow-list patterns for `--model` and `--label`; whole numbers within ranges; the request body is built with `json.dumps` | CWE-20, CWE-116 |
| A comparison of different experiments ends as a pass | `compare` refuses files with another model, other cases, other prompts (SHA-256) or another needle | CWE-345 |
| Leaking data | The prompt is fixed synthetic text; no key or credential is sent; nothing but the result file is written | CWE-532 |

The traffic is plain `http`. That is acceptable only because it never leaves the machine; this is also why other hosts
are refused instead of being allowed with a warning.

## Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| Python standard library | 3.9 or newer (CI uses 3.11) | `argparse`, `hashlib`, `json`, `urllib`, `ipaddress` | No third-party package, so there is nothing to audit. |

## Limits

- **It measures one fact.** A found needle shows that the fact survived at that depth and length; it is not a score of
  general long-context quality. Use it together with LiveCodeBench, as `BML-PC-3` does.
- **The baseline must find the needle.** If `f32` misses a case, that case says nothing about the candidate.
  `compare` prints a note when the baseline found nothing at all.
- **Sizes are close, not exact.** The line count comes from a two-point calibration, so a prompt ends up to one line
  (about 30 tokens) below its target. The real size of each prompt is in `prompt_tokens`.
- **One request at a time**, greedy. It is a correctness check, not a speed benchmark; `seconds` is wall time of the
  whole request.
- **A context longer than the model's window** is refused by the runtime (HTTP 400, exit code 3).

## Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `ERROR  --endpoint host must be 127.0.0.1, localhost or [::1]` | A host that is not loopback | Run the script on the machine that serves the model. |
| `ERROR  --endpoint needs a port` | No port in the URL | Add the port of `nexus-runtime serve`, for example `:11500`. |
| `UNKNOWN  the endpoint could not be reached` | The runtime is not running, or another port | Start `nexus-runtime serve` and check the port with `curl http://127.0.0.1:PORT/api/tags`. |
| `UNKNOWN  the endpoint answered HTTP 404` | Unknown model id | Use the file name without its extension, as `/api/tags` lists it. |
| `UNKNOWN  the endpoint answered HTTP 400` | The prompt is longer than the model's window, or the model is not a chat model | Use smaller `--context-tokens`. |
| `UNKNOWN  the reply lacks choices[0].message.content or usage.prompt_tokens` | The endpoint is not OpenAI-compatible | Point it at `nexus-runtime serve`. |
| `ERROR  the files were made with different prompts` | The result files come from different models or script versions | Run all settings again with the same model and script. |
| Every case says `NO` | The model answers in another form, or `--max-tokens` is too small | Read the `reply` column; raise `--max-tokens`. |

## Tests

`tests/test_needle_check.py`, 29 tests, run by the CI job "E2E suite validation":

```
python3 -I -m unittest discover -s tests -p "test_needle_check.py"
```

They use a small HTTP server on `127.0.0.1` in place of the runtime, and cover: the document (same on every call,
needle once and at the asked depth, no filler line with the answer), the size planning, the loopback allow-list
(20 refused URLs), a full run (greedy requests, calibration, result file), a proxy in the environment that must be
ignored, hostile replies (not JSON, too large, wrong types, a redirect, control characters), the runtime's numbers
(copied when they are plain numbers, dropped otherwise), `compare` (lost needle, files that do not match, a
hostile label), and written files (the same bytes with Python's Windows defaults switched on, nothing left behind when
a file cannot be written).
