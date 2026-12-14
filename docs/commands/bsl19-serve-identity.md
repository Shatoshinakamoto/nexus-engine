# `scripts/research/bsl19_serve_identity.py` - served-answer identity check (BSL-19)

**Purpose.** Checks that an answer from `nexus-runtime serve` does not depend on what other users send at the same
time. It sends the same greedy (temperature 0) chat requests one at a time, then all at once (and, with `--reverse`,
all at once in reverse submit order), and compares the reply texts byte for byte. Start the server with
`NEXUS_BATCHING=1` so concurrent requests really share batched forward calls (check `peak_running` in `/api/ps`).
Part of the [Basalt plan](../roadmap/BASALT-OPTIMIZATIONS-PLAN.md) row BSL-19; the engine-level twin is the test
`crates/nexus-runtime/tests/bsl19_batch_identity.rs`.
**Privileges:** normal user. **Dependencies:** Python 3 standard library only.

**Synopsis.**

```
python3 -I scripts/research/bsl19_serve_identity.py --endpoint URL --model NAME [--prompts FILE]
                                                   [--max-tokens N] [--timeout SEC] [--reverse]
```

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--endpoint` | URL | required | `https://...`, or `http://` to loopback only | Server base URL; `/v1/chat/completions` is appended |
| `--model` | string | required | | Model id the server lists |
| `--prompts` | path | 8 built-in coding prompts | text file, one prompt per line, first 64 used | Prompts to send |
| `--max-tokens` | int | 96 | 1..4096 | Reply length per request |
| `--timeout` | seconds | 1800 | 1..7200 | Per request |
| `--reverse` | flag | off | | Also submit all at once in reverse order |

**Security implications.** Plain `http://` is refused unless the host is loopback, so prompts never cross a network
in clear text (CWE-319). Replies are read with a 16 MiB cap (CWE-400). No API key is read or sent; prompts are not
printed, only their indices (CWE-532).

**Environment variables.** None. **Exit codes:** 0 every reply identical, 1 some differed, 2 usage error.
**Output:** JSON on stdout: `prompts`, `max_tokens`, `together` and `together_reversed` (`identical`,
`differing_prompt_indices`), `all_identical`.

**Examples.**

```sh
NEXUS_BATCHING=1 nexus-runtime serve --models-dir ~/models --port 11482 &
python3 -I scripts/research/bsl19_serve_identity.py --endpoint http://127.0.0.1:11482 --model qwen2.5-0.5b-instruct-q8_0
python3 -I scripts/research/bsl19_serve_identity.py --endpoint http://127.0.0.1:11482 --model m --reverse --max-tokens 256
python3 -I scripts/research/bsl19_serve_identity.py --endpoint http://127.0.0.1:11482 --model m --prompts my_prompts.txt
```
