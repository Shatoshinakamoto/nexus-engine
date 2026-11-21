# Command reference: local HTTP inference measurements

`scripts/benchmark-http.py` makes opt-in, sequential streaming `POST /api/chat`
requests to existing local Ollama-compatible services. It starts no servers,
downloads no models and performs no conversion. This is a separate tool from
`nexus-benchmark`'s synthetic MCP demonstration. The latter's `--mode live`
remains unsupported; this command does not implement the planned live MCP/tool,
Airlock or Track 2 comparative benchmark.

## Example

First start Ollama, the live (not `--mock-ollama`) NEXUS proxy and, optionally,
the native runtime with models already installed. Use the model identifier
configured on each endpoint. For example, on Windows or Linux:

```bash
python scripts/benchmark-http.py \
  --endpoint ollama http://127.0.0.1:11434 llama3.2:1b \
  --endpoint proxy http://127.0.0.1:11435 llama3.2:1b \
  --endpoint native http://127.0.0.1:11436 my-native-model \
  --prompt "Explain why the sky appears blue in one sentence." \
  --tokens 64 --warmups 1 --repetitions 3 --timeout 300 \
  --output ./local-reports/http-benchmark.json
```

Omit any unavailable endpoint. The native port and registered model name above
are examples, not automatic configuration. `--endpoint NAME ORIGIN MODEL` may
be repeated up to eight times. Only explicit loopback origins are accepted; URLs
cannot contain credentials, paths, queries or fragments, and redirects are not
followed. `--expected 'answer'` adds a trimmed exact-match check, which is useful
for a narrowly defined test but is not general quality validation. `--seed`,
`--tokens`, `--warmups`, `--repetitions` and `--timeout` control the workload;
run `--help` for bounds and defaults. The timeout limits socket operations, not
total wall-clock time. A server that continually sends data can run longer.

## What is measured

Every request and response travels over HTTP. A monotonic client clock records
wall time through the final stream event and time to the first **visible content**
(not necessarily the first generated token). A completed trial reports the
server's `eval_count` and `prompt_eval_count` when present, and computes
`output_tokens_per_wall_second = server_reported_eval_count / client_wall_seconds`.
This includes loading, prompt processing, transport and generation; it is not
pure decoding throughput. A missing count yields `null`, not an estimate. Warmups
and trials are retained separately; summaries include median, minimum, maximum,
completed/failed counts, and optional exact matches. Endpoint order rotates
between rounds; requests do not run in parallel.

Successful HTTP events do **not** establish that inference actually occurred,
that endpoints used identical weights, hardware or generation settings, or
that generated text is correct. Servers can ignore requested options or report
incorrect counts. Current proxy mock chat is labeled and rejected by this tool,
but older or third-party mocks may not be identifiable. The proxy changes the
prompt via context packing; tokenizers, templates, generation lengths and models
can differ. Results should not be treated as equivalent workloads, GPU proof,
a performance improvement claim, or a substitute for independent output-quality
and identity checks. No GPU utilization, memory or energy is measured.

Non-2xx responses, invalid/truncated streams, server-reported errors and labeled
mock responses are failures, never replaced by simulated data. The command exits
nonzero if any request fails or any expected answer mismatches. A JSON report
with `status: running` is atomically updated after each call; on normal completion
its status becomes `completed` or `incomplete_or_failed`. An interrupted or
incomplete report is not a successful benchmark.

## Privacy and operational notes

Reports remain local. By default they contain prompt/output SHA-256 hashes, not
raw prompts or responses; hashes of predictable text can still reveal information
through guessing. `--include-text` explicitly saves the prompt and outputs. The
`--prompt` and `--expected` values may appear in shell history or process
listings; `--prompt-stdin` reads the prompt from standard input instead. Avoid
secrets, which are still sent to each selected service. The report also includes endpoint
origins, model identifiers, platform, Python version and repository HEAD/dirty
status. The dirty flag covers tracked files only and does not identify the code
actually running at each endpoint. No authentication or remote endpoint support
is provided. The parallel Studio UI can run the same benchmark using configured
loopback services and sends the prompt to the subprocess via stdin; see the
[Studio documentation](../features/desktop-app.md). Save reports outside source control and treat them as potentially
sensitive. Report output is replaced atomically; choose a dedicated file path.
The script's `--no-clobber` option atomically refuses an existing output path
using a hard link, and fails if the filesystem does not support hard links. The
[`nexus-cli benchmark`](nexus-cli.md#benchmark) wrapper exposes the same HTTP
measurement and defaults to no-clobber; `--overwrite` opts into replacement.
