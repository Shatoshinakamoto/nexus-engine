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
run `--help` for bounds and defaults. The socket timeout limits individual
operations, not total wall-clock time. A server that continually sends data can
run longer unless the optional per-request deadline below is enabled.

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

## Optional per-request deadline

Use `--request-deadline SECONDS` (0.1–3600) on the script or `nexus-cli
benchmark` to run each chat request and optional catalog request in a separate
Python worker. The parent terminates and waits for that worker when the deadline
expires; a timed-out chat is recorded as `request_deadline_exceeded`, and a
catalog timeout fails its check. The parent may continue to later requested
samples, so this is **not** a deadline for the entire benchmark. Without this
option, only the socket-operation timeout applies.

The deadline supervises the worker communication after process creation; process
creation, scheduling, cleanup, report writes, hashing, and the rest of the run
are not strictly bounded. A successful trial's normal client timings still start
inside the worker immediately before the HTTP request. `supervisor_wall_seconds`
includes worker startup and IPC; for a timed-out trial, `wall_seconds` has that
supervisor scope and is labeled `timing_scope: worker_supervisor`. The worker
receives its request through stdin, not command-line arguments. A normal Unix
SIGTERM received by the parent while waiting is handled so that its worker is
terminated; abrupt kills and some platform termination mechanisms may not allow
cleanup. The HTTP connection is closed, but the upstream server may continue
inference or other work after the client stops; no remote cancellation or
rollback is guaranteed. Studio exposes this as an optional per-request deadline;
its separate overall 30-minute subprocess timeout still applies.

## Optional response-model check

Pass `--require-response-model` to the script or `nexus-cli benchmark`, or
select it in Studio. For every warmup and trial, every parsed stream event that
contains a `model` must report the exact requested model string, and the final
`done` event must contain that string. A missing intermediate `model` is allowed;
a missing, invalid or different final value, or a different intermediate value,
fails the call and the overall run. Aliases are not resolved. The failed call is
recorded without its untrusted mismatching name or performance metrics.

The workload records the option. Completed calls report `matched_reported`;
mismatches report `mismatch_or_missing`, and a request that cannot complete its
check is not a pass. The endpoint summary's `response_model_check_passed` is
true only when all requested warmups and trials completed the check. Partial
`running` reports may have no summary. The option is off by default for services
that omit response model metadata. A matching name is a server assertion, not
proof of model bytes, execution, endpoint identity, workload equivalence or quality.
It can be used independently of the catalog check below.

## Optional catalog consistency check

Pass `--require-stable-catalog` to the script or `nexus-cli benchmark` to query
`GET /api/tags` on each endpoint before warmups and after all trials. This is
off by default and can also be selected in Studio. Each catalog
must contain exactly one entry whose `name` or `model` exactly matches the
requested identifier. If both are present they must agree. Aliases are not
resolved: specify the exact catalog identifier. The entry must contain a
64-hex-digit SHA-256-looking `digest` (optionally prefixed by `sha256:`).
The check also records reported size, format, family and quantization when
provided. At most 2 MiB and 2,048 entries are accepted, and explicitly marked
mock catalogs are rejected.

The report includes `catalog_check.before`, `catalog_check.after`, and a state:
`pending_after`, `stable_reported`, `changed_reported` or `check_failed`. A
failed initial check skips chat requests for that endpoint, while other endpoints
can continue. If the after check fails or the reported fields change, existing
trial records are retained for diagnosis but the run is `incomplete_or_failed`
and exits nonzero. In a partial report, `pending_after` is not a passed check.
Catalog queries share the same per-socket-operation timeout and optional
per-request deadline as chat. Their time is excluded from trial timings; catalog
discovery may still warm caches or change server load. Other clients may change the server
between observations.

These are **server-reported metadata**, not independent identity verification.
A server can lie, change temporarily, or ignore the requested model. Equal
digests across endpoints do not establish equal weights or workloads: their
meaning may differ. For example, the native runtime's catalog currently reports
its `.nexus` manifest hash, not a full model-file hash. Proxy catalog pass-through
also does not prove which model bytes produced a given response. Catalog checks
cannot establish inference, output quality, authorization, GPU execution or
performance improvement.

## Privacy and operational notes

Reports remain local. By default the requested prompt and generated content are
stored as SHA-256 hashes, not as raw text; hashes of predictable text can still
reveal information through guessing. Reports also retain server-reported model,
completion-reason and optional catalog fields, which are untrusted metadata and
may themselves contain sensitive text. `--include-text` explicitly saves the prompt and outputs. The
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
