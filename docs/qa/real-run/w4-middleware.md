# W4 real-run results: proxy, MCP gateway, CLI, end-to-end

Workstream W4 of `docs/qa/real-run-test-plan.md`. Run on 2026-11-28 in the cloud container (Linux, 4 cores, 16 GB, no GPU),
commit `3534a17`. Nothing here uses `--mock-ollama`, `mock_output` or a canned upstream. Archived runs are in section 3.

## 1. Headline

- **The proxy, the gateway and the CLI work for real.** The proxy chats through a real `nexus-runtime` serving SmolLM2-135M-Instruct
  (compiled to `.nexus` q8_0). The gateway runs the official reference filesystem and memory MCP servers: real file reads, paths
  outside the root denied, a write without the operator grant answered 403, caller-supplied `mock_output` ignored, an injection-style
  file kept out of the answer by the airlock. 54 new tests: 52 passed on the first run, and all 54 pass after W1 added `/api/embed` and `/api/ps`.
- **Cost of the proxy on a CPU runtime: 14 times slower.** A 2-token user message becomes 562 packed tokens (virtual tool
  definitions). Median wall time for 16 generated tokens: 1.36 s straight to the runtime, 19.5 s through the proxy. Prefill is about
  17 tokens/s here. This is a design cost, not a bug, but it makes small CPU models feel broken through the proxy.
- **The proxy's hard 30 s upstream timeout made that chat fail with HTTP 502** (RRB-W4-04, fixed): `NEXUS_UPSTREAM_TIMEOUT_SECS`
  (default 30, range 1 to 3600, a bad value stops the start).
- **The existing 4-tier E2E suite passes 234 of 234** on a release build, after a one-line fix: a W3 comment ("no eval (") matched the
  weak-crypto scan T2-F20-02. Note that this suite uses mock tool output in places, so it is not evidence of real behaviour.
- **Ollama run done later the same day** (owner approved the install into a scratch folder): `live-model-validation.py` with Ollama 0.40.19 and `smollm2:135m`: 39 checks, 11 passed, 28 failed (section 2b). Most failures are strict-answer checks the 135M model fails even straight through Ollama.

## 2. Results

| Area | Tests | Result |
|---|---|---|
| Proxy chat in front of real runtime: `/api/chat` (stream and not), `/v1/chat/completions` (JSON and SSE with `[DONE]`), tags, show, v1/models, unknown model fails closed, malformed JSON | 8 | pass |
| `/api/embed`, `/api/ps` | 2 | first run: expected failures (runtime lacked both, proxy answered 502, RRB-W4-01, -02). After W1 added the routes (#249) both pass, 54 of 54 (re-run archived) |
| Airlock 250 passes through, 251 is intercepted, query by `lines:`, unknown artifact refused, artifact list | 1 | pass |
| Memory round trip and session isolation, config all-or-nothing, state summary, token ledger, events carry no content | 4 | pass |
| Gateway with reference servers: exact allow-list discovery, token required, read and list, path traversal and siblings denied, write needs grant, unlisted real tool refused, schema errors, secret redaction, injection stays in airlock, cache hit, failure memory, 48 concurrent calls, real file written | 12 | pass |
| Workflow: two real steps complete; a destructive step with no grant does not run | 1 | pass |
| Offline mode: remote upstream refused with a host-only 503 and counted, loopback chat still works | 1 | pass |
| Bind rule: `0.0.0.0`, a public address and `::` refused; `127.0.0.1` and `localhost` accepted | 4 | pass |
| P2P-AI profile with a real runtime: token required, handshake, non-node routes refused, body and token limits, chat with token | 5 | pass |
| CLI: `nexus-ir inspect` on real GGUF and safetensors, hostile files fail closed, `nexus-ternary quantize` matches a NumPy reference, `matmul` on cpu/simd/auto matches, `nexus-cli` status, tools register/route/catalog/add, registry check, graph, airlock query, benchmark against a real model, shell metacharacters rejected | 16 | pass |
| Docs honesty: every `--flag` in `nexus-proxy.md`, `nexus-cli.md`, `nexus-ir.md`, `nexus-ternary.md` is accepted by its binary | 4 | pass |

Benchmarks (16 tokens, 1 warmup, 3 repetitions, CPU only, Intel Xeon 2.30 GHz, 4 cores):

| Measure | Value |
|---|---|
| HTTP, runtime directly (median wall, first content) | 1.36 s, 0.61 s |
| HTTP, through proxy | 19.5 s, 18.8 s |
| Native decode q8_0 (median) | 14.2 tok/s, ttft 328 ms |
| Native decode q4_0 (median) | 6.7 tok/s, ttft 668 ms (q4_0 is **slower**; a W1 matter) |

Conformance suite with `--model`: text-generation, chat, tool-use, embeddings and rerank answer 200 with real content;
`response_format` is refused with a named reason. Tool-use only checks a 200 and content, not that a tool call is extracted.
Reasoning, code and fill-in-middle stay blocked (no check written).

### 2b. Live model validation (real Ollama)

Run `2026-11-28_200128Z_w4-live-model_b44c0dc`. Passed: Ollama daemon, proxy start and `/api/tags`, compile of the Ollama model to
`.nexus`, converted-model exact marker through chat, HTTP and streaming. The converted runtime's chat and HTTP answers matched
Ollama's direct answer in 5 of 6 questions (not `logical_reasoning`); the raw-prompt CLI matched 0 of 6 (five of those checks report
"did not report a positive integer generated_tokens", traced in 2c); the proxy matched 1 of 6. Ollama direct itself fails 5 of 6
strict-answer checks, so those failures are the model, not the engine. One real fault: through the proxy the logical-reasoning reply
echoed `[SYSTEM_INSTRUCTIONS] You are operating inside the NEX...` (RRB-W4-11, open). Raw-prompt CLI check failures are RRB-W4-12 (open).

### 2c. Live model validation with a model that can answer (qwen2.5:1.5b)

Run `2026-11-28_201517Z_w4-live-model_53a11b1`. 39 checks, 29 passed. The proxy, the converted runtime's chat and its HTTP
server each matched Ollama's direct answer in **6 of 6** questions. So the smollm2 numbers (proxy 1 of 6, no echo-free replies) were
small-model effects, not engine faults:

- **Proxy matched 1 of 6 (smollm2):** the proxy sends a different, longer packed prompt, so a 135M model answers differently (on
  context retrieval it answered right where Ollama direct did not). With a 1.5B model the answers are identical.
- **Prompt echo (RRB-W4-11):** not reproduced with qwen2.5:1.5b. The packed prompt starts with a literal `[SYSTEM_INSTRUCTIONS]` header,
  which a 135M model can copy. Closed as a weak-model effect; the design cost stays in RRB-W4-05.
- **Raw-prompt CLI failures (RRB-W4-12):** traced. `nexus-runtime run` without `--chat` sends no chat template. A chat-tuned 135M model then
  stops at once (0 tokens, `finish_reason: stop`; with `--chat` the same prompt gives `19 + 23 = 42`); a 1.5B model answers and keeps
  going past the marker, so the strict exact-answer check cannot pass. Not a runtime fault. The script now says so in its error text.
- **logical_reasoning:** every path including Ollama direct answers "no" where "yes" is right; the model is wrong.

## 3. Archived runs

`HistoryTest/runs/2026-11-28_134856Z_w4-proxy-gateway-cli_3534a17`, `..._134857Z_w4-e2e-4tier_3534a17`,
`..._134857Z_w4-benchmarks_3534a17`, `..._134857Z_w4-unit_3534a17` (the last has a dated correction note), `2026-11-28_144440Z_w4-proxy-gateway-cli_d033fc3` (54 of 54 after W1's routes) and `2026-11-28_200128Z_w4-live-model_b44c0dc` and `2026-11-28_201517Z_w4-live-model_53a11b1`.

## 4. Findings

| Id | Severity | Status | Finding |
|---|---|---|---|
| RRB-W4-01 | medium | **fixed** (W1, #249; re-run 2026-11-28 passes) | Proxy `/api/embed` forwards to the runtime's `/api/embed`, which does not exist (the runtime serves `/v1/embeddings`). Embeddings through the proxy do not work with the native runtime. |
| RRB-W4-02 | low | **fixed** (W1, #249; re-run passes) | Same for `/api/ps`. |
| RRB-W4-03 | low | **fixed** 2026-12-26 (422) | `POST /nexus/offline` accepts unknown fields (HTTP 200); docs say it takes exactly two. |
| RRB-W4-04 | high | **fixed** | Fixed 30 s upstream timeout cut off any chat through the proxy on a CPU runtime (HTTP 502). Now `NEXUS_UPSTREAM_TIMEOUT_SECS`. |
| RRB-W4-05 | medium | partly fixed (277 added tokens on 2026-12-26) | Proxy packs about 560 tokens around a 2-token message. The 260K tiny model (context 128) cannot be used through the proxy at all; small models answer worse behind it ("Paris" directly, rambling through it). |
| RRB-W4-06 | medium | **fixed** | `conformance-suite.py` crashed with `KeyError: 'tool-use'`, and its model-dependent suites reported "blocked" for any model, never testing one. New `--model` runs real checks. |
| RRB-W4-07 | info | open | `nexus-ir route` is labelled `simulated`, `runtime_verified: false` and gives fixed ratios. It is not evidence of routing. |
| RRB-W4-08 | low | fixed | T2-F20-02 failed on main because of a W3 comment. |
| RRB-W4-09 | info | open | `test_master_roadmap_inventory` fails on main: `docs/roadmap/MASTER-ROADMAP-CHECKLIST.txt` is stale (W8). |
| RRB-W4-11 | low | closed (weak-model effect) | Proxy prompt text echoed in a 135M model's answer; not reproduced at 1.5B (see 2c). |
| RRB-W4-12 | low | closed (test design) | Raw-prompt CLI checks cannot pass without a chat template (see 2c); the script's error text now says so. |
| RRB-W4-10 | info | open | Not covered: session roots with an allow-list, long chats, desktop. IPv6 `--host ::1` could not be tested (the container has no IPv6). |

## 5. Rows W4 believes W8 can review

Bind rule (non-loopback `--host` refused), gateway allow-list and write-grant gate, airlock 250/251 boundary, P2P-AI profile token and
limits, offline mode loopback rule, CLI flag honesty. W4 does not edit `REVIEWED_ROWS`.

## 6. Reproduce

```bash
python3 -I scripts/real/fetch_models.py fetch smollm2-135m-instruct tiny-llama-260k
cargo build --release --workspace && npm ci && npm run build
mkdir /tmp/ref-mcp && cd /tmp/ref-mcp && npm init -y && npm install --ignore-scripts @modelcontextprotocol/server-filesystem @modelcontextprotocol/server-memory
cd <repo> && NEXUS_REF_MCP=/tmp/ref-mcp python3 -I -m unittest discover -s tests/e2e/real_w4 -v   # run from tests/e2e/real_w4 with PYTHONPATH=.
python3 -I tests/e2e/real_w4/run_benchmarks.py --out <dir>
NEXUS_REF_MCP=/tmp/ref-mcp python3 -I tests/e2e/real_w4/stack_up.py --model smollm2   # a running stack for other tests
python3 tests/e2e/run_e2e.py --all
```

The reference servers install with `--ignore-scripts`; `npm audit` on them listed 3 moderate advisories (not triaged here).
