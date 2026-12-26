# Ollama generation timings (`prompt_eval_duration` / `eval_duration`)

## 1. Overview

NEXUS's Ollama-compatible endpoints `/api/chat` and `/api/generate` now report the two per-phase timing
fields that upstream Ollama sends: `prompt_eval_duration` (prefill) and `eval_duration` (decode), alongside
the existing `prompt_eval_count`, `eval_count` and `total_duration`.

Before this change only `total_duration` was emitted. A consumer that wanted a decode rate had no choice but
`eval_count / total_duration`, where `total_duration` spans the whole job — queue wait, model load, prompt
prefill **and** decode. On the P2P-AI gateway's fit-router that under-reported NEXUS nodes badly (a lane that
decodes at ~47 tok/s was scored at ~5–17 tok/s), so fit-based routing ranked healthy NEXUS nodes far too low.

## 2. How it works

The generation result carries two timestamps: `ttft_ms` (time to the first generated token ≈ prefill) and
`total_ms` (whole generation). The endpoints map them to Ollama's contract, in nanoseconds:

- `prompt_eval_duration = ttft_ms × 1e6` — prefill time.
- `eval_duration = max(total_ms − ttft_ms, 0) × 1e6` — decode time.
- `total_duration = total_ms × 1e6` — unchanged.

So `prompt_eval_duration + eval_duration == total_duration` (within a few ns of `f64`→`u64` truncation), and a
caller computes the true decode rate as `eval_count / eval_duration`. The fields appear on both the non-streamed
JSON body and the final streamed frame (`done: true`), for both `/api/chat` and `/api/generate`. `load_duration`
is not separately tracked on these paths (the model is already resident); `/api/embed` has no decode phase and is
unchanged.

```mermaid
sequenceDiagram
    participant C as Gateway fit-router
    participant R as nexus-runtime /api/chat
    C->>R: POST prompt
    R-->>C: done: {eval_count, prompt_eval_duration, eval_duration, total_duration}
    Note over C: decode tok/s = eval_count / eval_duration (not / total_duration)
```

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Downstream scheduler misled into a resource-skewed routing decision by missing/0 timings | report honest per-phase durations; the invariant is regression-locked by a test | NIST SP 800-53 SI-10, SSDF PW.4; honest-metrics rule |
| Leaking prompt/output text through telemetry | durations carry counts and times only, never any text | CWE-532, CWE-200 |
| Breaking existing clients | fields are additive and match Ollama's names/semantics; no field removed or renamed | CWE-20 (compatibility) |
| Integer overflow / negative decode time on odd clocks | decode floored at 0; all conversions are `f64`→`u64` of bounded elapsed times | CWE-190 |

This is accuracy work, not a vulnerability fix; no CVE is claimed.

## 4. How to use it

```sh
curl -s localhost:11436/api/chat -H 'Content-Type: application/json' \
  -d '{"model":"tiny","messages":[{"role":"user","content":"hi"}],"stream":false}' \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["eval_count"]/ (d["eval_duration"]/1e9), "tok/s decode")'
```

The same two fields ride the final `done: true` frame when `"stream": true`.

## 5. Dependencies

None added (std + `serde_json`, already in use).

## 6. Limitations and known risks

- `prompt_eval_duration` is measured as time-to-first-token, which includes the first decode step; for a
  single-token response it therefore equals `total_duration` and `eval_duration` is ~0. With more than one token
  the decode time is attributable, which is the routing-relevant case.
- `load_duration` is not emitted on `/api/chat` / `/api/generate` (model already loaded); callers that key on it
  see it absent, as with a warm Ollama.

## 7. Troubleshooting

- A caller still seeing a low rate should divide by `eval_duration`, not `total_duration`; confirm the field is
  present (older NEXUS builds omit it).

## 8. Test evidence

- `crates/nexus-runtime/tests/api_ollama_durations_http.rs` — real loopback HTTP, non-streamed and streamed, for
  both `/api/chat` and `/api/generate`; asserts the fields are present, are nanoseconds, satisfy
  `prompt_eval_duration + eval_duration ≈ total_duration`, and that decode time is non-zero when more than one
  token is produced.
