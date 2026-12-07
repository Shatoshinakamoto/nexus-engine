# Per-request SLA contract envelope (fourth mode CAP-545)

## 1. Overview

Any JSON `POST` to the runtime (chat and text completions, Ollama-shaped routes, embeddings, audit and fourth mode
routes) may carry a top-level `"sla_contract"` object. One middleware,
`crates/nexus-runtime/src/sla_envelope.rs`, strips it from the body before the route sees it and enforces it around
the handler. Requests without a contract are unchanged.

```json
{"model": "m", "messages": [...],
 "sla_contract": {"max_ram_mb": 512, "target_tok_per_sec": 45, "max_latency_ms": 2000,
                  "min_epistemic_confidence": 0.85, "require_proof_receipt": true, "power_profile": "battery_saver"}}
```

## 2. How it works

```mermaid
flowchart LR
  Q[JSON POST] --> G[auth, CORS, body caps] --> E{sla_contract?}
  E -- no --> H[route]
  E -- yes --> V[validate + strip] --> RAM{process RAM <= cap?}
  RAM -- no --> X503[503 sla_ram_exceeded]
  RAM -- yes --> T[route under max_latency_ms timeout]
  T -- late --> X504[504 sla_latency_exceeded]
  T --> M[measure tok/s, confidence, RAM] --> C{confidence >= floor?}
  C -- no --> X422[422 abstain]
  C -- yes --> OK[answer + x-nexus-sla-verdict/report/receipt]
```

| Key | Type | Range | Enforcement |
|---|---|---|---|
| `max_ram_mb` | integer | 16..=1,048,576 | refused up front when this process already uses more (503); re-measured after and reported. `battery_saver` halves it. |
| `max_latency_ms` | integer | 1..=3,600,000 | handler cancelled at the deadline (504 `sla_latency_exceeded`). |
| `target_tok_per_sec` | number | > 0, <= 100,000 | measured from `usage.completion_tokens` or `eval_count`; verdict `violated` when below (answer kept). |
| `min_epistemic_confidence` | number | 0..=1 | the answer's `nexus_telemetry.confidence.mean_top1` (or `confidence.mean_top1`) must reach it; otherwise the answer is withheld (422 `sla_confidence_below_minimum`, or `sla_confidence_unavailable` when the route reports none). |
| `require_proof_receipt` | bool | | `x-nexus-sla-receipt: nxsla_<sha256>` over the request body (without the contract), the answer body and the exact report header text. |
| `power_profile` | string | `performance`, `balanced`, `battery_saver` | echoed in `x-nexus-sla-power-profile`; `battery_saver` halves the RAM cap. |

Every answer with a contract carries `x-nexus-sla-verdict` (`met` or `violated`) and `x-nexus-sla-report` (JSON:
`latency_ms`, `tok_per_sec`, `confidence`, `ram_mb_after`, `violations`). Refusals use
`{"error": {"code": ..., "type": "sla_contract"}, "sla_report": {...}}`. The tuner route
`/v1/nexus/tuner/sla` keeps its own `sla_contract` field and is exempt.

## 3. How it is secure

- Unknown keys, out-of-range numbers and unknown power profiles are refused (`deny_unknown_fields`; CWE-20, ASVS V5.1).
- The middleware is the innermost layer: authentication, cross-origin checks, body caps and the P2P profile gate run
  first, so a contract never bypasses access control (NIST AC-3).
- Buffering is capped at 64 MiB each way; bodies without the key are only byte-searched, not parsed (CWE-400).
- Fail closed: an unmeasurable clause (no memory reading on this OS, no confidence in the answer, a streamed answer
  that must be checked) is refused instead of ignored (NIST SI-10).
- Reports carry numbers only; no prompt or answer text goes into headers or logs (CWE-532).
- The receipt is a SHA-256 integrity binding, not a signature (NIST SI-7; AU-10 only in part).

## 4. How to use it

```bash
curl -sS -i http://127.0.0.1:PORT/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"model":"m","messages":[{"role":"user","content":"hi"}],"stream":false,
       "sla_contract":{"max_latency_ms":2000,"min_epistemic_confidence":0.6,"require_proof_receipt":true}}'
```

To check a receipt: remove `sla_contract` from your request JSON, re-encode it compactly with sorted keys (as
`serde_json` does), then compute `sla_envelope::receipt(request, answer_bytes, report_header_bytes)` with the `x-nexus-sla-report`
header text exactly as received (not re-encoded).

## 5. Dependencies

No new crates: `axum`, `serde_json`, `sha2`, `tokio`, and `nexus_ollama::big_model::mem_sample` (Linux
`/proc/self/status` VmRSS, Windows `K32GetProcessMemoryInfo` private bytes).

## 6. Limitations and known risks

- `max_ram_mb` is checked before and after the call, not during it: one request can briefly exceed it; the verdict
  then says `violated`.
- A cancelled handler stops at its next await point; blocking work it already started may finish in the background.
- With `"stream": true` only `max_ram_mb`, `max_latency_ms` (time to first byte) and `power_profile` are accepted.
- `power_profile` does not yet change thread counts or clocks (CAP-407 live proprioception is not built).
- The receipt depends on `serde_json` re-encoding (sorted keys, compact); other encoders must match it.

## 7. Troubleshooting

| Error | Cause | Fix |
|---|---|---|
| 400 `sla_contract_invalid` | unknown key, bad range, or streaming with a body check | fix the contract or set `"stream": false` |
| 503 `sla_ram_unmeasurable` | no memory reading on this platform | drop `max_ram_mb` |
| 503 `sla_ram_exceeded` | the process already uses more than the cap | raise the cap or unload models |
| 504 `sla_latency_exceeded` | deadline reached | raise `max_latency_ms` or use a smaller model |
| 422 `sla_confidence_unavailable` | the route does not report confidence | use `/v1/chat/completions` or drop the floor |

## 8. Test evidence

Contract test `cap545_sla_contract_envelope` in `crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs` (stub router
plus the real runtime router); evidence run listed in [`fourth-mode-verification.md`](./fourth-mode-verification.md).
