# `.nxrepro` replay capsule (fourth mode CAP-426, HTTP route CAP-553)

## 1. Overview

`crates/nexus-runtime/src/repro_capsule.rs` turns one misbehaving generation step into a small file that replays
it exactly. `ReproCapsule::record` runs the step and packs the model file's SHA-256, the prompt and its token ids
(the prompt envelope), all sampling parameters including the RNG seed, the slice ids the caller ran, an optional
state checkpoint (for example SSM state), the Airlock artifacts the step read, and the produced token ids.
`ReproCapsule::replay` re-runs it and reports `identical` or the first token where it diverged.

## 2. How it works

```mermaid
flowchart LR
  R[record: run step] --> B[body: model sha, prompt + ids, params + seed, slices, checkpoint, artifacts, output ids]
  B --> D[body_sha256] --> F[.nxrepro JSON]
  F --> L[from_bytes: size, format, body digest, blob digests, params]
  L --> P[replay: model sha must match, tokenization must match, run, compare tokens]
```

File: `{"format": "nexus-repro-v1", "body": {...}, "body_sha256": "<hex>"}`; blobs are base64 with their own
SHA-256.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Edited or corrupted capsule | body SHA-256 and per-blob SHA-256 checked on load | CWE-345, NIST SI-7 |
| Comparing unlike runs | replay refuses a different model digest or a changed tokenization | NIST SI-7 |
| Oversized input | 16 MiB capsule, 256 artifacts, 4 MiB per blob | CWE-400 |
| Hostile ids | artifact ids allow-listed `[A-Za-z0-9_:.-]`, at most 128 bytes | CWE-20 |
| Leaking prompts or files | capsules hold prompt and artifact bytes: scrub before sharing (Airlock outbound filter) | CWE-200 |

The digests detect changes; they do not prove who made the capsule (no signature).

## 4. How to use it

```rust
use nexus_runtime::repro_capsule::{ReproCapsule, CapsuleBlob};
let (_res, cap) = ReproCapsule::record(&engine, &model_path, prompt, &params,
    vec!["1b:parser".into()], None, vec![CapsuleBlob::new("art_0123456789ab", &bytes)?])?;
std::fs::write("bug.nxrepro", cap.to_bytes()?)?;
// later, on any machine with the same model file:
let cap = ReproCapsule::from_bytes(&std::fs::read("bug.nxrepro")?)?;
let report = cap.replay(&engine, &model_path)?;
assert!(report.identical);
```

### HTTP: `POST /v1/nexus/repro/pack` (CAP-553, 2026-12-07)
Management route (needs the management token when one is set). Body (JSON): `model` (name in the models
folder), `prompt` (1..64 KiB, must not contain a credential-like string), `max_tokens` (1..512, default 64),
`temperature` (0..2, default 0.7), `top_k` (0..1000), `top_p` (0..1], `seed` (default 0), `slice_ids` (≤64,
`[A-Za-z0-9_:.-]`, ≤128 bytes), `artifacts` (≤64 of `{id, text}`, text ≤1 MiB: tool fixture recordings, concept
maps), `checkpoint_b64` (optional, ≤4 MiB decoded). The route runs the step once and returns `capsule` (save it
as `file_name`, a `.nxrepro`), `capsule_sha256`, `capsule_bytes`, `output_tokens` and `artifacts_scrubbed`.

```bash
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'content-type: application/json' \
  -d '{"model":"m.nexus","prompt":"w3 x3 page boundary bug","seed":4242,"slice_ids":["1b:parser"],
       "artifacts":[{"id":"fixture:cargo_test","text":"cargo test: 1 failed"}]}' \
  http://127.0.0.1:8080/v1/nexus/repro/pack | jq .capsule > bug.nxrepro
```

Secrets: fixture text goes through the outbound secret scrubber (PEM blocks, bearer/basic tokens, common
API-key prefixes) before packing and the count is reported. A prompt containing such a string is refused with
422, because redacting it would change the token ids and the capsule would no longer replay. The scrubber is
pattern based: review a capsule before sharing it.

## 5. Dependencies

No new crates: `sha2`, `hex`, `base64` 0.22.1, `serde_json`.

## 6. Limitations and known risks

- Replay is exact on the same build and CPU path. Different SIMD paths (for example AVX2 vs NEON) can round
  differently; cross-machine replay is PC check FM-PC-XI-2 in `docs/qa/single-pc-pass-2026-12.md`.
- The checkpoint is stored and verified but not yet loaded back into the engine; steps whose state came from earlier
  turns need the same prompt prefix instead.
- No CLI or HTTP route yet; the API is in-process.

## 7. Troubleshooting

| Error | Cause | Fix |
|---|---|---|
| `model SHA-256 differs` | another model file | use the recorded model (`model_name`, `model_sha256`) |
| `prompt tokenization differs` | tokenizer changed | replay with the recording's model and runtime version |
| `body does not match body_sha256` | capsule edited or truncated | get the original file |

## 8. Test evidence
Route: `cap553_repro_pack_route_returns_scrubbed_replayable_capsule` (runtime `fourth_mode_cap_contracts`), run listed in
[fourth-mode-verification.md](fourth-mode-verification.md).


`cap426_nxrepro_capsule_replays_exactly` in `crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`; evidence run
listed in [`fourth-mode-verification.md`](./fourth-mode-verification.md).
