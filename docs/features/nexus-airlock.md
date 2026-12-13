# Feature Documentation: Data Airlock Interceptor & Query Engine (`crates/nexus-airlock`)

- **Feature IDs**: `F-05` (Data Airlock Tool Output Interceptor), `F-08` (Built-In Virtual Tool: `artifact.query`)
- **Milestone**: M1 (`sub_orch_m1_r1`)
- **Crate Path**: `crates/nexus-airlock`

---

## 1. Overview

`crates/nexus-airlock` implements the **NEXUS Data Airlock** (`00_NEXUS` §2–3, `01_NEXUS` §3.1, §4.2). When an MCP tool (such as `read_file`, `search_code`, or `fetch_url`) returns a large output exceeding `> 250` tokens (or binary data), dumping the raw payload directly into the LLM prompt wastes thousands of KV-cache tokens and causes attention degradation.

`nexus-airlock` intercepts any tool output `> 250` tokens (`DEFAULT_AIRLOCK_THRESHOLD`), archives the raw uncompressed bytes losslessly in `nexus-store` (`artifacts` table), and replaces the in-context tool response with a `~30-token` **Concept Map** (`> 85%` token reduction). The model can then inspect targeted slices on demand via `Airlock::query_artifact` (`lines:A-B`, `jsonpath:$.x`, `section:H`, or `regex:P`).

---

## 2. How It Works

### Interception & Query Data Flow

```mermaid
flowchart TD
    A["MCP Tool Output (&[u8])"] --> B{"UTF-8 & estimate_tokens <= 250?"}
    B -- "Yes (EC-01)" --> C["AirlockOutcome::PassThrough { text, token_count }"]
    B -- "No (> 250 tokens or binary)" --> D["SHA-256 args_hash & artifact_id + analyze_structure"]
    D --> E["NexusStore::insert_artifact (Lossless SQLite BLOB)"]
    E --> F["AirlockOutcome::Intercepted (~30-token Concept Map)"]
    F --> G["Airlock::query_artifact (lines / jsonpath / section / regex)"]
    G --> H["ArtifactQueryResult { matched_content, provenance }"]
```

### Key Components
1. **Token Estimator (`estimate_tokens`)**: Single-pass $O(N)$ estimator combining whitespace tokenization with `char_len.div_ceil(4)` sub-word scaling for dense JSON/code tokens.
2. **Deterministic SHA-256 Identifiers (`compute_args_hash`, `compute_artifact_id`)**: Computes lowercase 64-character hex SHA-256 digests over normalized tool arguments and domain-separated `(tool_name, args_hash, raw_payload)`.
3. **Structural Analyzer (`analyze_structure`) & Concept Map (`build_concept_map`)**:
   - Classifies payloads into `"json"`, `"markdown"`, `"text"`, `"build_log"`, `"image_data_uri"`, or `"binary"`.
   - Extracts top-level JSON keys or Markdown/log section headings.
   - Emits: `[AIRLOCK artifact_id=<id> bytes=<B> lines=<L> keys=<K> sections=<S>] Use artifact.query(artifact_id, query) to inspect slices.`
4. **Build & Test Log Verbatim Error Compressor (`build_logs`, `NX-P5`)**:
   - Recognizes `MSVC` (`cl.exe` / `LINK`), `gcc`/`clang`, `rustc`/`cargo` (including `--> file:line:col` spans), `go test` (`--- FAIL:` + `.go:line:` + package `FAIL`), and `pytest` (`FAILED`/`ERROR`, `E   ...`, `.py:line:` summary) outputs.
   - Preserves every matched compiler or test error line **byte-for-byte verbatim** (`file`, `line`, `column`, `error code`), summarizes omitted noise lines with exact counts, and wraps diagnostics inside `[UNTRUSTED_BUILD_LOG trust=untrusted ...]` ... `[/UNTRUSTED_BUILD_LOG]`.
   - Supports both owner-local stateful interception (`Airlock::intercept`, `full_log=airlock_artifact`) and stateless P2P-AI gateway mode (`Airlock::compress_stateless_log` / `compress_stateless_tool_output`, `full_log=gateway_held`, zero SQLite writes).
5. **4-Mode Structural Query Engine (`Airlock::query_artifact`)**:
   - `lines:<start>-<end>`: 1-indexed inclusive line slicing with bounds clamping.
   - `jsonpath:<$.path>` or `$.path`: Evaluates nested object keys, array indices (`[0]`), and wildcards (`[*]`), with graceful fallback or descriptive `InvalidQuery` on non-JSON artifacts (`EC-06`).
   - `section:<header>`: Extracts Markdown ATX heading sections (`#`..`######`) or `[SECTION]` / `=== Section ===` blocks up to the next peer heading.
   - `regex:<pattern>`: Linear-time finite automaton regex search returning matching lines with provenance citations.
   - `head:<n>` / `tail:<n>` (2026-12-07, fourth mode CAP-541): first or last `n` lines (`n` <= 100,000).
   - `bbox:<line1>,<col1>,<line2>,<col2>`: a text rectangle, 1-indexed inclusive, columns counted in characters.
   - `bytes:<start>-<end>` / `copy_span:<start>-<end>` / `<COPY_SPAN start end>`: exact bytes `[start, end)` (at most 1 MiB) with a `#B<start>-B<end>` pointer.
   - Proxy route `GET /v1/nexus/artifacts/{id}/slice?q=<query>` runs any of these over HTTP.
   - Proxy route `POST /v1/nexus/airlock/ingest` (fourth mode CAP-556) archives any raw body directly (threshold 0, so small payloads too) and returns the concept map and sniffed headers; see `docs/features/nexus-proxy.md`.
   - Binary payloads (CAP-441): format and pixel dimensions for PNG, GIF, BMP, and since 2026-12-07 JPEG (first SOFn frame header, baseline and progressive) and WEBP (`VP8 `, `VP8L`, `VP8X`); PDF is detected by format only.

---

## 3. How It Is Secure

| Threat / Weakness | Security Control Applied | Governing Standard |
|---|---|---|
| **Regular Expression Denial of Service (ReDoS)** via evil model-generated `regex:` queries | Compiles patterns using Rust's linear-time `regex::RegexBuilder` with `MAX_REGEX_PATTERN_LEN = 1024`, `size_limit(256 KiB)`, `dfa_size_limit(256 KiB)`, and `nest_limit(32)`. Backtracking is structurally impossible. | `CWE-1333`, `OWASP ASVS L2 V5.1` |
| **Prompt Injection Inside Build / Test Logs (`NX-P5`)** | Wraps compiler and test diagnostics in explicit `[UNTRUSTED_BUILD_LOG trust=untrusted ...]` ... `[/UNTRUSTED_BUILD_LOG]` markers; stateless P2P-AI mode (`Airlock::compress_stateless_log`) writes zero rows to SQLite (`full_log=gateway_held`). | `OWASP LLM01`, `CWE-639`, `NIST AC-4` |
| **Loss of Compiler / Test Error Fidelity (`NX-P5`)** | Matched `MSVC`, `gcc`/`clang`, `rustc`, `go test`, and `pytest` diagnostic lines are copied byte-identical without trimming or paraphrasing, capped at `MAX_RETAINED_DIAGNOSTIC_LINES = 128` (`MAX_DIAGNOSTIC_LINE_BYTES = 4096`). | `NIST SP 800-53 AU-9`, `SI-11` |
| **Weak Cryptographic Hashing / Collision Attacks** | Uses `sha2::Sha256` with null-byte domain separation between `tool_name`, `args_hash`, and `raw_payload`. Prohibits MD5 and SHA-1. | `FIPS 140-3`, `NIST SP 800-53 SC-13`, `NIST SP 800-131A` |
| **Out-of-Bounds Slicing / Panics on Binary Data** | Validates 1-indexed line numbers (`start >= 1`, `start <= end`), clamps `end` to `lines.len()`, and checks `std::str::from_utf8` + null bytes before text conversion. | `CWE-20`, `CWE-125` |
| **Malformed or hostile image headers** (CAP-441 JPEG/WEBP parsing) | Every read uses bounds-checked `get`; the JPEG marker walk is capped at 1,024 segments and must move forward; WEBP signatures are checked before sizes are read. Fuzzed with every prefix and 192 single-byte corruptions per fixture. | `CWE-125`, `CWE-835`, `CWE-20` |
| **Context Window Flooding** | Intercepts outputs `> 250` tokens and caps `regex:` query matches to `MAX_REGEX_MATCH_LINES` (`200` lines). | `CWE-400` |

---

## 4. How to Use It

### Build & Run Unit Tests
```bash
cargo test -p nexus-airlock
```

### Rust Example
```rust
use nexus_airlock::{Airlock, AirlockOutcome};
use nexus_store::NexusStore;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = NexusStore::open_in_memory()?;
    let airlock = Airlock::new(); // 250-token threshold

    let large_json = serde_json::json!({
        "status": "ok",
        "items": [{ "name": "alpha" }, { "name": "beta" }],
        "logs": "entry ".repeat(300)
    })
    .to_string();

    if let AirlockOutcome::Intercepted { artifact_id, concept_map, .. } =
        airlock.intercept("api.get", r#"{"id":1}"#, large_json.as_bytes(), None, &store)?
    {
        println!("Concept Map: {concept_map}");
        let res = Airlock::query_artifact(&store, &artifact_id, "jsonpath:$.items[1].name", 1000)?;
        assert_eq!(res.matched_content, "beta");
    }
    Ok(())
}
```

---

### Query-aware folding (opt-in, `NTI-8`, added 2026-12-12)

Set `NEXUS_AIRLOCK_FOLD=1` on `nexus-proxy` to replace the Concept Map with a **fold**: the lines of the big tool
output that match the agent's ask, with one line of context each, inside a 250-token budget, and
`[... N lines folded ...]` markers for the rest. The raw output is still archived and `artifact.query` still works
on the `artifact_id` in the fold's header. The ask is the optional `ask` field of `POST /v1/tools/execute`; when it
is absent the tool's own string arguments (for example a grep pattern or a test name) are used. Diagnostic lines
(`error`, `FAILED`, `panicked`, `warning`) score a little higher. Code: `crates/nexus-airlock/src/fold.rs`
(`fold_for_query`), wiring in `crates/nexus-proxy/src/executor.rs`.

Why: on 19 recorded tool outputs from this repository (13 design + 6 held-out) with a scripted follow-up policy,
the fold solved every held-out case with no follow-up query, against 2 of 6 for the Concept Map (which needed 12
follow-ups): held-out tokens 1,681 (fold-250) vs 2,409 (Concept Map). All 19: fold-250 solved 18 with 6,565
tokens and 3 follow-ups; Concept Map solved 11 with 9,110 tokens and 35 follow-ups. The design cases were used
to tune the stop-word list, so only the held-out six are out of sample; no model was in the loop.

Security: the ask is capped at 2,000 bytes and only used for literal word matching (no regex built from it, no
ReDoS, CWE-1333); each shown line is capped at 400 bytes; the fold never shows more than the budget plus markers,
so it cannot be used to pull the whole artifact past the Airlock (CWE-400). A fold shows lines of the same tool
output that would pass through whole if it were small, so it exposes nothing a pass-through would not.

## 5. Dependencies

| Crate | Pinned Version | Purpose | CVE Check Status & Date |
|---|---|---|---|
| `nexus-store` | `0.1.0` (workspace) | Parameterized SQLite persistence for `Artifact` records | Internal crate |
| `sha2` | `0.10.9` | SHA-256 hashing for `args_hash` and `artifact_id` | Checked 2026-11-18; 0 known CVEs |
| `regex` | `1.13.2` | Linear-time finite automaton regex engine | Checked 2026-11-18; 0 known CVEs |
| `serde` / `serde_json` | `1.0.229` / `1.0.154` | JSON structure analysis and JSONPath evaluation | Checked 2026-11-18; 0 known CVEs |
| `thiserror` | `1.0.69` | Structured `AirlockError` derivation | Checked 2026-11-18; 0 known CVEs |

---

## 6. Limitations & Known Risks

1. **Heuristic Token Estimation**: `estimate_tokens` uses a deterministic word + character-density formula rather than a model-specific BPE tokenizer vocabulary. Callers can tune the threshold via `Airlock::with_threshold(...)` or `--airlock-threshold`.
2. **Folding is word matching**: a fold only finds lines that share words with the ask; when the answer has no word in common the agent still needs `artifact.query`. Off by default until it is measured with a real model in the loop.
3. **Subset JSONPath Grammar**: Supports root `$`, dot keys (`.field`), bracket keys (`['field']`), array indices (`[0]`), and wildcards (`.*`, `[*]`), but does not evaluate arbitrary script filter expressions (`[?(@.price > 10)]`), which also avoids expression-injection risks.

---

## 7. Troubleshooting

- **`AirlockError::NotFound(id)`**: No artifact with `id` exists in `nexus-store`. Verify the `artifact_id` from the `[AIRLOCK artifact_id=...]` Concept Map.
- **`AirlockError::Expired(id)`**: The artifact existed in SQLite, but its configured `ttl` has elapsed at `now_ms`. Re-run the producing tool to refresh the artifact.
- **`AirlockError::InvalidQuery(...)`**: Check that the query begins with `lines:`, `jsonpath:`, `$.`, `section:`, or `regex:`, that line ranges are 1-indexed (`lines:1-20`), and that regex patterns do not exceed `1024` bytes or `256 KiB` compiled DFA size.

## 8. Test evidence

- Fourth mode contract tests `crates/nexus-airlock/tests/fourth_mode_cap_contracts.rs` (CAP-441, real Pillow-encoded fixtures in `tests/fixtures/cap441/`) and `crates/nexus-proxy/tests/fourth_mode_cap_contracts.rs` (CAP-541): see [`fourth-mode-verification.md`](./fourth-mode-verification.md) for the run.

- The airlock crate's unit tests (14 `#[test]` cases in `crates/nexus-airlock/src/`) plus its integration test pin the output interceptor: the `> 250`-token interception threshold, the lossless raw payload archive, the `~30`-token structural Concept Map (`artifact_id`, JSON keys, line counts, section headers), the `artifact.query` structural extraction (line slicing, JSONPath, section headers, ReDoS-safe regex) and the provenance citations (F-05, `M1`).
- Run with `cargo test -p nexus-airlock`; the full workspace suite is the release gate.
- Folding study (`NTI-8`): [`HistoryTest/runs/2026-12-12_223014Z_airlock-nti8_5c19dcb`](../../HistoryTest/runs/2026-12-12_223014Z_airlock-nti8_5c19dcb/RUN.md), test `crates/nexus-airlock/tests/nti8_fold_study.rs`, fixtures `crates/nexus-airlock/tests/fixtures/nti8/`.
