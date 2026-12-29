# Alternative language runtimes and engines beside the Rust engine: plan and tasks

> **Deferred by the owner on 2026-12-02:** "Don't need to start alternative language runtimes yet if there is
> something else we can utilize in rust to alleviate this issue." The hardware-reach problem is now planned in Rust in
> [`MULTI-DEVICE-COMPUTE-PLAN.md`](MULTI-DEVICE-COMPUTE-PLAN.md) section 3.5 (CubeCL for CUDA, ROCm, Vulkan and Metal;
> `cudarc`; candle's `cuda`/`metal` features). Nothing below starts until the owner restarts this plan. It is kept so
> the design is ready if Rust options fall short (for example for NPUs) or contributors ask for Python.

Started 2026-12-02 at the owner's request: "I'm not saying fully dropping rust entirely just saying maybe having
alternative language runtimes and engine/proxy to be able to compare and see results in the long run and maybe even
plan to maintain and keep that for added developer support [...] So we can retain the rust desktop application
language design framework but allow different language designs for alternatives here for faster debugging better
support and more versatility here to the open source community."

Companion plan: [multi-GPU, GPU farms, CPUs, RAM and GPU backends](MULTI-DEVICE-COMPUTE-PLAN.md) (`MDC-*`). Several
backends there (ROCm, SYCL, NPUs) arrive through the pieces planned here.

Ids in this plan: tasks `ALR-<n>` (`ALR-0`..`ALR-12`), goals `ALR-G<n>`, decisions `ALR-D<n>`, security rules
`ALR-SR-<n>`. They never contain `F-NN`.

A row is **done** only when its acceptance has been executed and the run is archived in `HistoryTest/`. Benchmark
results also go to the benchmark archive the sibling thread "Archive benchmarks and protect drives" is building.

---

## 1. What the request means

| Phrase | Reading used in this plan |
|---|---|
| "alternative language runtimes and engine/proxy" | Model engines written in other languages (Python first, C++ next) that NEXUS can start, talk to and route chats to, exactly like it routes to its own Rust runtime today. |
| "compare and see results in the long run" | The same prompts on the same model and hardware through every engine, with the numbers archived, so we learn which engine is fastest or most compatible per model format and device. |
| "maintain and keep that for added developer support" | The alternative engines are first-class, documented and tested, not throwaway experiments; contributors who know Python or C++ can work on NEXUS without learning Rust first. |
| "retain the rust desktop application" | The desktop app (`claude-rust/`, `claude-ui/`), the proxy, the supervisor, the file formats and the security checks stay in Rust. Only engines and kernels get other languages. |

### 1.1 How this fits the owner's earlier rule about mocks

On 2026-11-30 the owner said testing through Ollama or llama.cpp counts as a mock and the priority is a fully native
NEXUS runtime. This plan keeps that rule: **results from an alternative engine never count as evidence that the native
runtime can do something.** Alternative engines are labelled as such in every benchmark, every chat answer header and
every `HistoryTest/` run, and they are a comparison baseline and a contributor path, not a replacement for native
work.

---

## 2. What exists today

| Piece | Where | Use here |
|---|---|---|
| Proxy with two upstreams | `crates/nexus-proxy/src/upstream.rs` | Routes a chat by model name to Ollama or to the native runtime; the client never chooses a URL (SSRF control). Generalise to N registered engines (`ALR-2`). |
| Supervisor with process isolation | `serving-runtime.md` section 9; `isolation` on the start route; orphan sweep | Starts helper processes sandboxed (Linux x86_64 now), identity-checked sweep. Reuse to start alternative engines (`ALR-3`). |
| Python already in the repository | `research/weight-compiler/` (Python, PyTorch-based research), `tests/real/` (Python real-model tests), `scripts/history_test.py` | Python is already a development language here; there is no Python *engine*. |
| Benchmark harness | `crates/nexus-runtime/src/sweep_exec.rs`, `benchmarks/` | Drives the same prompts through any OpenAI-compatible endpoint once `ALR-8` adds the engine label. |
| Outside-engine comparison | [`research/lowbit-outside-engine-comparison.md`](../research/lowbit-outside-engine-comparison.md) | Earlier one-off comparison; this plan makes it repeatable. |
| Mid-prompt injection on every runtime | [`MID-PROMPT-INJECTION-PLAN.md`](MID-PROMPT-INJECTION-PLAN.md) | Defines what "adapted" support looks like for an outside engine; reused for the engine capability list. |

---

## 3. Two ways to add another language

| Level | What it is | Best for | Cost |
|---|---|---|---|
| **Engine** (out of process) | A separate program in any language that speaks the NEXUS engine protocol over loopback HTTP. The proxy routes to it; the supervisor starts and stops it. | Whole frameworks that already reach hardware we cannot: PyTorch (CUDA, ROCm, Apple MPS, Intel XPU), ONNX Runtime (DirectML, OpenVINO, QNN, Core ML), vLLM / SGLang (multi-GPU serving). Python contributors. | A process per engine; data crosses a socket; each engine brings its own supply chain. |
| **Kernel plugin** (in process) | A shared library with a small, versioned C ABI that the Rust runtime calls for matmul, attention and copies. Written in C++, CUDA, HIP or SYCL. | Using vendor libraries (rocBLAS, oneDNN, cuBLAS) and hand-tuned kernels inside the native engine, so the *native* runtime gets faster on more hardware. | Native code in our process: memory safety depends on the plugin. Signed plugins only, Rust keeps all file parsing. |

Recommendation (`ALR-D1`, taken): **build both, engine level first.** The engine level gives broad hardware reach and
benchmark comparisons quickly; the kernel level is how those lessons flow back into the native runtime.

```mermaid
flowchart LR
  D[Desktop app - Rust] --> PX[nexus-proxy - Rust]
  PX -->|model name -> registered engine| RT[Native runtime - Rust]
  PX --> PY[Python engine: PyTorch / transformers]
  PX --> OX[ONNX Runtime engine: NPUs, DirectML]
  PX --> VL[vLLM / SGLang adapter: multi-GPU serving]
  PX --> OL[Ollama, as today]
  RT --> KP[Kernel plugins via C ABI: C++ / CUDA / HIP / SYCL]
  SV[Supervisor - Rust] -. starts, sandboxes, sweeps .-> PY & OX & VL
```

---

## 4. Goals

| Id | Goal |
|---|---|
| `ALR-G1` | One documented, versioned engine protocol that any language can implement in a day for a minimal chat engine. |
| `ALR-G2` | At least one alternative engine (Python) runs real models on CUDA, ROCm or Apple GPUs that the native runtime cannot use yet. |
| `ALR-G3` | Every engine is benchmarked on the same prompts, models and hardware, with results archived and labelled by engine. |
| `ALR-G4` | Contributors can write a kernel in C++/CUDA/HIP/SYCL and have the native Rust runtime use it without touching Rust internals. |
| `ALR-G5` | Python users can drive the native Rust runtime from Python (bindings), for research and debugging. |
| `ALR-G6` | No alternative engine weakens NEXUS security: loopback only, sandboxed, pinned dependencies, no unsafe model formats. |

---

## 5. Decisions (auto-decided on the recommended option, owner preference 2026-11-28)

| Id | Question | Decision | Why |
|---|---|---|---|
| `ALR-D1` | Engine level, kernel level, or both | **Both, engine level first.** | Fast reach and comparisons first; kernels bring the gains back to the native runtime. |
| `ALR-D2` | First alternative engine | **Python with PyTorch + Hugging Face transformers.** | One framework covers CUDA, ROCm, Apple MPS and Intel XPU; most model authors publish PyTorch code; largest contributor pool. |
| `ALR-D3` | Second engine | **ONNX Runtime** (Python or C++ host), for NPUs and DirectML. | Only practical route to NPUs on Windows and phones-class hardware. |
| `ALR-D4` | Wrap vLLM / SGLang / TensorRT-LLM? | **As optional adapters, Linux + supported GPUs only, after `ALR-4`.** | They lead on multi-GPU serving; wrapping is cheap through the protocol; they are large dependencies, so optional. |
| `ALR-D5` | Ship alternative engines in the installer? | **No.** Optional download or "bring your own environment" with a pinned lockfile. | Keeps the default install small and its supply chain reviewable. |
| `ALR-D6` | Kernel plugin ABI language | **Plain C ABI** (header in the repo), not C++ or Rust ABI. | Stable across compilers; every language can implement it. |
| `ALR-D7` | Do alternative-engine results count as native evidence? | **Never** (owner rule 2026-11-30). | Keeps the native-runtime goal honest. |
| `ALR-D8` | Who may register an engine | **Only the operator, in the proxy's config file or the desktop Settings, never a request.** | SSRF and code-execution control. |

---

## 6. Security rules

| Id | Rule | Standard |
|---|---|---|
| `ALR-SR-1` | Engines listen on loopback only, on a port the supervisor chooses, and require a per-start random bearer token from the supervisor (CSPRNG, never logged). | NIST SC-7, IA-9, CWE-306 |
| `ALR-SR-2` | Engines run as the normal user under the supervisor's isolation (no admin, no network except loopback where the OS allows it; Linux namespaces / seccomp, Windows job objects / AppContainer when available). | NIST AC-6, CM-7, CIS least privilege |
| `ALR-SR-3` | Python engines install from a lockfile with hashes (`pip install --require-hashes`), in their own virtual environment, scanned with `pip-audit`; C++ plugins build with the hardening flags in CLAUDE.md and are scanned with `osv-scanner`. | SSDF PW.4, SLSA, NIST SP 800-161 |
| `ALR-SR-4` | No pickle: Python engines load safetensors or GGUF only; any `torch.load` uses `weights_only=True`; `trust_remote_code` stays off unless the person turns it on per model with a warning. | CWE-502, OWASP A08 |
| `ALR-SR-5` | Model files are opened and verified (hash, format checks) by the Rust side first; engines receive a verified path read-only. Kernel plugins never parse files; they get validated buffers. | CWE-20, CWE-125, CWE-787 |
| `ALR-SR-6` | Kernel plugins load only from signed files in the install directory, by absolute path, with an ABI version and capability check; a mismatched or unsigned plugin is refused. | CWE-427, CWE-114, SSDF PS.2 |
| `ALR-SR-7` | Engine answers are untrusted input to the proxy: size caps, timeouts, schema checks, the same output handling as Ollama answers today. | CWE-400, CWE-20, OWASP API8 |
| `ALR-SR-8` | Any engine that uses a GPU follows the [GPU safety rules](../security/gpu-safety-rules.md) through its own settings (memory fraction caps, no start without consent, display GPU excluded by default); the supervisor refuses to start a GPU engine without the person's yes. | Owner rule 2026-12-01, NIST AC-3 |

---

## 7. Tasks

| Id | Task | Acceptance | Status |
|---|---|---|---|
| `ALR-0` | This plan, index links, changelog (with `MDC-0`). | Docs checks pass. | `[x]` this PR |
| `ALR-1` | **Engine protocol v1** spec in `docs/specs/`: OpenAI-compatible `/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`; `/v1/nexus/engine/info` (name, language, version, devices, model formats, capabilities such as streaming, mid-prompt injection, images, audio); `/health`; error shape; JSON Schemas. | Schema files plus a conformance test suite (`ALR-4`) that the native runtime passes first. | `[x]` done (2026-12-27 verified: 28-line spec, 10 `$defs` schema, 6/6 conformance) |
| `ALR-2` | **Proxy: N registered engines** instead of two upstreams, from config (`ALR-D8`), each with label, URL (loopback only), token and model list; routing by model name keeps today's behaviour for Ollama and the native runtime. | Unit tests including SSRF attempts and a misbehaving engine; existing proxy tests still pass. | `[x]` done (`engine_registry.rs`, `upstream.rs` `--registered-engines` / `NEXUS_REGISTERED_ENGINES`, `GET /v1/nexus/engines`, `tests/alr2_registered_engines.rs`, and `Settings -> Services -> NEXUS Proxy` GUI editor) |
| `ALR-3` | **Supervisor starts engines**: command allow-list in config, sandbox, port and token hand-off, health probe, restart limits, identity-checked sweep. | Real start/stop of a stub engine on Linux and on the owner's PC; orphan sweep test. | `[x]` done (2026-12-27 verified: `engine_allowlist.rs` 5/5 incl. `to_supervised` bridge, `supervisor.rs` 3/3 restart budget + identity-checked sweep, `supervised_service.rs` opt-in health probe) |
| `ALR-4` | **Conformance suite** (Python, in `tests/engines/`): runs against any engine URL; checks protocol, streaming, cancellation, limits, error shapes and parity of greedy output with a reference within tolerance. | Native runtime passes; results archived. | `[x]` done (2026-12-27 verified: 6/6 PASSED, security-scope header added) |
| `ALR-5` | **Python reference engine** in `engines/python/`: FastAPI or standard-library HTTP, PyTorch + transformers, safetensors/GGUF loading, device choice CUDA / ROCm / MPS / XPU / CPU, lockfile with hashes, file headers and docstrings per CLAUDE.md. | Passes `ALR-4` on CPU in the cloud and on a GPU on the owner's PC (ROCm or the DirectML path, whichever works on Windows; verify); archived. | `[~]` PARTIAL 2026-12-27 (CPU half done: real torch+transformers engine, ModernBERT-base embeddings 768-dim + Qwen2.5-0.5B chat, device select cpu/xpu/cuda/mps, requirements.lock sha256, ALR-4 6/6 PASSED with real inference). GPU half (ROCm/DirectML on owner's PC) still open: `[ ]` needs-machine for the Windows ROCm/DirectML verification. |
| `ALR-6` | **Kernel plugin C ABI** (`include/nexus_kernels.h`): version, capability query, buffer alloc/free, matvec/matmul for Q8_0 / Q4 / F16, attention, copies, sync with deadline; Rust loader in `nexus-ternary-kernels` behind the compute interface of [`MDC-4`](MULTI-DEVICE-COMPUTE-PLAN.md). Reference plugin in C++ (CPU) so CI can test without a GPU. | Reference plugin bit-identical to the Rust CPU kernels; fuzzed ABI inputs; sanitizer (ASan/UBSan) run archived. | `[~]` PARTIAL 2026-12-27: C++ reference plugin `engines/cpp/reference_plugin.cpp` (F32/F16/Q8_0/Q4_0 bit-identical to Rust, `tests/cpp_plugin_parity.rs` green), ABI header, Rust loader via `libloading`. Fuzzed ABI inputs: **done 2026-12-27** — `tests/engines/fuzz_cpp_plugin.cpp` 10 000 iterations, 0 crashes, 8 422 malformed inputs rejected fail-closed ([archive](ALR-6-fuzz-and-sanitizer-run.md)). ASan/UBSan: **unavailable on the local MSYS2 MinGW 16.2.0 toolchain** (no `libasan`/`libubsan`, no clang; same archive), so the canonical pass is the CI Linux job `cpp-plugin-sanitize` in `.github/workflows/ci.yml` (added 2026-12-27; builds the fuzz harness and the parity self-test with `-fsanitize=address,undefined -fno-sanitize-recover=all` and gates `release-gate`). |
| `ALR-7` | **First GPU kernel plugins**: HIP (rocBLAS) and SYCL (oneDNN) for `MDC-11`; CUDA only if `MDC-10`'s Rust path proves slower. | Parity and speed vs `wgpu` on the same GPU, archived. | `[ ]` deferred (owner 2026-12-02) |
| `ALR-8` | **Benchmark across engines**: sweep harness gains an engine label and runs one matrix (engine x model format x device) with the same prompts; results labelled "native" or "alternative" (`ALR-D7`) and written to the benchmark archive of the sibling thread. | First matrix: native vs Python engine vs Ollama on CPU and one GPU, archived. | `[~]` PARTIAL 2026-12-27: `scripts/alr8_cross_engine_bench.py` matrix sweep (engine x format x device, `--metrics-out` for bench_metrics.py-compatible archive) built. First real matrix run **done 2026-12-27** — live Python reference engine (Qwen2.5-0.5B safetensors, CPU) + live Ollama (Clairvoyance-2b GGUF, CPU), 3/3 prompts each, archived in [`benchmarks/alr8-archives/2026-12-27/`](../../benchmarks/alr8-archives/2026-12-27/) ([archive doc](ALR-8-first-matrix-archive.md)). Remaining: a GPU column (no GPU on this machine) and a model-matched native-vs-alternative cell. |
| `ALR-9` | **ONNX Runtime engine** (`ALR-D3`) for embeddings, classifiers and Whisper with DirectML / OpenVINO / QNN / Core ML providers; feeds `MDC-13`. | Passes `ALR-4` for embeddings; one NPU or DirectML run archived. | `[ ]` deferred (owner 2026-12-02) |
| `ALR-10` | **vLLM / SGLang adapters** (`ALR-D4`): launch and register them as engines for multi-GPU serving comparisons. | Two-GPU Linux run vs native `MDC-9`, archived (needs hardware, `MDC-18`). | `[ ]` deferred (owner 2026-12-02) |
| `ALR-11` | **Python bindings for the native runtime** (PyO3, `nexus` Python package): load, generate, embed, inspect slices; wheels built in CI with pinned toolchain. | Bindings pass a subset of `ALR-4` in-process; wheel SBOM produced. | `[ ]` deferred (owner 2026-12-02) |
| `ALR-12` | **Contributor guide**: how to write an engine, a kernel plugin, run conformance and benchmarks; desktop Settings › Engines page to register, start and label engines (Rust UI, no other language in the app). | Guide reviewed; real-window click-through registering the Python engine on the owner's PC. | `[ ]` deferred (owner 2026-12-02) |

---

## 8. Limitations and known risks

- Every engine is a maintenance commitment. An engine that fails conformance for 30 days is marked "unmaintained" in
  the desktop and the docs rather than silently kept.
- Python and its ML stacks are large supply chains (PyTorch alone pulls vendor runtimes). Pinned lockfiles, scans and
  an SBOM per engine are required; they are still a bigger surface than the Rust runtime.
- Benchmarks across engines are fair only with identical model bytes, prompts, sampling and hardware state; the
  harness must record all of them or the comparison is marked invalid.
- Kernel plugins run native code in the runtime process. Signed plugins and a narrow C ABI limit the risk; they do not
  remove it.
- ROCm and SYCL support on Windows is narrower than on Linux; the owner's PC may need the Python engine's DirectML or
  Vulkan paths instead. This is checked, not assumed, in `ALR-5` and `ALR-7`.
