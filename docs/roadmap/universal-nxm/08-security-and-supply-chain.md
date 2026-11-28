# 08. Security and supply chain

**Status:** plan (docs only), 2026-11-23, refreshed 2026-11-28 (`UNX-DOC-06`). No control described here is implemented by this change. This page sets the rules before anything is built.

**Refresh note (2026-11-28, `UNX-DOC-06`):** the advisory tables in section 4 and the live dependency check in section 9 were re-dated to the 2026-11-24 re-check (the `memmap2` RUSTSEC-2026-0186 advisory was re-checked against OSV on 2026-11-24 and the pinned 0.9.12 is not affected). The newest PyPI releases noted in section 4.5 (LLaMA-Factory 0.9.5, Datasets 5.2.0) and the OSV query results are dated 2026-11-24. No rule was added or removed by this refresh; the changes noted are the date correction and the confirmation that the advisory queries and the `memmap2` re-check are current as of 2026-11-24.

Back to the [plan overview](README.md). Evidence labels **[R]**, **[L]**, **[K]**, **[P]** are explained there.

Opening files made by strangers is the riskiest thing this plan asks NEXUS to do. Model files are downloaded from public hubs, they are large, their parsers are complicated, and the tools around them have a long record of flaws. This page turns that record into rules.

Nothing on this page is a compliance claim. Following these rules does not make a system compliant with any standard; that takes a formal assessment.

---

## 1. What is being protected

| Asset | Why it matters |
|---|---|
| The user's machine and files | A model file or a backend must never be a way to run code or to read or write outside its lane. |
| The user's models | Large, slow to replace, sometimes private. Must not be corrupted, silently swapped or leaked. |
| The user's content | Prompts, documents, images, recordings of their voice. Stays local unless they send it somewhere. |
| The meaning of a tag | If a badge says "verified" or "signed", that has to be true. |
| Other people | Generated voices and images can impersonate or harm people who never used the software. |

## 2. Where trust changes hands

```mermaid
flowchart LR
  subgraph Outside
    H[Hubs and web sites]
    F[Model files and folders]
    C[API clients]
  end
  subgraph NEXUS
    I[Inspector and tagger]
    S[Component store]
    R[Runtime and proxy]
    U[Desktop app]
  end
  subgraph Isolated
    B[Helper backends]
    V[Converter sandbox]
  end
  H --> F
  F --> I
  I --> S
  S --> R
  R --> B
  S --> V
  C --> R
  U --> R
```

| Boundary | What crosses it | Treated as |
|---|---|---|
| Hub or web to disk | Downloaded files, model cards | Untrusted |
| File to inspector | Bytes, metadata, names, templates | Untrusted |
| Inspector to store | Tag Records, digests | Checked data |
| Store to backend | Model bytes handed to a foreign engine | Untrusted for the engine, so the engine is isolated |
| Store to converter | Unsafe formats | Untrusted, handled only inside a sandbox |
| Client to runtime | Requests, uploads | Untrusted |
| Backend to runtime | Generated text, images, audio | Untrusted until validated |
| Runtime to desktop | Display strings | Encoded for display |

**What an attacker controls:** every byte of a model file, its name, its metadata, its chat template, its model card, its external references, an archive's member names, the content of a download, requests to an exposed API, and files given to a media endpoint.

---

## 3. Threats by category

| Category | Example in this plan | Main rules |
|---|---|---|
| Spoofing | A file claims to be a known model or carries a forged signature; a look-alike download site; a file valid as two formats; a replaced backend binary; a local process posing as a backend | `UNX-SR-02`, `UNX-SR-06`, `UNX-SR-07`, `UNX-SR-09`, `UNX-SR-12`, `UNX-SR-16` |
| Tampering | A model is altered after download; a linked file is swapped; an old tool drops the extension; an older signed generation is put back (rollback); the extension is removed on purpose (downgrade); a path or archive name in a file points outside its folder; a dependency is replaced | `UNX-SR-04`, `UNX-SR-06`, `UNX-SR-14`, `UNX-SR-15` |
| Repudiation | Nobody can say who added a component or which backend produced an output | `UNX-SR-17`, growth ledger |
| Information disclosure | Local paths in metadata; memory disclosed by a parser bug; a hub lookup revealing what the user owns | `UNX-SR-03`, `UNX-SR-11`, `UNX-SR-12` |
| Denial of service | Header bombs, archive bombs, runaway generation jobs | `UNX-SR-03`, job limits |
| Elevation of privilege | Code execution through unpickling, templates, custom operators, extensions or a parser overflow; a web page driving the local API through the user's browser; model-card text read as instructions by an agent | `UNX-SR-01`, `UNX-SR-05`, `UNX-SR-07`, `UNX-SR-08`, `UNX-SR-11` |
| Poisoning and leakage through production | A poisoned dataset, adapter or merge ingredient plants a trigger that a fixed evaluation does not reveal, and a merge carries it into the result **[K]**; a model fine-tuned on a small private set reproduces personal data from it **[K]**; a trainer checkpoint carries pickle **[L]** (Transformers `trainer.py`, https://raw.githubusercontent.com/huggingface/transformers/main/src/transformers/trainer.py, read 2026-11-24); a training web UI is reachable from the network | `UNX-SR-20` to `UNX-SR-25` |

---

## 4. What real advisories teach

Every id in this section was returned by a live query to the OSV database on 2026-11-23, and every severity vector is copied from that record. Exploit-prediction scores (EPSS) come from the FIRST interface: the first set on 2026-11-23, the rest added on 2026-11-24 from the scores published for 2026-11-23. Ids recalled from memory that the database did not return were left out.

**Known Exploited Vulnerabilities check [L]:** the CISA catalogue of 2026-11-23 (version 2026.11.23, 1792 entries) lists none of the ids below, and no entry names Ollama, ComfyUI, Gradio, Open WebUI, Hugging Face, PyTorch, ONNX, Keras, llama.cpp, vLLM, AnythingLLM or LM Studio. Neighbouring AI tooling is in the catalogue (workflow builders, a model gateway, an experiment tracker, a cluster framework), which shows that this class of software is being attacked in practice.

### 4.1 Model stores and management APIs

| Id | Product | What went wrong | Severity vector | EPSS | Rule |
|---|---|---|---|---|---|
| CVE-2024-37032 | Ollama before 0.1.34 | The digest format was not validated when building a model path | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 0.896 (99.8th percentile) | `UNX-SR-04` |
| CVE-2026-7020 | Ollama up to 0.20.2 | Path traversal in digest-to-path during model transfer | `CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:P` | 0.009 | `UNX-SR-04` |
| CVE-2024-45436 | Ollama before 0.1.47 | ZIP members extracted outside the parent folder | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | 0.026 | `UNX-SR-04` |
| CVE-2025-63389 | Ollama up to 0.12.3 | Management endpoints without authentication | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 0.008 | `UNX-SR-08` |
| CVE-2026-115917 | vLLM before 0.32.0 | Permissive default cross-origin rules | `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:N/A:N` | 0.003 (23rd percentile) **[L]** 2026-11-24 | `UNX-SR-08` |

The same mistake, a digest used as a path, was reported in the same product in 2024 and again in 2026. A rule that is only applied once does not hold.

### 4.2 Parsers for "safe" formats

| Id | Product | What went wrong | Severity vector | EPSS | Rule |
|---|---|---|---|---|---|
| CVE-2026-7482 | Ollama before 0.17.1 | Heap out-of-bounds read while parsing GGUF tensors, disclosing process memory to remote callers | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:H/SC:N/SI:N/SA:N/AU:Y/R:A/V:D/RE:L/U:Red` | 0.071 | `UNX-SR-03` |
| CVE-2025-49847 | llama.cpp before b5662 | Buffer overflow from a malicious GGUF | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` | 0.006 | `UNX-SR-03` |
| CVE-2025-62608 | MLX | Heap overflow in its loader | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:L/SC:N/SI:N/SA:N/E:P` | 0.006 | `UNX-SR-03` |
| CVE-2025-62609 | MLX before 0.29.4 | Wild pointer dereference in its GGUF loader | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N/E:P` | 0.004 (35th percentile) **[L]** 2026-11-24 | `UNX-SR-03` |
| CVE-2022-25882 | onnx before 1.13.0 | External-data field pointing outside the model folder | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:P` | 0.017 | `UNX-SR-04` |
| CVE-2024-27318 | onnx up to 1.15.0 | The same again, bypassing the earlier fix | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 0.012 | `UNX-SR-04` |
| CVE-2026-49114 | onnx before 1.21.0 | Following symbolic links and path traversal leading to arbitrary file write | `CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:N/VI:H/VA:H/SC:N/SI:N/SA:N` | 0.002 (5th percentile) **[L]** 2026-11-24 | `UNX-SR-04` |
| CVE-2026-115922 | onnx before 1.22.0 | Denial of service through unchecked expansion of packed tensors | `CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | 0.001 (3rd percentile) **[L]** 2026-11-24 | `UNX-SR-03` |
| CVE-2026-63632 | onnx before 1.22.0 | Heap over-read in a version converter | `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L` | 0.002 (6th percentile) **[L]** 2026-11-24 | `UNX-SR-03` |

A data-only format is only as safe as its parser. GGUF, ONNX and `.npy` cannot carry code by design, and their parsers still had memory-safety and path flaws that an attacker could use; none of these ids is in the known-exploited catalogue **[L]**. Row: "| CVE-2025-62608 | MLX before 0.29.4 | Out-of-bounds heap read of 13 bytes in its NumPy `.npy` loader | (vector unchanged) | 0.006 | `UNX-SR-03` |"

### 4.3 Code-carrying formats and their guards

| Id | Product | What went wrong | Severity vector | EPSS | Rule |
|---|---|---|---|---|---|
| CVE-2025-32434 | PyTorch up to 2.5.1 | Loading with the weights-only safeguard still led to remote code execution | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | 0.024 | `UNX-SR-01` |
| CVE-2026-24747 | PyTorch before 2.10.0 | Remote code execution through untrusted checkpoint files | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` | 0.008 | `UNX-SR-01` |
| CVE-2026-4538 | PyTorch | Deserialisation flaw when loading exported programs | `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:P` | 0.003 (21st percentile) **[L]** 2026-11-24 | `UNX-SR-01` |
| CVE-2024-3660 | Keras before 2.13 | Arbitrary code injection through model files | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 0.017 | `UNX-SR-01` |
| CVE-2025-1550 | Keras | Code execution through a crafted model configuration | `CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H` | 0.026 | `UNX-SR-01` |
| CVE-2026-12481 | Keras | Deserialisation of untrusted data | `CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` | 0.007 (55th percentile) **[L]** 2026-11-24 | `UNX-SR-01` |
| PYSEC-2026-3634 (CVE-2026-12484) | Keras (the record's ranges say fixed in 3.12.3 and 3.15.0, while its text names 3.15.0 as affected; treat 3.15.0 as affected until this is resolved) | A wrapper layer can load unsafe pickle data | `CVSS:3.0/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` | 0.003 (24th percentile), scored under the CVE alias **[L]** 2026-11-24 | `UNX-SR-01` |
| CVE-2026-9335 | Keras | External links in HDF5 files not handled | `CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N` | 0.008 (56th percentile) **[L]** 2026-11-24 | `UNX-SR-04` |
| CVE-2026-12570 | Keras | Denial of service through HDF5 shape bombs | `CVSS:3.0/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H` | 0.002 (9th percentile) **[L]** 2026-11-24 | `UNX-SR-03` |
| CVE-2026-12482 | Keras | Path traversal through symbolic-link names in archives | `CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N` | 0.003 (27th percentile) **[L]** 2026-11-24 | `UNX-SR-04` |
| CVE-2023-6730, CVE-2023-7018 | Transformers | Deserialisation of untrusted data | `CVSS:3.0/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H` and `CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H` | 0.009 (61st percentile) and 0.007 (55th percentile) **[L]** 2026-11-24 | `UNX-SR-01` |
| CVE-2024-11392, CVE-2024-11393, CVE-2024-11394 | Transformers | Code execution through deserialisation in three model loaders | `CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H` for the first, `CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` for the other two | 0.077 (95th percentile), 0.033 (89th) and 0.027 (86th), in the order of the ids **[L]** 2026-11-24 | `UNX-SR-01` |
| CVE-2026-80047 | Transformers | Remote code written to disk before the consent check | `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 0.001 | `UNX-SR-01` |
| CVE-2026-9856 | Transformers | Path traversal through chat-template names when saving | `CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:L` | 0.005 | `UNX-SR-04`, `UNX-SR-05` |
| CVE-2026-44513, CVE-2026-44827 | Diffusers before 0.38.0 | Bypasses of the custom-code safeguard | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` (both) | 0.011 and 0.007 | `UNX-SR-01` |
| CVE-2026-45804 | Diffusers | Time-of-check bypass of the same safeguard | `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H` | 0.004 | `UNX-SR-01` |
| CVE-2025-1716, CVE-2025-1889, CVE-2025-1944, CVE-2025-1945 | picklescan | Four ways past the scanner: an unlisted call, non-standard file extensions, and two ZIP tricks | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N` for the first two; `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:L/SC:N/SI:L/SA:L` for the last two | 0.017 (78th percentile), 0.004 (34th), 0.003 (27th) and 0.006 (47th), in the order of the ids **[L]** 2026-11-24 | `UNX-SR-01`, `UNX-SR-02` |
| CVE-2026-56315 | picklescan before 1.0.4 | Code execution through standard-library modules the scanner did not block | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | 0.011 (68th percentile) **[L]** 2026-11-24 | `UNX-SR-01` |

The safeguards themselves keep failing: the restricted loader, safe mode, the custom-code switch, the scanner. The OSV database holds 92 advisories for the scanner alone **[L]**. The conclusion for NEXUS is not "use a better scanner". It is "do not load these formats where it matters".

### 4.4 Templates, helper processes and extensions

| Id | Product | What went wrong | Severity vector | EPSS | Rule |
|---|---|---|---|---|---|
| CVE-2024-34359 | llama-cpp-python | Template injection through a chat template stored in model metadata, leading to code execution | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H` | 0.260 | `UNX-SR-05` |
| CVE-2024-42479 | llama.cpp before b3561 | Write-what-where in its remote procedure server | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` | 0.026 (86th percentile) **[L]** 2026-11-24 | `UNX-SR-07` |
| CVE-2026-115912 | vLLM before 0.32.0 | A forged shared-memory handle reaches an unpickling call in a worker | `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H` | 0.005 (47th percentile) **[L]** 2026-11-24 | `UNX-SR-07` |
| CVE-2026-115915 | vLLM before 0.32.0 | An untrusted image format handed to an external renderer gives denial of service or code execution | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` | 0.007 (52nd percentile) **[L]** 2026-11-24 | `UNX-SR-13` |
| CVE-2026-115913 | vLLM before 0.32.0 | One maximum-length audio input exhausts memory | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` | 0.003 (27th percentile) **[L]** 2026-11-24 | `UNX-SR-03` |
| CVE-2024-21574 | ComfyUI extension manager | An unvalidated package field on a custom-node install endpoint leads to code execution | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H` | 0.011 | `UNX-SR-01`, `UNX-SR-08` |
| CVE-2024-21575 | A ComfyUI node pack | Path traversal through an uploaded file name | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:H/SA:N` | 0.010 (64th percentile) **[L]** 2026-11-24 | `UNX-SR-04` |
| CVE-2025-52566 | llama.cpp before b5721 | Signed versus unsigned heap overflow in the tokenizer, reached through crafted text input at inference time, not through the model file | `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H` | 0.004 (33rd percentile) **[L]** 2026-11-24 | `UNX-SR-03`, `UNX-SR-07` |

Also recorded for Ollama **[L]** (OSV and FIRST EPSS, 2026-11-24): CVE-2024-39719 (through 0.3.14, file-existence disclosure through the create route, EPSS 0.042); CVE-2024-39720 (before 0.1.46, a crash from a malformed GGUF, 0.024); CVE-2024-39721 (before 0.1.34, a user-supplied path naming a blocking device hangs the server, 0.027; rule `UNX-SR-04`); CVE-2024-39722 (before 0.1.46, which files exist exposed through the push route, 0.040); CVE-2025-51471 (0.6.7, an authentication token sent to a host named in the registry's reply, 0.191, 97th percentile; rule `UNX-SR-12`: credentials go only to the host the user chose); CVE-2025-0312 (up to 0.3.14, null dereference from a crafted GGUF, 0.006). A file-overwrite flaw in an onnx model-download helper is CVE-2024-5187 (`CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`, EPSS 0.012, 68th percentile).

### 4.5 Model production tools

OSV queries by PyPI package name, 2026-11-24 **[L]**. EPSS and the known-exploited catalogue were not queried for these ids.

| Id | Product | What went wrong | Severity vector | EPSS | Rule |
|---|---|---|---|---|---|
| GHSA-527m-2xhr-j27g, PYSEC-2026-1573 (CVE-2025-61784) | LLaMA-Factory before 0.9.4 | Server-side request forgery and local file inclusion in the Chat API | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:L` | not queried | `UNX-SR-08`, `UNX-SR-24` |
| GHSA-f2f7-gj54-6vpv, PYSEC-2026-1574 (CVE-2025-46567) | LLaMA-Factory before 0.9.3 | Code execution through unsafe deserialisation in a conversion script | `CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:H/I:L/A:L` | not queried | `UNX-SR-20` |
| GHSA-hj3w-wrh4-44vp, PYSEC-2026-1575 (CVE-2024-52803) | LLaMA-Factory before 0.9.1 | Remote operating-system command injection | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | not queried | `UNX-SR-24` |
| GHSA-xj56-p8mm-qmxj, PYSEC-2026-1576 (CVE-2025-53002) | LLaMA-Factory; the record gives last affected 0.9.3 and no fixed version | Code injection through improper `vhead_file` safeguards | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:H` | not queried | `UNX-SR-20` |
| GHSA-379c-qx7v-6h59, PYSEC-2026-3716 (CVE-2026-66007) | Hugging Face Datasets up to 5.0.0, fixed in 5.0.1 | Path traversal through `file_name` metadata in folder-based builders | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N` | not queried | `UNX-SR-21` |

The newest PyPI releases that day were LLaMA-Factory 0.9.5 and Datasets 5.2.0 **[L]**. Whether 0.9.5 fixes GHSA-xj56-p8mm-qmxj is not confirmed by the record. OSV returned no advisory for the names unsloth, axolotl, trl, peft, torchtune, mlx-lm, mergekit, llmcompressor, gptqmodel, autoawq, optimum, olive-ai, coremltools, exllamav3, gguf, diffusers, simpletuner, piper-tts and musubi-tuner **[L]**. Tools not published on PyPI (llama.cpp, ComfyUI, kohya sd-scripts, OneTrainer, AI Toolkit, Applio, RVC WebUI) were not queried. Transitive dependencies (PyTorch, Transformers, Gradio and others) were not queried here, and no record is not evidence of safety. The current Datasets code refuses dataset loading scripts and `trust_remote_code` **[L]** (`load.py`, 2026-11-24); the release in which that started was not confirmed.

---

## 5. The rules

Every task on page 09 must satisfy the rules that apply to it. A rule can only be relaxed by an explicit owner decision recorded in the security log.

| Id | Rule | Weaknesses addressed |
|---|---|---|
| `UNX-SR-01` | **No code from model files.** Nothing in a model file, repository or model card is ever executed, imported or unpickled in the runtime, proxy, desktop or tagger. Formats that require it are refused (`UNX-SR-02` decides which those are). No extension mechanism that loads third-party code into the trusted processes. | CWE-502, CWE-94, CWE-829 |
| `UNX-SR-02` | **Bytes decide.** A file is identified by its content. Extension mismatches and files valid as two formats are findings, not conveniences. Every format has a safety class, and the class sets the highest support tier (page 02). | CWE-436, CWE-434 |
| `UNX-SR-03` | **Bounded parsing.** Sizes, counts, depths and times are capped before reading. Arithmetic on offsets and sizes is checked. Nothing is allocated from an unvalidated length. Pattern matching is linear-time. Parsers are written in a memory-safe language where NEXUS writes them, and fuzzed. | CWE-125, CWE-787, CWE-190, CWE-400, CWE-770, CWE-409, CWE-1333 |
| `UNX-SR-04` | **Nothing from a file becomes a path unchecked.** Digests are validated as digests before use. External references stay inside the model folder. Links are followed only inside the approved root. Archives are never extracted. Output paths are never built from model-supplied names. | CWE-22, CWE-59, CWE-73 |
| `UNX-SR-05` | **Templates are untrusted programs.** A chat template from a model is rendered only by a sandboxed engine with no file, network, import or attribute-escape facilities, with size and step limits. Templates are never rendered during tagging. | CWE-1336, CWE-94 |
| `UNX-SR-06` | **Verify before use.** Directory and blob digests are checked before any offset is trusted or any byte is handed on. A present signature is verified before load, and it counts only if it verifies under a public key in the user's local trust list; a key carried in the file is never a trust anchor. The interface never shows a bare "signed": it shows "signed by <name in the trust list>", "signed by an unknown key <fingerprint>" (treated as unsigned by policy), or "signature invalid" (load refused). A revoked or expired key is shown as such and treated as unknown. Adding a key to the trust list is a deliberate user action and a logged security event (`UNX-SR-17`) **[P]**. An upstream OpenSSF model signature found in a model folder **[L]** (page 02, section 3.9) is verified and kept as provenance evidence for the source files; it does not make NEXUS trust the signer unless the signer's key or identity is in the trust list. Any mismatch stops the operation. Integrity state is always shown. | CWE-345, CWE-347, CWE-354 |
| `UNX-SR-07` | **Foreign engines are isolated.** Separate process, least privilege, no network by default, read-only model access, resource limits, no listening port, binary checked against a pinned digest before start. No object deserialisation between runtime and backend. | CWE-250, CWE-502, CWE-668 |
| `UNX-SR-08` | **The local API is closed by default.** Loopback only unless the user changes it. Every request is refused unless its Host header is on an allow-list (by default `127.0.0.1`, `[::1]` and `localhost` with the configured port), which blocks DNS rebinding. A request that carries an Origin header is refused unless the origin is on an allow-list, for every route, not only management ones. No wildcard origins. Management actions (import, delete, compose, convert, install) need a token even on loopback; the desktop app reads a per-install secret from a file only the user can read. Beyond loopback every route needs authorisation and TLS, and exposure beyond loopback is off by default. The token is required on management routes from the first phase in which they exist (`UNX-API-06` moves to P2). **[P]** | CWE-306, CWE-284, CWE-942, CWE-352 |
| `UNX-SR-09` | **Structure outranks claims.** Declared metadata never overrides structural evidence. Every tag shows its trust level. Only a conformance run produces "verified". | CWE-345 |
| `UNX-SR-10` | **Model-supplied text is data.** Names, descriptions, cards and metadata are length-limited, stripped of control and direction-changing characters, encoded for the display context, and never placed where an AI agent would read them as instructions. | CWE-79, CWE-116, CWE-451, CWE-1427 |
| `UNX-SR-11` | **No local details leak.** Tag Records, composites, exports and logs contain no absolute paths, user names or host names. Trainer metadata is not shown or logged raw. | CWE-200, CWE-532 |
| `UNX-SR-12` | **Network only on request.** No background lookups. Allow-listed hosts. TLS verification always on. Downloads are verified against a digest before use, and the record states where that digest came from **[P]**: `publisher-signed` (a signed composite or signed manifest), `user-supplied` (pasted or from a file the user already trusts), or `same-origin` (reported by the host that served the bytes; this proves an intact transfer and nothing else, and is shown as such). A partial download is kept outside the store, is never opened by a parser or backend, and enters the store only after the whole-file digest matches. Piece-by-piece verification applies only when a trusted chunk-tree root is known beforehand, for example from a signed composite. No telemetry by default. | CWE-918, CWE-494, CWE-295 |
| `UNX-SR-13` | **Inputs to and outputs from media pipelines are validated.** Uploaded images, audio and video are decoded only by bounded decoders for an allow-list of formats; no hand-off to external renderers. Outputs are checked for type and size and carry a generation record. Safeguards apply before output is returned. | CWE-20, CWE-434, CWE-400 |
| `UNX-SR-14` | **Writers are atomic and never harm sources.** Temporary file, flush, atomic rename for whole-file writes; the commit protocol of page 05 for appends; input and output may not be the same file. | CWE-367, CWE-362 |
| `UNX-SR-15` | **Dependencies are few, pinned and watched.** Exact versions and lockfiles with hashes. A bill of materials per backend. Advisory scans in continuous integration and on a schedule. A known-exploited match is treated as critical. | CWE-1104, CWE-1395 |
| `UNX-SR-16` | **Keys stay out of files.** No signing key, token or secret in a model file, the repository, a log or a Tag Record. Signing keys live in the operating system's key store or in hardware. Rotation and revocation are designed before the first signature is issued. | CWE-798, CWE-321, CWE-522 |
| `UNX-SR-17` | **Security events are recorded.** Refusals, integrity and signature failures, policy blocks, backend crashes and exposure changes are logged with time and cause, without sensitive content and with log input sanitised. | CWE-778, CWE-117 |
| `UNX-SR-18` | **No parser or route without hostile tests.** Each new parser ships with a fuzz target and a corpus of malformed files. Each new route ships with negative tests. | CWE-20 |
| `UNX-SR-19` | **Files can change under the reader.** Metadata is copied into owned memory with a size cap before parsing, never parsed from a memory mapping. Only weight payloads are mapped, read-only, from files other processes cannot write where the platform allows. Verification and use go through one open handle, never a path checked and then reopened. A fault on a truncated mapping ends a helper backend, not the runtime. | CWE-367, CWE-362 |
| `UNX-SR-20` | **Production inputs follow the same classes.** Base models, adapters, merge ingredients and calibration sets enter a production job only as S0 data; S2 input is first converted in the sandbox of section 6. Trainer checkpoints (optimizer, scheduler and RNG state written by `torch.save`, legacy `adapter_model.bin`, Lightning `.ckpt`, RVC `.pth`) are pickle **[L]** and stay S2. A job resumes only from state it saved in safetensors form, or it restarts; a pickle checkpoint is never opened in a trusted process and is never handed to a production backend. A tool must not load one by itself either: resume and auto-resume options in a tool configuration (for example a Trainer `resume_from_checkpoint`, an Axolotl `auto_resume_from_checkpoints`, a Lightning `ckpt_path`) are refused keys unless they name safetensors state this install wrote; a restarted job runs in a new, empty job folder, so a tool cannot pick up pickle files an earlier run wrote; and pickle state a tool writes during a run stays S2 in the job folder and is never offered as a resume point **[K]**. The owner decided on 2026-11-24 that there is no exception for this install's own pickle checkpoints (`UNX-D18`, in line with `UNX-D5`): a pickle checkpoint, foreign or own, is refused or converted in the sandbox of section 6. `trust_remote_code` is always off, and no tool option that runs code from a model or dataset repository is enabled. Recipes and tool configurations are untrusted input, whether imported or sent through `UNX-API-16`: NEXUS writes the tool's configuration itself from a schema with an allow-list of keys (`UNX-DOC-11`), and refuses keys that load code or name paths outside the job folder (plugins, custom modules or scripts, template files, DeepSpeed or other configuration paths, any `trust_remote_code` or `allow_*_code` option). YAML is read with a safe loader. **[P]** | CWE-502, CWE-94, CWE-829, CWE-20, CWE-367 |
| `UNX-SR-21` | **Datasets are data.** Only data formats enter a job: JSONL, CSV, Parquet, Arrow, plain text, and images, audio and video through the bounded decoders of `UNX-SR-13`. Dataset loading scripts are never run. Every path named inside a dataset (media columns, `file_name`, caption sidecars) is checked under `UNX-SR-04`, and the Datasets library is used at 5.0.1 or later because of GHSA-379c-qx7v-6h59 **[L]**. Decompression and tokenisation are bounded. Dataset archives (zip, tar, WebDataset shards) are not extracted in any trusted process; if they are supported, they are read member by member in the production backend with every member name checked under `UNX-SR-04`, links refused, and limits on member count, total size and expansion ratio (`UNX-SR-03`). **[P]** | CWE-22, CWE-502, CWE-409, CWE-20 |
| `UNX-SR-22` | **Licence and consent travel with the output.** Every input's licence is recorded; the output carries the union of every input's restriction flags; inputs whose licences conflict, or a licence NEXUS cannot classify, are shown as a conflict and block export until the user records a decision. Every speech-synthesis and voice-conversion job requires a consent record (section 8), or a recorded statement that the data is a licensed public set with its licence named. Image and video jobs ask the user whether identifiable people are in the data and require consent if yes. Consent records stay local; only their ids enter a production record or an export. **[P]** | CWE-359 for personal data in training sets; licence inheritance is a governance rule with no CWE |
| `UNX-SR-23` | **Produced models are new and unverified.** An output gets its own digest, provenance `local-production`, no task or capability tag above the lowest trust of any input (base, adapter, merge ingredient, dataset) and none above `declared` before a conformance run, so nothing is `verified` before one (trust is per tag, page 03, section 3); an input from an unknown or untrusted source is named on the component; no inherited signature, and a production record (recipe, tool and version, base and dataset digests, licences, consent ids, evaluation report). Partial outputs never enter the store (`UNX-SR-14`). Third-party adapters are untrusted components even in safetensors. **[P]** | CWE-345, CWE-1357 |
| `UNX-SR-24` | **Production jobs are isolated and bounded.** Every production tool runs as a production backend under `UNX-SR-07`: no network during the job (models and datasets are fetched beforehand on request under `UNX-SR-12`), read-only inputs, writes only to its job folder, caps on disk, memory, GPU memory, wall time and device temperature; where the platform cannot enforce a cap on GPU memory or temperature, the supervisor samples the value and stops the job when it is crossed, and every stop is logged with its cause (`UNX-SR-17`). Telemetry and experiment trackers are switched off (for example `AXOLOTL_DO_NOT_TRACK=1`, `DO_NOT_TRACK=1` **[L]**, and `report_to` set to none), and the no-network rule enforces this whatever the tool does. A tool's own web UI, API server or public-link feature is never started; a tool that cannot run headless is not offered (`UNX-SR-07`: no listening port). The backend gets no access to credential stores, Hub tokens or the user's home folder beyond its job folder and read-only inputs. A tool the user installed is offered only after its version is checked against the reviewed pin and its lockfile hashes (`UNX-SEC-19`); otherwise it is shown as unreviewed and not run. A production job starts only from an explicit user action in the desktop, or from a management-token call that the user confirms; no model output, agent, workflow step or schedule can start, resume or extend one (track2 N10). Installers that pipe a remote script into a shell are never used; tools are installed at pinned versions with hashes (`UNX-SR-15`). **[P]** | CWE-250, CWE-400, CWE-770, CWE-494, CWE-668 |
| `UNX-SR-25` | **Training data and producer metadata stay private.** Datasets, checkpoints, sample generations and training logs stay local and outside exports. Producer metadata that names folders, captions, prompts, people or machines (`ss_dataset_dirs`, `ss_datasets`, `ss_tag_frequency`, `ss_training_comment`, `quantize.imatrix.file`, the ComfyUI `prompt` and workflow keys, the RVC `author` field, the mergekit card and `mergekit_config.yml` model paths, dataset and output paths in training configurations, GGUF `general.source.*` values that are local paths) **[L]** is stripped or hashed before packing or export. The card of a produced model says that it may reproduce training data. Dataset intake warns when personal data is likely (names, e-mail addresses, faces, voices); a model trained on data marked private is tagged `sensitive:trained-on-private-data`, and exporting it needs an explicit, logged confirmation. Revoking consent quarantines local outputs; copies already exported cannot be recalled, and the consent step says so. **[P]** | CWE-200, CWE-532, CWE-359 |

The CWE numbers in rows `UNX-SR-01` to `UNX-SR-19` were checked against the names in CWE version 5.0 **[L]** (cwe.mitre.org, 2026-11-24). The numbers in rows `UNX-SR-20` to `UNX-SR-25` are **[K]** and were not re-checked against the list.

---

## 6. Policy for code-carrying formats

Owner decision `UNX-D5`, decided on 2026-11-24 as recommended:

1. **Recognise** pickle-based and other S2 files by signature and list them, so the user understands what they have.
2. **Refuse** to open them in any trusted process. The message names the format and the reason in plain words.
3. **Offer conversion** to safetensors in a sandbox: a separate short-lived process with no network, no access to the user's files beyond the one input and one output, strict memory and time limits, and a restricted tensor extractor in place of a general unpickler. The sandbox is assumed to be breakable; its job is to make a break worthless.
4. **Treat the result as new.** The converted file gets its own digest, lineage `converted` from the source digest, provenance `local-conversion`, and no inherited trust.
5. **Never rely on a scanner** as the control. Section 4.3 shows why.
6. Prefer pointing the user to an already-published safetensors version of the same model when one exists.

Repositories that require custom code (`auto_map`, `trust_remote_code`) are tagged from their declared metadata and structure, and are never executed.

---

## 7. Cryptography

| Use | Choice **[P]** | Note |
|---|---|---|
| Content digests, hash trees, root | SHA-256 | Already used throughout the repository **[R]** |
| Signatures | ECDSA P-256 with SHA-256 by default, algorithm identifier stored with each signature | Owner decision `UNX-D4` (2026-11-24) kept ECDSA P-256 as the default; Ed25519 is not used without a later explicit yes. FIPS 186-5 approves both ECDSA and EdDSA **[L]** (NIST, 2026-11-24); Ed25519 is simply not on the project's own list today, and whether a given validated module offers it has to be checked for the chosen library (`UNX-SEC-04`). A post-quantum signature (ML-DSA, FIPS 204 **[L]**) can be added through the identifier. |
| Future encryption of blobs | AES-256-GCM per chunk, not per blob: each fixed-size chunk is its own authenticated message with a unique nonce derived from a per-blob random value and the chunk index, and the chunk index, a final-chunk flag and the blob digest as associated data, so chunks cannot be reordered, dropped or moved between blobs. One GCM message is limited to 2^39 - 256 bits, about 64 GiB **[L]** (NIST SP 800-38D, 2026-11-24), below the blob sizes this plan targets. Keys outside the file. | Not in the first phases (page 05, section 6.7) |
| Session secrets between runtime and backends | Operating-system random source | Never a general-purpose random function |
| Downloads | TLS 1.2 or later, 1.3 preferred, certificate verification always on | |
| Prohibited | MD5 and SHA-1 for any integrity purpose, home-made constructions, hard-coded keys or nonces | Matches the project standards |
| External signature interop | OpenSSF model signatures are verified when checkable and kept as provenance evidence, never as trust anchors; the composite signature stays ECDSA P-256 over the JCS directory root and generation (section 6.6), not the OMS/DSSE manifest form; an export may carry an extra OMS bundle additively | Recorded for `UNX-SEC-16` on 2026-11-26; the full comparison (OMS, DDUF, Kitfile/ModelKit and OCI artifacts against Option A) is page 05, section 6.9. A keyless Sigstore identity is an OIDC fact about a publisher, not a local trust anchor: it enters the picture only when the user adds it to the trust list (`UNX-SR-06`) |

Where a deployment requires validated cryptography, the library that verifies signatures must be a validated module. This plan does not choose a library; that is task `UNX-SEC-04`, and it includes an advisory check of the candidate.

---

## 8. People, content and licences

| Topic | Rule **[P]** |
|---|---|
| Labelling and consent law | The legal read of `UNX-SEC-15` (2026-11-26) is recorded in section 8.1 below: it fixes the engineering gates that follow from EU, China, India and United States law and informs `UNX-D10`. NEXUS reports the rules; it does not give legal advice. |
| Voice cloning | Off by default. Enabling it requires a consent step that records whose voice it is and that they agreed. Cloned output carries a provenance mark. Components with this ability are tagged `sensitive:voice-cloning`. |
| Likeness and biometrics | Speaker embeddings and face-identity models are tagged `sensitive:`. Reference clips and images are user content and stay local. |
| Provenance of generated media | Every output carries a generation record (model digests, pipeline, settings, time). An open content-credentials standard is a candidate for the visible form **[K]**; choosing one is task `UNX-SEC-08`. |
| Content safeguards | The existing safeguards registry is extended to image, voice and video. Rules that must never be switchable belong in its locked core **[R]**. Owner decision `UNX-D10` (2026-11-24): safe defaults on and consent for voice cloning; which rules are locked for generated media is chosen before `UNX-P4`, informed by the legal read of `UNX-SEC-15`. **Locked set chosen by the owner on 2026-11-28:** only the child-safety block. Every other media rule is a safe default the user can switch off, with a fixed warning naming the legal or security cost (EU AI Act Article 50 marking, non-consensual intimate imagery, consent law, hostile files). |
| Model licences | Licences are shown before download and on every model. A composite shows every licence and the most restrictive flags. NEXUS reports; it does not give legal advice. |
| Hub lookups | Tell the hub which model the user has. Only on request (`UNX-D7`). |
| Trainer metadata | Can contain the author's folder names and data-set labels. Used for detection, never displayed raw. |
| Telemetry | None by default. |
| Training on a person's voice or likeness | The voice-cloning consent step applies before every speech-synthesis or voice-conversion training job, and before image or video jobs the user marks as containing identifiable people (`UNX-SR-22`). The record names the person, the purpose and the date. Outputs are tagged `sensitive:voice-cloning` or `sensitive:face-identity` and carry the provenance mark. Revoking consent quarantines the outputs (`UNX-SEC-18`). |
| Licences of produced models | Inherited and never relaxed (`UNX-SR-22`): an adapter trained on a non-commercial base stays non-commercial, and a dataset licence counts like a model licence. |
| Modification records | The European Commission's question-and-answer page on general-purpose models says that someone who fine-tunes or modifies such a model may become the provider of a new model, with duties limited to the modification, and gives as an indicative criterion modification compute greater than one third of the original model's training compute **[L]** (https://digital-strategy.ec.europa.eu/en/faqs/general-purpose-ai-models-ai-act-questions-answers, page last updated 9 September 2025, read 2026-11-24). On every export of a produced model (`UNX-D16`) NEXUS generates a record of what was modified and shows that criterion; it does not decide who is a provider and gives no legal advice (`UNX-SEC-21`). |

### 8.1 The legal read on labelling generated media and voice-cloning consent (`UNX-SEC-15`, 2026-11-26)

**Scope and standing.** This is a research read of the sources listed at the bottom, each fetched on 2026-11-26 and cited with the marker `**[L]**` like the rest of this page. It is not legal advice, it does not decide who is a provider or deployer under any regime, and every entry here has a shelf life: each item names the date of the state it describes. What it does is fix the engineering gates below, which the owner confirms (or overrules) at the `UNX-P4` gate alongside the `UNX-D10` locked-rule choice. The target markets this read covers are the European Union, the United States (federal plus the states with specific statutes), China and India - the regimes the fetched sources name as in force.

**European Union - the machine-readable marking duty is in force.** Article 50 of Regulation (EU) 2024/1689 has been applicable since 2 August 2026 `**[L]**`: providers of systems that generate synthetic audio, image, video or text must mark outputs in a machine-readable format detectable as artificially generated (50(2)), and deployers must disclose deepfakes clearly, at the latest at first exposure (50(4)); AI-generated text published to inform the public on matters of public interest must be disclosed unless it has had human review and someone holds editorial responsibility. Artistic, creative, satirical or fictional works keep the disclosure duty but may satisfy it in a way that does not hamper the display or enjoyment of the work `**[L]**`. The Commission and the AI Board have confirmed the Code of Practice on Transparency of AI-Generated Content as adequate for demonstrating compliance and published the final transparency guidelines in July 2026 `**[L]**`; the Code requires multilayered machine-readable marking, and the Commission's position is that no single current technique satisfies robust, reliable, interoperable and effective simultaneously - so layering is the compliant shape, not a nice-to-have. The marking duty for systems already on the market before 2 August 2026 has a grace period to 2 December 2026 (Digital Omnibus, Regulation (EU) 2026/1744), watermark-detection interoperability lands 2 February 2027, content generated before 2 August 2026 is not marked retroactively, and breaches can draw fines up to 15,000,000 EUR or 3% of worldwide turnover (Article 99) `**[L]**`. The Commission takes a broad territorial view: posting deepfake content on the globally accessible internet may trigger the deployer duty without any EU-targeting requirement `**[L]**`.

**China - dual labels since 1 September 2025, enforcement running.** The Measures for Labeling AI-Generated Synthetic Content (CAC with MIIT, the Ministry of Public Security and the National Radio and Television Administration, backed by the mandatory standard GB 45438-2025) require *explicit* labels a person can see or hear - text watermarks, image and video corner marks, voice or rhythm patterns for audio and virtual scenes - and *implicit* labels in file metadata carrying the provider's name or code and a content number, so provenance survives copying and screenshots `**[L]**`. Platforms must verify and re-label distributed content and users must declare synthetic content when they publish it. Enforcement has run since November 2025, with apps ordered to correct or taken offline for missing labels and skipped security assessment; cases published 15 September 2026 ordered a generative AI mini program offline for having no explicit labels, no implicit metadata labels and no labels on exported content `**[L]**`.

**India - labelling plus no-removal for intermediaries since 20 February 2026.** The IT Rules amendments define "synthetically generated information" (AI-created or AI-altered audio, visual or audio-visual content that appears real; good-faith editing and accessibility uses excluded) and put the duty on intermediaries that enable the creation or spread of synthetic content: label clearly and, where technically feasible, embed persistent metadata or provenance markers; do not enable anyone to modify, hide or remove those markers. Significant social media intermediaries (over five million registered users in India) must additionally ask users to declare whether content is synthetic and verify the answer `**[L]**`.

**United States - voice-cloning consent is a state patchwork; two federal acts moved in 2026.** There is no federal voice right yet: the NO FAKES Act (S. 4591) was advanced unanimously by the Senate Judiciary Committee on 18 June 2026 and remains a bill `**[L]**`. Tennessee's ELVIS Act (in force 1 July 2024) is the template: voice joins name and likeness as a property right, covering both an actual recorded voice and a readily identifiable simulation, with civil remedies and criminal exposure, no public-figure carve-out, protection extending to estates, and liability reaching distributors and tooling whose primary purpose is producing a particular person's voice without authorisation `**[L]**`. California's Civil Code 3344 with AB 2602 (contract terms for digital replicas) and AB 1836 (deceased personalities), Washington SSB 5886 (11 June 2026), Arkansas Act 159 (25 February 2025), Pennsylvania Act 35 of 2025 (the crime of "digital forgery") and New York's statutory right of publicity (2025) are the state statutes the fetched sources name as specific to voice or digital likeness; seventeen-plus states have related bills `**[L]**`. Federal: the TAKE IT DOWN Act (signed 2026) obliges platforms to remove non-consensual intimate AI-generated content within 48 hours of a verified complaint, and the DEFIANCE Act passed the Senate in January 2026 giving victims a federal civil suit `**[L]**`. The cross-source consent rule: cloning your own voice is lawful; cloning another person requires explicit, written, use-specific consent kept on record - a verbal "yes" is below the bar every source sets; estates control deceased voices; platform terms (Spotify bans unauthorised clones) add contractual layers on top.

**The engineering gates this read fixes (owner confirms at the `UNX-P4` gate).**

1. *Layered marking is a ship gate.* Generated-media exports carry machine-readable provenance by default - the metadata layer must survive export - plus the explicit-label surface (visible or audible) as a deployer setting. This follows EU 50(2) as interpreted by the Code (multilayered), China's implicit-label metadata duty and India's persistent-marker duty. The standard choice stays with `UNX-SEC-08`: the sources converge on C2PA Content Credentials (signed provenance metadata; specification 2.4 in April 2026; a major video platform labels C2PA-carrying uploads automatically) as the candidate, and the `.nxm` modification record already names files by content digest - the two records stay separate (`UNX-SEC-08` decides the merge).
2. *No removal or stripping features.* India's rules make enabling the modification, hiding or removal of provenance markers its own violation, and China's platform verification duty reads the same direction: NEXUS never ships a "strip the mark" option for generated media, and importing media whose marks were stripped is reported, not penalised.
3. *Voice-cloning consent stays written, per person, per purpose, dated* (`UNX-SR-22`): the ELVIS Act and the California statutes make the written record the defence; verbal consent is refused by the consent step; deceased-voice requests are routed to estate-held rights and refused without them; the outputs stay tagged `sensitive:voice-cloning` with the provenance mark.
4. *Deployer disclosure is an export flag, default on for photoreal people content* (EU 50(4)): the deepfake-disclosure duty belongs to the deployer, so the desktop exposes it as a labelled flag with a documented default rather than deciding it silently.
5. *Assistive edits are not marked as generated* (EU 50(2) exception): standard editing that does not substantially change the input - the Commission's final guidelines add translations to the exempt set, while summaries and substantive rewrites stay marked - so the export pipeline distinguishes edit-assist outputs from generative ones and marks accordingly.

**Sources** (all read 2026-11-26): the Faegre Drinker summary of the final Commission guidelines and Code of Practice (faegredrinker.com, July 2026); the Article 50 explainers at presenc.ai, deepfakedetector.ai and regulatoryai.eu (August-September 2026, application dates and fines); latenteast.com on China's labeling Measures and the CAC enforcement cases (August 2026); artificialintelligenceregulations.com's China jurisdiction tracker (November 2026); raghavrhanda.com's cross-market labelling overview including the India IT Rules amendment (October 2026); metavert.io on C2PA 2.4 and platform implementation (October 2026); rinzara.com, boulevardai.app, voxbooster.com, spirelight.ai and cognitivefuture.ai on the ELVIS Act, the state statutes, the NO FAKES Act status and the consent rule (June-October 2026). Primary texts (EUR-Lex 2024/1689, the CAC measures, the state acts) are cited through these summaries; the owner's counsel reads the primary texts at the `UNX-P4` gate.

---

## 9. Dependencies and how the live check was done

**This change adds no dependency.** It adds documentation only.

**Existing dependency checked because the plan relies on memory mapping:** `memmap2` is pinned at 0.9.12 in `Cargo.lock` **[R]**. Advisory RUSTSEC-2026-0186 (unchecked pointer offset in the advise-range and flush-range calls) is fixed in 0.9.11 **[L]** (OSV, re-checked 2026-11-24), so the pinned version is not affected. The advisory does not cover the separate risk of a mapped file being changed by another process; that is rule `UNX-SR-19`.

**Candidates named in this plan** were looked up by package name in the OSV database on 2026-11-23. Counts are on page 06, section 6.1. "No record" for a package name is not evidence of safety, and every candidate needs a full review, a pinned version and a scanner run when it is actually proposed (task `UNX-SEC-06`).

**To repeat the check:**

```bash
# One advisory by id (replace the id).
curl -sS "https://api.osv.dev/v1/vulns/CVE-2024-37032"

# All advisories for one package in one ecosystem.
curl -sS -X POST "https://api.osv.dev/v1/query" \
  -H "Content-Type: application/json" \
  -d '{"package":{"name":"onnx","ecosystem":"PyPI"}}'

# Known Exploited Vulnerabilities catalogue.
curl -sS "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Exploit-prediction score for one id.
curl -sS "https://api.first.org/data/v1/epss?cve=CVE-2024-37032"

# Repository scanners, from the repository root.
cargo audit
npm audit
osv-scanner scan source --recursive .
gitleaks detect --redact
```

The requests above send only public package names and advisory ids. Nothing about the user or the project is sent.

---

## 10. Tests to require

| Phase | Required before the phase can close |
|---|---|
| `UNX-P1` | Fuzz targets for every parser; a corpus of malformed and hostile files; tests that no path escapes an approved root; tests that display strings are sanitised; static analysis and dependency scan clean |
| `UNX-P2` | Crash-injection tests for the append protocol; digest and signature negative tests; tests that an old reader and an old writer behave as page 05 says; sandbox escape review for the converter |
| `UNX-P3` | Isolation tests per backend (no network, no extra file access); authorisation tests for every management route; cross-origin tests; a dynamic scan of the new routes |
| `UNX-P4` to `UNX-P6` | Hostile media inputs for every decoder; resource-limit tests for jobs; safeguard and consent tests |
| `UNX-P9` | Hostile datasets (path traversal, loading scripts, pickle members, compression bombs); a foreign checkpoint refused; isolation and no-network tests per production tool; resource-limit and cancel tests; consent and licence-inheritance tests; metadata-hygiene tests on export |
| Every phase | Secret scan, advisory scan with the catalogue check, review of the security log entry |

---

## 11. Standards the design aims at

Aims, not attestations.

| Area | References |
|---|---|
| Secure development (NIST SP 800-218) | PW.1 design to meet security requirements; PW.4 reuse well-secured software; PW.5 secure coding; PW.7 review; PW.8 test; PS.2 release integrity; RV.1 identify vulnerabilities on an ongoing basis |
| Controls (NIST SP 800-53 Rev. 5, titles checked against catalogue release 5.2.0 **[L]** 2026-11-24) | SI-7 integrity; SI-10 input validation; SI-3 malicious code protection; SC-13 cryptographic protection; SC-12 key management; SC-39 process isolation; SC-7 boundary protection; AC-3 and AC-6 access enforcement and least privilege; CM-7 least functionality; CM-14 signed components; AU-2, AU-3 and AU-10 audit and non-repudiation; RA-5 vulnerability monitoring; SR-3, SR-4 and SR-11 supply chain controls, provenance and component authenticity; SA-11 developer testing |
| Application verification (OWASP ASVS 4.0.3 numbering) | V1 architecture; V5 validation and encoding, including V5.5 deserialisation prevention; V6 stored cryptography; V10 malicious code; V12 files and resources; V14 configuration and dependencies |
| API risks (OWASP API Security Top 10, 2023; titles checked **[L]** 2026-11-24) | API2 broken authentication; API4 unrestricted resource consumption; API5 broken function level authorisation; API8 security misconfiguration |
| Language-model application risks (OWASP Top 10 for LLM Applications) | Prompt injection and supply chain entries **[K]** |
| Cryptography | FIPS 140-3 for modules where required; NIST SP 800-57 for key management; FIPS 204 as the candidate post-quantum signature |
| Supply chain | SLSA provenance levels and a software bill of materials in SPDX or CycloneDX form for each backend **[K]** |

---

## 12. Sources

Live, 2026-11-23:

- OSV database: `https://api.osv.dev` (ids and severity vectors in section 4, package counts on page 06)
- CISA Known Exploited Vulnerabilities catalogue: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- FIRST EPSS interface: `https://api.first.org/data/v1/epss`
- Jan release notes for the trusted-hosts fix (page 06)

Repository, commit `9143454`: [`../../SECURITY-LOG.md`](../../SECURITY-LOG.md), [`../../track2/fourth-mode-safeguards-architecture.md`](../../track2/fourth-mode-safeguards-architecture.md), `Cargo.lock`, `crates/nexus-ollama/src/nexus_format.rs`.
