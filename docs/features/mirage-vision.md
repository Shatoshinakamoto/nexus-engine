# Mirage vision: native NEXUS engine and official Cactus engine side by side

Added 2026-12-08. Code: `crates/nexus-runtime/src/vision_mirage.rs`, `vision_mirage_cq.rs`,
`vision_mirage_official.rs`, CLI `nexus-mirage` ([command page](../commands/nexus-mirage.md)). Study of the techniques:
[`research/mirage-vision-techniques-study.md`](../research/mirage-vision-techniques-study.md).

## 1. Overview

[Mirage](https://huggingface.co/Cactus-Compute/mirage) is a 51 M parameter vision model from Cactus Compute (Apache-2.0)
that finds objects and reads text in one pass over a 512 x 512 picture. Its encoder uses Walsh-domain banded
feed-forward layers (HConvGLU) and its weights ship 2-bit quantised (Cactus Quants, "CQ").

NEXUS supports it two ways, chosen per call:

| Engine | What runs | Licence position |
|---|---|---|
| `native` (default) | NEXUS's own clean Rust implementation written from the published maths: encoder, detector, CTC text reader, CQ 2-bit codec. Loads the public `mirage.safetensors` from a folder or a `.nxm` composite. | NEXUS code. The weights stay Cactus Compute's, Apache-2.0, credited in every result. |
| `official` | Cactus's own Python package and engine (`pip install cactus-compute`), installed by the operator, called at arm's length. | Not shipped, copied or relicensed by NEXUS; every result carries Cactus's licence and attribution. |
| `both` | Both, side by side in one JSON answer. If the official engine is missing, the native answer is still returned with the official error code. | As above. |

Not built yet: the mask head, the small text decoder that names objects and writes the scene and relations
(open item MRG-5), and an HTTP route (the CLI is the API for now).

## 2. How it works

```mermaid
flowchart LR
  IMG[PNG/JPEG] --> LB[letterbox 512, /127.5-1, masks]
  LB --> STEM[5 stride-2 conv stages]
  STEM --> BODY[16 gated depthwise + HConvGLU + GRN blocks]
  BODY --> ATT[12 attention blocks, 2-D RoPE, 4 registers, HConvGLU]
  ATT --> MEM[gated level memory]
  MEM --> NECK[neck to 64x64x128]
  NECK --> DET[10-channel detector: heat, size, offset for objects and text]
  DET --> OBJ[objects: 3x3 peaks, conf 0.3, max 64]
  DET --> TXT[text boxes: max 32]
  TXT --> CTC[crop original, 48 px strip, 320 px windows every 224 px, greedy CTC]
```

- **HConvGLU**: `y = W·Bo[GELU(Bg·W·x + b) ⊙ Bv·W·x]`, where W is the sequency-ordered normalised Walsh transform and
  B are 65-tap bands. Each 512-wide layer stores 65 x 512 values instead of 512 x 512.
- **2-D RoPE** (pinned by measurement, the published maths leaves it open): the 32-dim head is rotated in pairs
  (r, r+16). Pairs r < 8 use the row position and r ≥ 8 use the column position, with frequency 10000^(-2(r mod 8)/16).
- **Deploy precision** (default): the attention and reader matrices are fake-quantised with the native CQ 2-bit
  codec (groups of 128 rotated by a Hadamard matrix, FP16 group norm, Lloyd-Max levels), because Mirage was trained
  for those weights. `--precision float` uses the raw float weights instead and scores lower.
- **OCR alphabet**: 307 classes (blank, `string.printable[:95]`, Latin-1 letters, Latin Extended-A, 21 symbols),
  ordered as in the released `.cact` file.
- **Official path**: `python -I -c <fixed script>` reads one JSON request from stdin and calls
  `cactus.Mirage().describe`. NEXUS only reads its JSON answer.
- **.nxm**: `nexus-ollama composite-import-folder` packs `config.json` + `mirage.safetensors` into a v2.1 composite.
  `nexus-mirage --model X.nxm` unpacks it to a private temp folder and runs the native engine.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Malicious model file (huge, wrong offsets, wrong shapes) | `mirage.safetensors` capped at 400 MB, regular file only (no symlink), header offsets bounds-checked, every tensor's shape checked against the config before use; `.cact` parser caps size and tensor count and bounds-checks every record | CWE-20, CWE-125, CWE-400, CWE-59 |
| Malicious picture | decoded by the shared NEXUS image codec (PNG/JPEG only, pixel caps); text strips capped at 10,000 px; at most 64 objects and 32 text lines | CWE-400, CWE-20 |
| Command injection through the official path | no shell; fixed argv `-I -c SCRIPT`; image path and options sent as JSON on stdin; script text is a constant (unit-tested) | CWE-78, CWE-94 |
| Planted Python module next to the picture | Python isolated mode `-I` (no cwd on sys.path, PYTHON* ignored); `NEXUS_MIRAGE_PYTHON` must be an absolute path | CWE-427 |
| Unbounded official engine | stdout capped at 16 MB, wall-clock timeout (default 300 s, 1..3600) kills the child | CWE-400 |
| Information leak in errors | fixed error codes; the child's stderr is discarded | CWE-209 |
| Licence misuse | no Cactus code is copied or linked; weights are used under Apache-2.0 with NOTICE, CREDITS and `third_party/licenses/cactus-mirage-Apache-2.0.txt`; each result names the engine and licence | NIST SSDF PS.3, SLSA provenance |
| Tampered weights | `weights_sha256` of the loaded file is returned with every native result; the pinned revision and digests are in section 5 | NIST SI-7 |

Running Cactus's prebuilt native binaries in the cloud sandbox is not allowed, so the official engine is only run on
the owner's PC (section 6).

## 4. How to use it

```bash
# 1. Get the model (Apache-2.0) into a folder: config.json, mirage.safetensors (and mirage.cact for verify-cact).
#    Pinned revision: Cactus-Compute/mirage@3d03cee88c0acbe4e71b94b567ab14e6e55f40c9
# 2. Native engine
cargo build --release -p nexus-runtime --bin nexus-mirage
target/release/nexus-mirage describe --model ./mirage --image sign.png
# 3. Pack as .nxm and run from it
nexus-ollama composite-import-folder --folder ./mirage --output mirage.nxm \
  --uuid 6d697261-6765-4000-8000-000000000001 --store ./store
target/release/nexus-mirage describe --model mirage.nxm --image sign.png
# 4. Official engine side by side (operator installs it; first call downloads its engine and weights)
python3 -m pip install cactus-compute==4.3.1
target/release/nexus-mirage describe --model ./mirage --image sign.png --engine both
```

Native output (abridged):

```json
{"native": {"engine": "nexus-native", "objects": [{"bbox": [100,423,346,753], "score": 0.808}],
  "text": [{"string": "OPEN 24HOURS", "bbox": [56,84,581,169], "score": 0.577}],
  "weights_sha256": "6ba97c5c…16cd", "licence_note": "native NEXUS code; Mirage weights (c) Cactus Compute, Apache-2.0"}}
```

Boxes are `[x1, y1, x2, y2]` on a 0..1000 scale of the original picture.

## 5. Dependencies

| Name | Version | Purpose | CVE check (2026-12-08) |
|---|---|---|---|
| Mirage weights `mirage.safetensors` | HF rev `3d03cee8…`, sha256 `6ba97c5c1bef661c9b0c80782135682b38b4312fb33e0b645c93c10604bb16cd` | model weights (Apache-2.0) | data file, not code |
| `mirage.cact` (only for `verify-cact`) | same rev, sha256 `4249a0f7…f9f237` | released 2-bit weights, checks the codec | data file |
| `cactus-compute` (PyPI, operator-installed, optional) | 4.3.1 | official engine | OSV.dev query: no advisories |
| Rust crates used | `half`, `rayon`, `serde_json`, `sha2` (already in the workspace) | FP16, threads, JSON, digest | no new crates added |

## 6. Limitations & known risks

- Real-photo scores differ slightly from the official engine (it runs its own reduced-precision kernels): on the COCO
  street picture 7 of 9 detections and the "ARRET" text match. A thin pole box is missed and a tree scores 0.56
  instead of 0.62. On a flat grey picture the official engine reports 3 tiny noise text boxes that native does not.
  Follow-up MRG-6: compare layer by layer with the official Python package on the PC.
- Native finds one extra low-score whole-picture box on the synthetic test picture.
- No mask head and no object names or scene text yet (MRG-5 decoder).
- CPU only. About 0.4 s encode and 0.04 s per text line on the cloud machine.
- The official engine downloads its own binaries and weights. Pin the package version and review it before use.
- PC checks for the single PC pass: (PC-MRG-1) `pip install cactus-compute==4.3.1`, then
  `nexus-mirage describe --engine both` on the three test pictures; (PC-MRG-2) Windows build + timing;
  (PC-MRG-3) real camera pictures.

## 7. Troubleshooting

| Message | Meaning / fix |
|---|---|
| `unsupported picture format; send a PNG or JPEG` | only PNG and JPEG are decoded |
| `mirage-official-failed` | official engine not installed or failed. Install `cactus-compute`, or set `NEXUS_MIRAGE_PYTHON` to an absolute interpreter path |
| `mirage-official-timeout` | raise `--timeout` (first call downloads the engine) |
| `mirage-config-unsupported`, `mirage-weights-unexpected` | the folder is not the pinned Mirage revision (geometry or tensor shapes differ) |
| `mirage-file-missing`, `mirage-file-refused` | `config.json` / `mirage.safetensors` missing, a symlink, not a regular file or over 400 MB |
| `mirage-options-invalid`, `mirage-image-refused` | official path: an option outside the allow-list, or the picture is not an existing regular file |
| `cact-layout-unexpected` | `verify-cact` was given a `.cact` from another release |

## 8. Test evidence

- Unit tests 11/11: [`2026-12-08_201744Z_runtime-mirage_33249fe`](../../HistoryTest/runs/2026-12-08_201744Z_runtime-mirage_33249fe/RUN.md)
- Native vs official engine on 3 pictures (partial: synthetic 6/6, COCO 7/9, grey noise boxes differ), `.nxm` run
  identical, `--engine both` fallback: [`2026-12-08_202237Z_runtime-mirage_33249fe`](../../HistoryTest/runs/2026-12-08_202237Z_runtime-mirage_33249fe/RUN.md)
- CQ codec vs released `mirage.cact` (99.995% identical codes):
  [`2026-12-08_202255Z_runtime-mirage_33249fe`](../../HistoryTest/runs/2026-12-08_202255Z_runtime-mirage_33249fe/RUN.md)
