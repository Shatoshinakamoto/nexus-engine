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

Native also draws instance masks (outline or bitmap, since 2026-12-12) and is served over HTTP at
`POST /v1/nexus/vision/mirage` (section 4).

**Object names, scene text and relations come only from the official engine (MRG-5, closed 2026-12-12).** They are
written by Mirage's small language decoder. Its prompt, its token format for referring to detected boxes and the JSON
assembly are not published (Cactus publishes the maths for the encoder, detector, reader and masks, and ships the
decoder only inside its prebuilt engine). Rebuilding it would mean reverse-engineering their binary, which NEXUS does
not do. Use `engine: both` when you need names: the native boxes and masks and the official names arrive side by side.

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
- **Masks** (published "Instance masks" maths): `U = V ⊙ [up2(D) + W_e S4]`. Two branches, each with two masked
  residual blocks (RMS norm, SiLU, 3x3 depthwise, 128x128 pointwise), then a 32-wide projection, give 128x128x32
  shared prototypes `P` (from U) and 64x64x32 coefficients `C` (from D). For an object, `a = C[box-centre cell]` and
  the probability is `σ(a·P)` inside the box support (cells whose centres fall in the box, plus the centre cell).
  `largest` / `polygons` trace 0.5 with marching squares, keep exterior outlines only (holes dropped, as upstream)
  and simplify with Douglas-Peucker (0.5 cell). `bitmap` samples bilinearly at the original size, thresholds,
  clips to the box and returns column-major RLE `{size: [h, w], counts}` starting with a background run.
  `merged` (bridged outlines) is not offered, because its bridge rule is not published.
- **FP16 weights** (MRG-6, 2026-12-12): in deploy precision every tensor that the released `.cact` stores as FP16
  is rounded to FP16. This made the native answer on a flat grey picture match the official engine's three
  low-score text boxes.
- **.nxm**: `nexus-ollama composite-import-folder` packs `config.json` + `mirage.safetensors` into a v2.1 composite.
  `nexus-mirage --model X.nxm` unpacks it to a private temp folder and runs the native engine.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Malicious model file (huge, wrong offsets, wrong shapes) | `mirage.safetensors` capped at 400 MB, regular file only (no symlink), header offsets bounds-checked, every tensor's shape checked against the config before use; `.cact` parser caps size and tensor count and bounds-checks every record | CWE-20, CWE-125, CWE-400, CWE-59 |
| Malicious picture | decoded by the shared NEXUS image codec (PNG/JPEG only, pixel caps); text strips capped at 10,000 px; at most 64 objects and 32 text lines | CWE-400, CWE-20 |
| Command injection through the official path | no shell; fixed argv `-I -c SCRIPT`; image path and options sent as JSON on stdin; script text is a constant (unit-tested) | CWE-78, CWE-94 |
| Third-party usage telemetry from the official package | cactus-compute reports anonymous usage to its vendor's server by default (found on the PC pass 2026-12-12). Every child NEXUS starts gets `CACTUS_TELEMETRY=0` and `DO_NOT_TRACK=1`, and an inherited `CACTUS_TELEMETRY_URL` is removed (unit-tested). If you use the package outside NEXUS, set `CACTUS_TELEMETRY=0` yourself | NIST SP 800-53 PT-2, SC-7; CWE-359 |
| Per-use network contact by the official package | online, the package re-downloads a small `config.json` from Hugging Face on every start (PC pass 2026-12-21). Since 2026-12-21 every child also gets `HF_HUB_OFFLINE=1`, so it uses only its local cache; `NEXUS_MIRAGE_ALLOW_DOWNLOAD=1` lifts this for the one-time fetch or an upgrade. The PC pass saw no telemetry connection, no telemetry id file and no DNS entry for the telemetry host (polled, so very short connections could be missed). The engine library the package fetches is unsigned; its SHA-256 is pinned by the package | NIST SP 800-53 SC-7, PT-2; CWE-359 |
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

Boxes are `[x1, y1, x2, y2]` on a 0..1000 scale of the original picture. Add `--masks largest|polygons|bitmap`
to get a `mask` per object.

**HTTP API** (runtime server, loopback by default):

```bash
# The picture goes through standard input (-d @-): as a command argument, a file of 100 KB or more is too long.
curl -s http://127.0.0.1:11436/v1/nexus/vision/mirage -H 'content-type: application/json' -d @- <<EOF
{"image": "data:image/png;base64,$(base64 -w0 sign.png)", "masks": "polygons"}
EOF
```

| Field | Type | Default | Allowed |
|---|---|---|---|
| `image` | string | required | base64 or `data:image/png|jpeg;base64,...` |
| `model` | string | first `mirage*` folder in `--models-dir` | folder name `[A-Za-z0-9._-]`, no leading dot, ≤ 128 chars |
| `engine` | string | `native` | `native`; `official` / `both` only with `NEXUS_MIRAGE_OFFICIAL=1` (else 403 `mirage-official-off`) |
| `conf`, `text_conf` | number | 0.3 | 0..1 |
| `read_text` | bool | true | |
| `masks` | string | none | `largest`, `polygons`, `bitmap` |

Unknown fields are refused. The model is loaded once and cached.

## 5. Dependencies

| Name | Version | Purpose | CVE check (2026-12-08) |
|---|---|---|---|
| Mirage weights `mirage.safetensors` | HF rev `3d03cee8…`, sha256 `6ba97c5c1bef661c9b0c80782135682b38b4312fb33e0b645c93c10604bb16cd` | model weights (Apache-2.0) | data file, not code |
| `mirage.cact` (only for `verify-cact`) | same rev, sha256 `4249a0f7…f9f237` | released 2-bit weights, checks the codec | data file |
| `cactus-compute` (PyPI, operator-installed, optional) | 4.3.1 | official engine | OSV.dev query: no advisories |
| Rust crates used | `half`, `rayon`, `serde_json`, `sha2` (already in the workspace) | FP16, threads, JSON, digest | no new crates added |

## 6. Limitations & known risks

- Real-photo scores differ slightly from the official engine, which runs its own reduced-precision kernels.
  - COCO street picture: 5 of the 9 official results match, 4 objects and the "ARRET" text. A match needs a box IoU of
    at least 0.5, a score within 0.06, the same text and, since 2026-12-12, a mask IoU of at least 0.75. The first
    comparison on 2026-12-08 had no masks and counted 7 of 9. The 4 that do not match: a thin pole box is missed, a
    tree scores 0.56 instead of 0.62, and the masks of the street light and the building differ too much.
  - Masks on that picture against the official masks: IoU 0.83-0.97 for the stop sign, the two trees, the car and the
    grass, 0.67 for the street light and 0.61 for the building.
  - Checked and ruled out: JPEG decoding (Chromium and NEXUS decode identical pixels) and client-side resizing (the
    sandbox only shrinks pictures over 1024 px).
  - PC-MRG-4 (2026-12-21, official engine 4.2.2 via cactus-compute 4.3.1 on the owner's PC): the gap is the same
    against the real package. Pole: official box 487,407,534,984 vs native 224,406,810,984 (IoU 0.08); larger tree
    IoU 0.943, score 0.626 vs 0.561; street light mask IoU 0.673; building box IoU 0.552. The engine library exposes
    no intermediate tensors, so no layer-by-layer comparison is possible without reverse engineering (not done, by
    rule). The gap is recorded as a known limit (MRG-6 closed as "cannot locate further").
  - Official builds disagree with each other too: on the synthetic picture the PC engine reads "OPEN 24 HOURS" where
    the browser (WASM) build and NEXUS read "OPEN 24HOURS". NEXUS therefore matches the browser build 6/6 there and
    the PC engine 5/6. On the grey picture both official builds read a stray "S" where NEXUS reads nothing, so 2 of
    the 3 text boxes match.
- Native finds one extra low-score whole-picture box on the synthetic test picture.
- Many more boxes than the official engine on busy screenshots (PC-MRG-3, 2026-12-21, five game screenshots):
  NEXUS 109 objects vs official 39 (official returns 5-9 per picture). Where both find an object, boxes agree well
  (31 of 39 official boxes at IoU >= 0.5). The extra boxes score up to 0.59 and do not overlap each other, so they are
  not duplicates. PC-MRG-7 (2026-12-21) ruled out an output cap and NMS: `max_objects=64` and `nms` true/false give
  the same counts. `conf` changes the counts a lot, but not in step with the reported scores (an object reported at
  0.55 disappears at `conf=0.5`, and `max_objects=1` can return nothing). So the official engine filters on a
  different, unreported score, most likely in its unpublished decoder, which names every object it keeps. NEXUS cannot
  copy that filter without the decoder (MRG-5 closed, no reverse engineering), so this stays a known difference and
  no cap was added. Workaround: raise `conf` (for example 0.4) on busy pictures. Text: each engine misreads some small or slanted text,
  in different places.
- No object names, scene text or relations natively (see section 1). `merged` mask format not offered.
- CPU only. On the cloud machine one picture took 0.37-0.47 s to encode, and reading took 0.01-0.02 s per text line
  (answers kept in run `2026-12-08_202255Z`). On the owner's PC encoding took 0.16-0.19 s
  ([`2026-12-12_134431Z`](../../HistoryTest/runs/2026-12-12_134431Z_runtime-mirage_b8e8264/RUN.md)).
- The official engine downloads its own binaries and weights. Pin the package version and review it before use.
- PC checks for the single PC pass (`docs/qa/single-pc-pass-2026-12.md`, PC-MRG-1..5):
  - PC-MRG-1: `pip install cactus-compute==4.3.1`, then `nexus-mirage describe --engine both --masks polygons` on
    the three test pictures.
  - PC-MRG-2: Windows build and timing.
  - PC-MRG-3: real camera pictures.
  - PC-MRG-4: done 2026-12-21, gap recorded (no intermediate tensors exposed).
  - PC-MRG-5: `bits=3` elastic copies on a real MoE model.
  - All PC-MRG checks (1-7) were done by 2026-12-21; see the PC list for results.

## 7. Troubleshooting

| Message | Meaning / fix |
|---|---|
| `unsupported picture format; send a PNG or JPEG` | only PNG and JPEG are decoded |
| `mirage-official-off` (HTTP 403) | the route's official engine is off; set `NEXUS_MIRAGE_OFFICIAL=1` on the server only if the package is installed and reviewed |
| `mirage-model-not-found`, `mirage-model-name-invalid` | route: no `mirage*` folder with `config.json` + `mirage.safetensors` under `--models-dir`, or a bad `model` name |
| `masks-invalid`, `threshold-invalid`, `engine-invalid` | route: value outside the allow-list (table in section 4) |
| `mirage-official-python-missing` | no interpreter: set `NEXUS_MIRAGE_PYTHON` to an absolute path |
| `mirage-official-package-missing` | `cactus-compute` is not installed in that interpreter: `pip install cactus-compute==4.3.1` in the venv (pip-audit it first) |
| `mirage-official-files-missing` | since 2026-12-21 the official engine runs offline (`HF_HUB_OFFLINE=1`); its engine/weights are not in the local cache yet. Run once with `NEXUS_MIRAGE_ALLOW_DOWNLOAD=1` |
| `mirage-official-out-of-memory` | the official engine ran out of memory |
| `mirage-official-failed` | any other failure of the official engine; run the venv's python by hand to see its own error (NEXUS never shows it, CWE-209) |
| `mirage-official-timeout` | raise `--timeout` (the first call with downloads on fetches the engine) |
| `mirage-config-unsupported`, `mirage-weights-unexpected` | the folder is not the pinned Mirage revision (geometry or tensor shapes differ) |
| `mirage-file-missing`, `mirage-file-refused` | `config.json` / `mirage.safetensors` missing, a symlink, not a regular file or over 400 MB |
| `mirage-options-invalid`, `mirage-image-refused` | official path: an option outside the allow-list, or the picture is not an existing regular file |
| `cact-layout-unexpected` | `verify-cact` was given a `.cact` from another release |

The `mirage-official-*` codes also come with a fixed `hint` sentence in `--engine both` / `engine: "both"` answers and in
the CLI message.

## 8. Test evidence

- Unit tests 11/11: [`2026-12-08_201744Z_runtime-mirage_33249fe`](../../HistoryTest/runs/2026-12-08_201744Z_runtime-mirage_33249fe/RUN.md)
- Native vs official engine on 3 pictures, without masks (partial: synthetic 6/6, COCO 7/9, grey 0/3), `.nxm` run
  identical, `--engine both` fallback: [`2026-12-08_202237Z_runtime-mirage_33249fe`](../../HistoryTest/runs/2026-12-08_202237Z_runtime-mirage_33249fe/RUN.md)
- 2026-12-12 masks, FP16 deploy weights and route:
  - Unit tests: [`2026-12-12_130108Z`](../../HistoryTest/runs/2026-12-12_130108Z_runtime-mirage_079de45/RUN.md).
  - Native vs official with masks (partial: synthetic 6/6 with mask IoU 0.88-0.99, grey picture 3/3 boxes and 2/3
    texts, COCO 5/9): [`2026-12-12_130531Z`](../../HistoryTest/runs/2026-12-12_130531Z_runtime-mirage_079de45/RUN.md).
  - HTTP route live check 9/9: [`2026-12-12_130545Z`](../../HistoryTest/runs/2026-12-12_130545Z_runtime-mirage_079de45/RUN.md).
- CQ codec vs released `mirage.cact` (99.995% identical codes):
  [`2026-12-08_202255Z_runtime-mirage_33249fe`](../../HistoryTest/runs/2026-12-08_202255Z_runtime-mirage_33249fe/RUN.md)
- 2026-12-21 PC: native engine on Windows matches the cloud on COCO 231049 (5/9 strict), run
  [`2026-12-21_110619Z`](../../HistoryTest/runs/2026-12-21_110619Z_runtime-mirage_1ffd14d/RUN.md); CQ3 copies on a real
  MoE (PC-MRG-5), run [`2026-12-21_110642Z`](../../HistoryTest/runs/2026-12-21_110642Z_runtime-elastic-moe_1ffd14d/RUN.md).
- 2026-12-21 PC with the official engine: PC-MRG-1/4 [`2026-12-21_192433Z`](../../HistoryTest/runs/2026-12-21_192433Z_runtime-mirage_e3a94e3/RUN.md)
  (synth 5/6 vs the PC engine, 6/6 vs the browser capture; grey 2/3; COCO 5/9), PC-MRG-6 official half 9/9
  [`2026-12-21_192433Z-2`](../../HistoryTest/runs/2026-12-21_192433Z_runtime-mirage_e3a94e3-2/RUN.md).
- PC-MRG-3, five screenshots with both engines [`2026-12-21_193944Z`](../../HistoryTest/runs/2026-12-21_193944Z_runtime-mirage_961fb4a/RUN.md)
  (14 of 70 results match the full rule, object boxes 31/39, text boxes 23/31).
- PC-MRG-7 [`2026-12-21_200047Z`](../../HistoryTest/runs/2026-12-21_200047Z_runtime-mirage_212d255/RUN.md) and the
  offline/strict-route recheck [`2026-12-21_200057Z`](../../HistoryTest/runs/2026-12-21_200057Z_runtime-mirage_212d255/RUN.md)
  (offline `--engine both` works, empty cache gives `mirage-official-files-missing` and downloads nothing, route 9/9
  with `EXPECT_OFFICIAL=ok`).
- Comparison pictures and official answers: [`scripts/research/mirage/fixtures/`](../../scripts/research/mirage/fixtures/README.md).
