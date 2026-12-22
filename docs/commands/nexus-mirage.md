# `nexus-mirage`

Runs the Mirage vision model (objects + text in one pass): NEXUS's native Rust engine, Cactus Compute's official
engine, or both side by side. Feature page: [`features/mirage-vision.md`](../features/mirage-vision.md).

## Synopsis

```
nexus-mirage describe --image FILE [--model DIR|FILE.nxm] [--engine native|official|both]
                      [--precision deploy|float] [--conf 0..1] [--text-conf 0..1] [--no-ocr]
                      [--masks largest|polygons|bitmap] [--timeout SECS]
nexus-mirage verify-cact --model DIR
nexus-mirage official-status
```

Privileges: an ordinary user. It needs read access to the model folder and picture and write access to the temp
folder (to unpack a `.nxm`). Never run it as root.

## Subcommands and flags

| Subcommand / flag | Type | Default | Allowed | What it does / security notes |
|---|---|---|---|---|
| `describe` | | | | Detect objects and read text in one picture. |
| `--image FILE` | path | required | PNG or JPEG file | Decoded by the NEXUS image codec (pixel caps). Official path: must be a regular file, not a symlink. |
| `--model DIR\|FILE.nxm` | path | required for `native`/`both` | Mirage folder (`config.json`, `mirage.safetensors`) or a `.nxm` composite of it | Weights capped at 400 MB, regular files only, shapes checked. A `.nxm` is unpacked by the bounded composite reader into a temp folder. |
| `--engine` | enum | `native` | `native`, `official`, `both` | `official` starts the operator-installed Python package as a child process (see below). `both` returns both answers; a failing official engine is reported as `{"error": code}` beside the native answer. |
| `--precision` | enum | `deploy` | `deploy`, `float` | `deploy` applies the 2-bit CQ weights Mirage was trained for (matches the official engine); `float` uses raw weights (lower scores). |
| `--conf` | float | 0.3 | 0..1 | Object peak threshold. |
| `--text-conf` | float | 0.3 | 0..1 | Text box threshold. |
| `--no-ocr` | switch | off | | Skip the text reader (boxes only). |
| `--masks` | enum | none | `largest`, `polygons`, `bitmap` | Adds an instance `mask` to every object: outline(s) as flat `[x0, y0, ...]` lists on the 0..1000 axes, or `{size: [h, w], counts}` column-major RLE at the original size. Also forwarded to the official engine (`mask_format`). |
| `--timeout SECS` | integer | 300 | 1..3600 | Official path only. The child is killed when time runs out. |
| `verify-cact --model DIR` | path | | folder with `mirage.safetensors` and `mirage.cact` | Re-quantises the 60 encoder attention matrices with the native codec and compares them with the released 2-bit file. Prints the match fraction. |
| `official-status` | | | | Reports whether the official package can be imported, with the interpreter, licence and attribution. |

## Environment

| Variable | Meaning |
|---|---|
| `CACTUS_TELEMETRY`, `DO_NOT_TRACK`, `CACTUS_TELEMETRY_URL` | Not read by NEXUS. They are set for the official child process: telemetry off (`0` / `1`), and the URL variable removed. You cannot turn them back on through NEXUS. |
| `NEXUS_MIRAGE_ALLOW_DOWNLOAD` | `1` lets the official child go online (sets no `HF_HUB_OFFLINE`), for the first fetch of the engine and weights or an upgrade. Otherwise the child gets `HF_HUB_OFFLINE=1` and uses only its local cache; a missing cache then fails with `mirage-official-files-missing`. |
| `NEXUS_MIRAGE_PYTHON` | Absolute path of the Python interpreter for the official path (ignored if relative or missing). The default is `python3` (`python` on Windows) from PATH. The interpreter always runs in isolated mode (`-I`). |

The official package (`pip install cactus-compute==4.3.1`, Apache-2.0) downloads its own engine and weights on
first use; with NEXUS that first call needs `NEXUS_MIRAGE_ALLOW_DOWNLOAD=1`. Install it only in an environment you control. Pin the version and check it with
`pip-audit` / OSV before use.

## Output and exit codes

JSON on stdout: `{"native": {...}, "official": {...}}` (only the engines asked for). A native result carries
`engine`, `objects[{bbox, score}]`, `text[{string, bbox, score}]`, `encode_ms`, `read_ms`, `load_ms`, `precision`,
`weights_sha256` and `licence_note`; each object gets `mask` when `--masks` is given. The same native engine
is served at `POST /v1/nexus/vision/mirage` (fields in the feature page). An official result is `{engine: "cactus-official", licence, attribution, result}`.
Boxes are `[x1, y1, x2, y2]` on a 0..1000 scale.

Exit codes: `0` ok, `1` failure (one fixed error code on stderr with a fixed hint, for example `mirage-official-files-missing (... run once with NEXUS_MIRAGE_ALLOW_DOWNLOAD=1.)`), `2` usage.

## Examples

```bash
# Basic: native engine on a folder
nexus-mirage describe --model ./mirage --image sign.png
# Common: from a .nxm, boxes only, stricter threshold
nexus-mirage describe --model mirage.nxm --image street.jpg --no-ocr --conf 0.5
# Advanced: native and official side by side with a pinned interpreter
NEXUS_MIRAGE_PYTHON=/opt/venvs/cactus/bin/python3 \
  nexus-mirage describe --model ./mirage --image sign.png --engine both --timeout 600
# Check the 2-bit codec against the released file
nexus-mirage verify-cact --model ./mirage
```
