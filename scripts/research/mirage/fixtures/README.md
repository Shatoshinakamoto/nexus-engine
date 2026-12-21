# Mirage comparison fixtures

Small test pictures made by this project for `run_compare.sh` and the PC checks `PC-MRG-1`/`PC-MRG-4`
(added 2026-12-21, because the PC pass could not find them).

| File | What it is | Made by | SHA-256 |
|---|---|---|---|
| `synth1.png` | 640x480 drawn picture: text "OPEN 24 HOURS" and "Exit", a red disc, a green square | PIL, DejaVu Sans Bold (free font licence), 2026-12-08 | `620880a5c6fe6a2a8d8475965e96cea3ec8c1cd3002be2f6fd05c3d7ab500b55` |
| `gray.png` | 512x512 mostly grey picture used as a near-empty input | PIL, 2026-12-08 | `c6bf3833f970df0472413fb4691b5e95e00c0e84449ee02aa08395c7e23699ae` |
| `official/*.json` | answers of Cactus's official engine (WASM build on the Mirage blog page) for these two pictures and COCO 231049, copied from `HistoryTest/runs/2026-12-12_130531Z_runtime-mirage_079de45/artifacts/official/` | official engine output (Apache-2.0 model) | see that run's manifest |

No faces, people or private data. COCO 231049 is not stored here (COCO licence terms); fetch it from COCO train2017.

Use: `MIRAGE_EVIDENCE=<copy of this folder> MIRAGE_DIR=<model dir> MIRAGE_NXM=<file.nxm> COCO_JPG=<coco jpg> bash scripts/research/mirage/run_compare.sh`.
The script writes `native/` and `compare_*.json` into `MIRAGE_EVIDENCE`, so point it at a copy, not at this folder.
