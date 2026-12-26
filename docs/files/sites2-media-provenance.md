# sites2 media and fonts: where every published file comes from

*Added 2026-12-22. Files: `sites2/src/media.json` (the list), `sites2/assets/media/` (web copies and
`manifest.json`), `sites2/assets/fonts/`. Read by: `sites2/tools/media.py`, `sites2/tools/build.mjs`,
`sites2/tools/check.mjs`. Feature page: [`features/sites2-prototype.md`](../features/sites2-prototype.md).*

The prototype shows only what NEXUS really produced. These files are how that is kept checkable.

## 1. What the files are

| File | What it is | Written by | Read by |
|---|---|---|---|
| `sites2/src/media.json` | The hand-kept list: one item per picture, screenshot or sound clip, naming the repository file it comes from | a person | `media.py` |
| `sites2/assets/media/<name>` | The web copy that is published | `media.py` | the pages |
| `sites2/assets/media/manifest.json` | The record: source path, SHA-256 of source and copy, size, dimensions, text alternative or transcript, and whether the source was checked against a test run's manifest | `media.py` (never by hand) | `build.mjs`, `check.mjs` |
| `sites2/assets/fonts/*` | Two font files, their licences and `VERSION` | `vendor.mjs` | the style sheet |

## 2. Format of `sites2/src/media.json`

A JSON object with a `note` and an `items` array. Each item:

| Key | Type | Required | Allowed values | Meaning |
|---|---|---|---|---|
| `id` | string | yes | lower-case letters, digits, hyphens; unique | The name templates use: `img('<id>')`, `audio('<id>')` |
| `op` | string | yes | `webp`, `copy`, `logo` | `webp`: decode a PNG or JPEG and write a WebP. `copy`: byte-identical copy (PNG or WAV, at most 2 MiB). `logo`: resize the project logo to a square PNG |
| `source` | string | yes | a path inside this repository | The file the copy is made from |
| `run` | string | for a `HistoryTest/` artifact | a run folder name | The source's SHA-256 must equal the one in that run's `manifest.json`, or the tool stops |
| `out` | string | yes | `<name>.webp`, `.png` or `.wav`, no folders | File name in `assets/media/` |
| `size` | integer | for `logo` | 16 to 1024 | Side length in pixels |
| `alt` | string | for pictures | plain text | Text alternative (WCAG 1.1.1). It describes what is in the picture, including when it is unflattering |
| `transcript` | string | for sound | plain text | The words spoken (WCAG 1.2.1), shown next to the player |

Example item:

```json
{ "id": "sdxl-fox-nexus", "op": "webp",
  "source": "HistoryTest/runs/2026-12-12_184306Z_runtime-diffusion_4885b55/artifacts/full.safetensors.png",
  "run": "2026-12-12_184306Z_runtime-diffusion_4885b55", "out": "sdxl-fox-nexus.webp",
  "alt": "A red fox sitting upright in snow beside a tree trunk, looking at the camera, in the style of a photo." }
```

## 3. Every entry

All 26 entries were added on 2026-12-22 for the sites2 prototype, requested by the project owner's prototype task
(project thread "Prototype a new NEXUS site in sites2"). "Checked against run" means `media.py` compared the
source file's SHA-256 with the manifest of the `HistoryTest/` run it belongs to.

| Published file | Source | How it is made | Checked against run | Why it is there |
|---|---|---|---|---|
| `logo-64.png` | `branding/nexus-logo-transparent.png` | resized PNG | no (not a run artifact) | Header and footer mark, browser tab icon |
| `logo-192.png` | `branding/nexus-logo-transparent.png` | resized PNG | no (not a run artifact) | Home-screen icon (`apple-touch-icon`) |
| `sdxl-fox-nexus.webp` | run `2026-12-12_184306Z_runtime-diffusion_4885b55`, `artifacts/full.safetensors.png` | WebP copy (quality set in `media.py`) | yes | Models: SDXL slider (NEXUS side), mosaic; home: hero card and run card |
| `sdxl-fox-diffusers.webp` | run `2026-12-12_184306Z_runtime-diffusion_4885b55`, `artifacts/full_diffusers.png` | WebP copy (quality set in `media.py`) | yes | Models: SDXL slider (reference side) |
| `sd21-lighthouse-ddim.webp` | run `2026-12-01_100500Z_runtime-diffusion_ebd4065`, `artifacts/sd2_out/ddim25.png` | WebP copy (quality set in `media.py`) | yes | Models: mosaic, sampler tab, "Pictures from text" |
| `sd21-lighthouse-unipc.webp` | run `2026-12-01_100500Z_runtime-diffusion_ebd4065`, `artifacts/sd2_out/unipc20.png` | WebP copy (quality set in `media.py`) | yes | Models: sampler tab |
| `sd21-lighthouse-unguided.webp` | run `2026-12-01_100500Z_runtime-diffusion_ebd4065`, `artifacts/sd2_out/unipc20-g1.png` | WebP copy (quality set in `media.py`) | yes | Models: sampler tab (guidance off) |
| `sd21-cat.webp` | run `2026-12-01_100500Z_runtime-diffusion_ebd4065`, `artifacts/sd2_out/unipc20-cat.png` | WebP copy (quality set in `media.py`) | yes | Models: mosaic, "Pictures from text" |
| `turbo-fox.webp` | run `2026-12-01_100319Z_runtime-mpi-media_2620250`, `artifacts/sd_first.png` | WebP copy (quality set in `media.py`) | yes | Models: prompt-switch tab (prompt A) |
| `turbo-switch.webp` | run `2026-12-01_100319Z_runtime-mpi-media_2620250`, `artifacts/sd_switch_at_2.png` | WebP copy (quality set in `media.py`) | yes | Models: prompt-switch tab (switched at step 2) |
| `turbo-fruit.webp` | run `2026-12-01_100319Z_runtime-mpi-media_2620250`, `artifacts/sd_second.png` | WebP copy (quality set in `media.py`) | yes | Models: prompt-switch tab (prompt B), mosaic |
| `sd21-seed42-nexus.webp` | run `2026-12-07_214230Z_qa05-sd-reference_b15044d`, `artifacts/qa05_nexus_seed42.png` | WebP copy (quality set in `media.py`) | yes | Models: reference tab slider (NEXUS side), mosaic |
| `sd21-seed42-reference.webp` | run `2026-12-07_214230Z_qa05-sd-reference_b15044d`, `artifacts/reference_seed42.png` | WebP copy (quality set in `media.py`) | yes | Models: reference tab slider (reference side) |
| `stepcache-strip.webp` | run `2026-12-07_225346Z_runtime-nns-deepcache-real_50c8359`, `artifacts/deep_cmp0.png` | WebP copy (quality set in `media.py`) | yes | Models: step-cache tab; home: negative-result run card |
| `desktop-home.png` | `docs/screenshots/nexus_desktop_01_home.png` | byte-identical copy | no (not a run artifact) | Home: hero; desktop: Home view |
| `desktop-chat.png` | `docs/screenshots/nexus_desktop_02_chat.png` | byte-identical copy | no (not a run artifact) | Desktop: Chat view |
| `desktop-models.png` | `docs/screenshots/nexus_desktop_03_models.png` | byte-identical copy | no (not a run artifact) | Desktop: Models view |
| `desktop-tools.png` | `docs/screenshots/nexus_desktop_04_tools.png` | byte-identical copy | no (not a run artifact) | Desktop: Tools and approvals view |
| `desktop-runtime.png` | `docs/screenshots/nexus_desktop_05_runtime.png` | byte-identical copy | no (not a run artifact) | Desktop: Runtime view (Experimental) |
| `desktop-swarm.png` | `docs/screenshots/nexus_desktop_08_swarm_graph.png` | byte-identical copy | no (not a run artifact) | Desktop: Swarm and graph view (Experimental) |
| `desktop-activity.png` | `docs/screenshots/nexus_desktop_09_activity.png` | byte-identical copy | no (not a run artifact) | Desktop: Activity view |
| `desktop-first-run.png` | `docs/screenshots/nexus_desktop_10_first_run.png` | byte-identical copy | no (not a run artifact) | Desktop: hero (upper part of the window) |
| `voice-hello.wav` | run `2026-12-06_210046Z_runtime-ogec_5ffccd8`, `artifacts/wav/s0_native-g2p_whole.wav` | byte-identical copy | yes | Models: speech clip 1 |
| `voice-plants.wav` | run `2026-12-06_210046Z_runtime-ogec_5ffccd8`, `artifacts/wav/s2_native-g2p_whole.wav` | byte-identical copy | yes | Models: speech clip 2 |
| `voice-train.wav` | run `2026-12-06_210046Z_runtime-ogec_5ffccd8`, `artifacts/wav/s3_native-g2p_whole.wav` | byte-identical copy | yes | Models: speech clip 3 (numbers) |
| `voice-cascade-answer.wav` | run `2026-12-07_221933Z_runtime-voice-cascade_a8cfb94`, `artifacts/answer.wav` | byte-identical copy | yes | Models: listening cascade; home: voice run card |

Notes on specific entries:

- **`sdxl-fox-*`** are the two pictures of the SDXL parity run: the NEXUS output and the diffusers float32
  reference from the same starting noise. They are shown together so a visitor can compare them.
- **`sd21-seed42-*`** come from a run whose verdict is `partial`; the page says so and shows the chip.
- **`stepcache-strip`** comes from a run whose verdict is `fail` (a caching method that lost too much quality).
  It is published as a negative result on purpose.
- **`desktop-*`** are the tracked screenshots in `docs/screenshots/`, captured from the running app on Linux and
  added there on 2026-12-09. The desktop page gives that date: change it there when new ones come in.
  They are not artifacts of a `HistoryTest/` run, so the manifest records `source_checked_against_run_manifest:
  false` for them. `desktop-first-run` is shown cropped by the style sheet (upper part); the file is unchanged.
- **`voice-*`** are the WAV files the speech test runs wrote, unedited.
- **`logo-*`** are resized from `branding/nexus-logo-transparent.png`, the project's own mark.
- **Not included:** vision test photos (not kept in the repository), any video clip (none is archived with a run),
  and any picture from another project or website.

## 4. Fonts

| File | From | Version | Licence | Why | Added |
|---|---|---|---|---|---|
| `assets/fonts/inter-latin.woff2` | npm `@fontsource-variable/inter`, `files/inter-latin-wght-normal.woff2` | 5.3.2 | SIL OFL 1.1 (`LICENSE-inter.txt`) | Body text. Vendored so no font service is contacted (`font-src 'self'`) | 2026-12-22, sites2 prototype |
| `assets/fonts/space-grotesk-latin.woff2` | npm `@fontsource-variable/space-grotesk`, `files/space-grotesk-latin-wght-normal.woff2` | 5.3.1 | SIL OFL 1.1 (`LICENSE-space-grotesk.txt`) | Headlines | 2026-12-22, sites2 prototype |
| `assets/fonts/VERSION` | written by `vendor.mjs` | n/a | n/a | Package versions and the SHA-256 of each copied file, for review | 2026-12-22 |

Only the latin subset is vendored. Text in other scripts falls back to system fonts.

## 5. Adding, changing or removing an entry

1. Find the file in this repository. For generated media it must be an artifact of an archived `HistoryTest/` run;
   name that run in `run`. Do not add a file that is not in the repository, and never one from another site.
2. Add the item to `sites2/src/media.json` with an honest `alt` or `transcript`.
3. `python3 -I sites2/tools/media.py`, then `node sites2/tools/build.mjs`.
4. Add its row to the table in section 3 (why it is there, and the date).
5. Run `node sites2/tools/check.mjs`. It fails on a file that is in `assets/media/` but not in the manifest, on a
   file whose digest differs from the manifest, and on a page that uses an unrecorded file.
6. To remove an entry, delete the item, delete the file in `assets/media/`, run step 3 and remove the row.

Who approves: a change that adds or swaps a published picture or clip is reviewed like a claim, by the project
owner or a reviewer they name. A new font or font version needs the same review as any dependency change (advisory
check, lockfile update).

## 6. Risks of getting it wrong

| Mistake | What could happen | What catches it |
|---|---|---|
| Publishing a picture NEXUS did not make | The site misleads visitors (CWE-345) | `run` plus the manifest comparison in `media.py`; review of this table |
| Swapping a file after it was recorded | A reviewed picture is replaced silently | SHA-256 comparison in `check.mjs` (NIST SI-7) |
| A source path that leaves the repository | A private file is copied into the site (CWE-22, CWE-200) | `media.py` refuses any source outside the repository |
| A picture with personal data or a private path in it | Disclosure (CWE-200) | Review. `check.mjs` scans text, not pixels: look at every new screenshot before adding it |
| A crafted image file | Decoder bugs, decompression bombs (CWE-400, CWE-434) | PNG and JPEG only, size limits, pinned Pillow |
| A missing or flattering `alt` | Screen-reader users get less than sighted users (WCAG 1.1.1) | `check.mjs` requires the text; review checks it is accurate |
