# Canonical Branding & Multi-App Badge Hierarchy (`nexus-engine/branding/`)

## 1. Overview

NEXUS Engine, NEXUS Desktop, and the sibling NEXUS P2P applications share one unified brain-network icon system generated deterministically from the canonical master artwork at [`branding/nexus-logo.png`](../../branding/nexus-logo.png) (`SHA-256: 99eb1b4426dda69a5a3571ff945cbd21f68a1475624d81037c638e3eb24876d4`). Keeping one master asset and deterministic generator prevents logo drift across desktop installers, browser favicons, documentation sites, and IDE extensions while ensuring NEXUS Engine displays the primary unbadged emblem and each satellite app carries a distinct semantic corner badge.

## 2. How it works

### Logo hierarchy

* **NEXUS Engine & NEXUS Desktop (Main Official Logo — Clean, Unbadged):**
  Because NEXUS Engine is the core application and flagship desktop/runtime, its icon uses the **clean, unbadged** official brain-network emblem without corner overlays across `claude-ui/`, `claude-rust/`, and `site/`.
* **Sibling Ecosystem Applications (Corner-Badged Variants):**
  Each satellite component renders the same base mark with a high-contrast rounded-square badge (`rgba(15, 23, 42, 0.92)` border + semantic accent fill) in the bottom-right corner (`branding/variants/*.png`):
  * **NEXUS P2P Desktop (`p2p-desktop`):** Monitor glyph badge (`#0EA5E9`) -> `P2P-AI/P2P-AI-Desktop/` (`nexus-p2p-network`)
  * **NEXUS P2P Network Web & Docs (`web`):** Globe glyph badge (`#2563EB`) -> `P2P-AI/P2P-AI-Web/` and `P2P-AI/site/`
  * **NEXUS P2P Node / Tray (`node`):** Server-stack badge (`#C026D3`) -> `P2P-AI/branding/`
  * **NEXUS P2P IDE (`p2p-ide`):** Code `</>` badge (`#7C3AED`) -> `P2P-AI-IDE/` (`nexus-p2p-ide`)
  * **TandemForge (`tandemforge`):** Anvil glyph badge (`#EA580C`) -> `branding/variants/tandemforge.png`

### Deterministic asset pipeline

[`branding/make_icons.py`](../../branding/make_icons.py) derives `.png`, `.ico` (multi-size Windows icon), and `.icns` (macOS iconset via `ICON` chunks) directly from `branding/nexus-logo.png` using Pillow + vector anti-aliased corner badges, and propagates the checked icon sets across `nexus-engine`, `nexus-p2p-network` (`../P2P-AI`), and `nexus-p2p-ide` (`../P2P-AI-IDE`).

### UI integration

* `claude-ui`: `index.html` links `./favicon.png`, and `Shell.tsx` / `Setup.tsx` render `<img src="./logo.png" alt="" width={32} height={32} />` inside `.brand-mark`.
* `site/` (`nexus-engine` and `nexus-p2p-network`): `tools/lib/shell.mjs` embeds the unbadged `assets/logo.png` in NEXUS Engine docs and the globe-badged `assets/logo.png` in NEXUS P2P Network docs, alongside matching `favicon.png` and `favicon.ico`.

## 3. How it is secure

* **Strict Content-Security-Policy (`style-src 'self'`, `img-src 'self'`, CWE-79 / OWASP ASVS V14.4):** All web and desktop UI views load same-origin static PNG/ICO files with zero inline `<style>` attributes and zero `data:` SVG script vectors.
* **Deterministic integrity (NIST SP 800-53 SI-7):** Master artwork is hashed (`SHA-256` recorded above) and `branding/verify_icons.py` checks dimensions, RGBA transparency corners, ICO/ICNS multi-size frames, unbadged bottom-right alpha for NEXUS Engine, and exact RGB badge colours for sibling apps.
* **No network or arbitrary file writes (CWE-22, CWE-427):** Both `make_icons.py` and `verify_icons.py` run offline with `python3 -I` and write only to fixed allow-listed asset paths inside explicitly specified repository roots.

## 4. How to use it

Regenerate or check all branding assets from the repository root:

```bash
python3 -I branding/make_icons.py --check --p2p-root ../P2P-AI --ide-root ../P2P-AI-IDE
python3 -I branding/verify_icons.py . ../P2P-AI ../P2P-AI-IDE
```

To regenerate assets after updating `branding/nexus-logo.png`, omit `--check`.

## 5. Dependencies

* **Python 3.12+** (standard library: `pathlib`, `struct`, `argparse`, `hashlib`).
* **Pillow (`PIL`)** — dev/build-time image processing only (not shipped in runtime binaries). Run `pip-audit` in the build environment before publishing release binaries.

## 6. Limitations & known risks

* **Cross-repo sibling paths:** Passing `--p2p-root` and `--ide-root` assumes the sibling checkouts are present locally; single-repo checkouts can verify `nexus-engine` alone with `python3 -I branding/verify_icons.py .`.
* **Platform icon caches:** Windows Explorer and macOS Finder may cache old `.ico`/`.icns` thumbnails after an update until the icon cache is refreshed or the installer is rebuilt.

## 7. Troubleshooting

* **`verify_icons.py` reports a badge colour or alpha mismatch:** Re-run `python3 -I branding/make_icons.py --p2p-root ../P2P-AI --ide-root ../P2P-AI-IDE` and rebuild the affected frontend (`claude-ui`, `P2P-AI-Desktop`, `P2P-AI-Web`, or `P2P-AI-IDE`) so bundled copies under `public/` and `site/` stay in sync.
* **Missing Pillow (`ModuleNotFoundError: No module named 'PIL'`):** Install Pillow in your local Python tooling environment (`pip install pillow`) before running `make_icons.py` or `verify_icons.py`.

## Test evidence

* `python3 -I branding/verify_icons.py . ../P2P-AI ../P2P-AI-IDE` — `passed 43 failed 0` (2026-12-09).
* `python3 -I ../P2P-AI/branding/verify_icons.py ../P2P-AI ../P2P-AI-IDE` — `passed 29 failed 0` (2026-12-09).
