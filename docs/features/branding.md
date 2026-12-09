# Canonical Branding & Multi-App Badge Hierarchy (`nexus-engine/branding/`)

NEXUS Engine, NEXUS Desktop, and the NEXUS P2P ecosystem share one unified brain-network icon system generated deterministically from the canonical master artwork at [`branding/nexus-logo.png`](../../branding/nexus-logo.png) (`SHA-256: 99eb1b4426dda69a5a3571ff945cbd21f68a1475624d81037c638e3eb24876d4`).

## 1. Logo Hierarchy

* **NEXUS Engine & NEXUS Desktop (Main Official Logo — Clean, Unbadged):**
  Because NEXUS Engine is the core application and flagship desktop/runtime, its icon uses the **clean, unbadged** official brain-network emblem without corner overlays across `claude-ui/`, `claude-rust/`, and `site/`.
* **Sibling Ecosystem Applications (Corner-Badged Variants):**
  Each satellite component renders the same base mark with a high-contrast rounded-square badge (`rgba(15, 23, 42, 0.92)` border + semantic accent fill) in the bottom-right corner (`branding/variants/*.png`):
  * **NEXUS P2P Desktop (`p2p-desktop`):** Monitor glyph badge (`#0EA5E9`) → `P2P-AI/P2P-AI-Desktop/`
  * **NEXUS P2P Network Web & Docs (`web`):** Globe glyph badge (`#2563EB`) → `P2P-AI/P2P-AI-Web/` and `P2P-AI/site/`
  * **NEXUS P2P Node / Tray (`node`):** Server-stack badge (`#C026D3`) → `P2P-AI/branding/`
  * **NEXUS P2P IDE (`p2p-ide`):** Code `</>` badge (`#7C3AED`) → `P2P-AI-IDE/`
  * **TandemForge (`tandemforge`):** Anvil glyph badge (`#EA580C`) → `branding/variants/tandemforge.png`

## 2. Deterministic Asset Pipeline

The generator [`branding/make_icons.py`](../../branding/make_icons.py) derives `.png`, `.ico` (multi-size Windows icon), and `.icns` (macOS iconset via `ICON` chunks) directly from `nexus-logo.png` using Pillow + clean vector anti-aliased corner badges, and propagates the checked icon sets across `nexus-engine`, `P2P-AI` (`nexus-p2p-network`), and `P2P-AI-IDE` (`nexus-p2p-ide`).

Verify generated assets and CSP compliance (zero inline data URIs required, same-origin `'self'` PNGs/ICOs) with:

```bash
python3 -I branding/make_icons.py --check --p2p-root ../P2P-AI --ide-root ../P2P-AI-IDE
python3 -I branding/verify_icons.py
```

## 3. UI Integration Notes

* `claude-ui`: `index.html` links `./favicon.png`, and both `Shell.tsx` and `Setup.tsx` render `<img src="./logo.png" alt="" width={32} height={32} />` inside `.brand-mark` without inline `<style>` attributes (`style-src 'self'`, CWE-79 / OWASP ASVS V14.4).
* `site/` (`nexus-engine` and `P2P-AI`): `tools/lib/shell.mjs` embeds the unbadged `assets/logo.png` in NEXUS Engine docs and the globe-badged `assets/logo.png` in NEXUS P2P Network docs, alongside matching `favicon.png` and `favicon.ico`.
