#!/usr/bin/env python3
# =============================================================================
# File: scripts/research/nti67_screenshot_to_code.py
# Scope: NTI-67 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): screenshot-to-UI-code study on NEXUS's native
#        vision models. Gate: "scored against hand-made pages".
# Purpose: For each hand-made page in tests/fixtures/nti67/pages/*.html:
#            1. render it headless (Chromium via the pre-installed Playwright) to a PNG screenshot;
#            2. ask a native NEXUS vision model (`nexus-runtime run <model> --image shot.png`) to write HTML that
#               reproduces the screenshot;
#            3. render the model's HTML the same way and score it against the original:
#               - text F1: visible words of the original vs. the copy (case-folded word multiset);
#               - layout (NTI-98 fix): Dice overlap of the two pages' non-background ink maps (48 x 32 cells,
#                 neighbour-tolerant, 0..1; an empty page scores 0, the old grey difference gave it 0.93);
#               - elements: share of the original's element kinds (h1-h3, button, input, table, li, nav, aside)
#                 whose count the copy matches exactly.
#            Two baselines are scored the same way so the numbers mean something: an empty page, and a page that
#            holds only the original's visible text in one <p> (what plain OCR would give).
# Inputs: the fixture pages (trusted, hand-made, no script) and the model's answer (UNTRUSTED HTML).
# Outputs: --out DIR: shots/*.png, answers/*.html, scores.json, summary.txt.
# Security controls:
#   - CWE-79 / CWE-94: the model's HTML is untrusted. It is rendered with JavaScript DISABLED, in a fresh
#     browser context, and every network request other than the page itself is aborted (no SSRF, no beacon,
#     CWE-918). Nothing from it is executed by this script.
#   - CWE-78: the model runs through an argument list, never a shell.
#   - CWE-400: model answer capped (--max-tokens), HTML extracted and capped at 64 KiB, per-run timeout.
#   - CWE-22: output files are written only under --out with fixed names derived from fixture names.
# Dependencies: Node + Playwright (pre-installed in the cloud image, via nti67_render.mjs) and Pillow (already used by other research scripts);
#               no new package.
# =============================================================================
"""NTI-67 screenshot-to-UI-code study harness. See the header for what it measures and how it is secured."""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import subprocess
import sys
import time
from html.parser import HTMLParser
from pathlib import Path

WIDTH, HEIGHT = 768, 512  # a Qwen-VL smart_resize fixed point (multiples of 32): no resampling before the tower
ANSWER_CAP = 64 * 1024
PROMPT = (
    "This is a screenshot of a web page. Write one complete, self-contained HTML file with inline CSS that "
    "reproduces it as closely as you can: same text, same layout, same colours. No JavaScript, no images, no "
    "external links. Reply with the HTML only."
)
RENDER = Path(__file__).with_name("nti67_render.mjs")
KINDS = ("h1", "h2", "h3", "button", "input", "table", "tr", "li", "nav", "aside")


class _Visible(HTMLParser):
    """Collects visible text and element-kind counts from HTML without executing anything."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.words: list[str] = []
        self.kinds: collections.Counter[str] = collections.Counter()
        self._skip = 0

    def handle_starttag(self, tag: str, attrs) -> None:  # noqa: ANN001 - HTMLParser signature
        if tag in ("style", "script", "title", "head"):
            self._skip += 1
        if tag in KINDS:
            self.kinds[tag] += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in ("style", "script", "title", "head") and self._skip:
            self._skip -= 1

    def handle_data(self, data: str) -> None:
        if not self._skip:
            self.words += re.findall(r"[a-z0-9$.@]+", data.lower())


def visible(html: str) -> _Visible:
    """Parse HTML (untrusted is fine: the stdlib parser only tokenises) and return its visible text and kinds."""
    v = _Visible()
    v.feed(html)
    v.close()
    return v


def extract_html(answer: str) -> str:
    """Pull the HTML document out of a model answer (code fence or bare), capped at ANSWER_CAP characters."""
    m = re.search(r"```(?:html)?\s*\n(.*?)```", answer, re.S | re.I)
    body = m.group(1) if m else answer
    start = body.lower().find("<!doctype")
    if start < 0:
        start = body.lower().find("<html")
    if start > 0:
        body = body[start:]
    return body[:ANSWER_CAP]


def shoot(browser, html: str, png: Path) -> None:
    """Render HTML to a PNG through nti67_render.mjs (JavaScript off, all sub-requests aborted; HTML may be untrusted).

    `browser` is unused (kept so callers stay the same); the Node helper starts a fresh Chromium per page.
    """
    src = png.with_suffix(".src.html")
    src.write_text(html, encoding="utf-8")
    env = dict(os.environ, NODE_PATH="/opt/node-tools/node_modules")
    # SECURITY: argument list, no shell (CWE-78); bounded time (CWE-400).
    r = subprocess.run(["node", str(RENDER), str(src), str(png)], capture_output=True, text=True, timeout=120,
                       env=env, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"render failed: {r.stderr[-400:]}")


def text_f1(want: list[str], got: list[str]) -> float:
    """Word-multiset F1 between the original's visible words and the copy's."""
    a, b = collections.Counter(want), collections.Counter(got)
    hit = sum((a & b).values())
    if not hit:
        return 0.0
    p, r = hit / max(1, sum(b.values())), hit / max(1, sum(a.values()))
    return 2 * p * r / (p + r)


def ink_map(png: Path, cols: int = 48, rows: int = 32, ink_share: float = 0.02):
    """Coarse map of where a page has non-background pixels (NTI-98: replaces the grey-difference layout score).

    The background is the page's most common grey level (after 32-level binning); a cell of the cols x rows grid is
    "ink" when more than `ink_share` of its pixels differ from the background by more than 24 grey levels. An empty
    page therefore has no ink, so it cannot out-score a real copy (the NTI-67 flaw: empty white page 0.931).
    Returns a list of 0/1 cells, row-major.
    """
    from PIL import Image  # local import: only needed when scoring

    im = Image.open(png).convert("L")
    w, h = im.size
    px = im.load()
    hist = collections.Counter(px[x, y] // 32 for y in range(0, h, 2) for x in range(0, w, 2))
    bg_bin = hist.most_common(1)[0][0]
    members = [px[x, y] for y in range(0, h, 2) for x in range(0, w, 2) if px[x, y] // 32 == bg_bin]
    bg = sorted(members)[len(members) // 2]
    cells = []
    for r in range(rows):
        for c in range(cols):
            x0, x1, y0, y1 = c * w // cols, (c + 1) * w // cols, r * h // rows, (r + 1) * h // rows
            total = ink = 0
            for y in range(y0, y1):
                for x in range(x0, x1):
                    total += 1
                    ink += abs(px[x, y] - bg) > 24
            cells.append(1 if total and ink / total > ink_share else 0)
    return cells


def layout(png_a: Path, png_b: Path) -> float:
    """Layout score over non-background pixels: Dice overlap of the two pages' ink maps, widened by one cell.

    A cell of one page counts as matched when the other page has ink in the same or a neighbouring cell (so a copy
    shifted by a few pixels is not punished). Two empty pages score 1.0, an empty page against a real one scores 0.0.
    """
    cols, rows = 48, 32
    a, b = ink_map(png_a, cols, rows), ink_map(png_b, cols, rows)
    na, nb = sum(a), sum(b)
    if na == 0 and nb == 0:
        return 1.0
    if na == 0 or nb == 0:
        return 0.0

    def near(m, i):
        r, c = divmod(i, cols)
        return any(m[rr * cols + cc] for rr in range(max(0, r - 1), min(rows, r + 2))
                   for cc in range(max(0, c - 1), min(cols, c + 2)))

    hit_a = sum(1 for i, v in enumerate(a) if v and near(b, i))
    hit_b = sum(1 for i, v in enumerate(b) if v and near(a, i))
    return (hit_a + hit_b) / (na + nb)


def elements(want: collections.Counter, got: collections.Counter) -> float:
    """Share of the original's element kinds whose count the copy matches exactly."""
    kinds = [k for k in KINDS if want[k]]
    return sum(1 for k in kinds if got[k] == want[k]) / max(1, len(kinds))


def score(browser, orig_html: str, orig_png: Path, copy_html: str, copy_png: Path) -> dict:
    """Render the copy and return its three scores against the original plus their mean."""
    shoot(browser, copy_html, copy_png)
    o, c = visible(orig_html), visible(copy_html)
    s = {"text_f1": text_f1(o.words, c.words), "layout": layout(orig_png, copy_png),
         "elements": elements(o.kinds, c.kinds)}
    s["mean"] = sum(s.values()) / 3
    return {k: round(v, 4) for k, v in s.items()}


def ask(runtime: str, model: str, png: Path, max_tokens: int, timeout: int) -> tuple[str, float]:
    """Run the native model on one screenshot (argument list, no shell) and return its answer and seconds."""
    argv = [runtime, "run", model, "--image", str(png), "--prompt", PROMPT, "--max-tokens", str(max_tokens),
            "--temp", "0", "--json"]
    t0 = time.monotonic()
    # SECURITY: argument list (CWE-78); bounded time (CWE-400).
    out = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    secs = time.monotonic() - t0
    if out.returncode != 0:
        raise RuntimeError(f"nexus-runtime failed ({out.returncode}): {out.stderr[-400:]}")
    text = out.stdout
    try:
        text = json.loads(out.stdout).get("text", out.stdout)
    except json.JSONDecodeError:
        pass
    return text, secs


def main() -> int:
    """Run the study; see the module header. Exit 0 when every page was scored."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", help="path to the nexus-runtime binary (not needed with --rescore)")
    ap.add_argument("--model", help="native vision model (.nexus) (not needed with --rescore)")
    ap.add_argument("--rescore", metavar="RUN_DIR", help="re-score the recorded answers/*.html of an earlier run "
                    "(with the fixed layout score) instead of calling a model")
    ap.add_argument("--model-name", default="model", help="label for the report")
    ap.add_argument("--pages", default="tests/fixtures/nti67/pages")
    ap.add_argument("--out", required=True)
    ap.add_argument("--max-tokens", type=int, default=1200)
    ap.add_argument("--timeout", type=int, default=3600)
    a = ap.parse_args()
    if not 16 <= a.max_tokens <= 4096:
        ap.error("--max-tokens must be 16..4096")
    if not a.rescore and not (a.runtime and a.model):
        ap.error("--runtime and --model are required unless --rescore is given")

    out = Path(a.out)
    for d in ("shots", "answers"):
        (out / d).mkdir(parents=True, exist_ok=True)
    pages = sorted(Path(a.pages).glob("*.html"))
    if not pages:
        print("no pages found", file=sys.stderr)
        return 2
    rows = []
    browser = None  # rendering goes through the Node helper (see shoot)
    for page in pages:
        name = page.stem
        orig = page.read_text(encoding="utf-8")
        shot = out / "shots" / f"{name}.png"
        shoot(browser, orig, shot)
        words = " ".join(visible(orig).words)
        base_empty = score(browser, orig, shot, "<html><body></body></html>", out / "shots" / f"{name}.empty.png")
        base_text = score(browser, orig, shot, f"<html><body><p>{words}</p></body></html>",
                          out / "shots" / f"{name}.textonly.png")
        if a.rescore:
            # Re-score a recorded answer (an earlier run's answers/NAME.html); no model call.
            prev = Path(a.rescore) / "answers" / f"{name}.html"
            if not prev.is_file():
                print(f"no recorded answer for {name}", file=sys.stderr)
                return 2
            html = prev.read_text(encoding="utf-8")[:ANSWER_CAP]
            answer, secs = html, 0.0
        else:
            answer, secs = ask(a.runtime, a.model, shot, a.max_tokens, a.timeout)
        (out / "answers" / f"{name}.raw.txt").write_text(answer, encoding="utf-8")
        html = extract_html(answer) if not a.rescore else html
        (out / "answers" / f"{name}.html").write_text(html, encoding="utf-8")
        model_score = score(browser, orig, shot, html, out / "shots" / f"{name}.model.png")
        row = {"page": name, "seconds": round(secs, 1), "answer_chars": len(answer), "model": model_score,
               "baseline_empty": base_empty, "baseline_text_only": base_text}
        print(json.dumps(row), flush=True)
        rows.append(row)

    def avg(key: str, part: str) -> float:
        return round(sum(r[key][part] for r in rows) / len(rows), 4)

    summary = {"model": a.model_name, "pages": len(rows), "prompt": PROMPT, "max_tokens": a.max_tokens,
               "mean": {k: {p: avg(k, p) for p in ("text_f1", "layout", "elements", "mean")}
                        for k in ("model", "baseline_empty", "baseline_text_only")},
               "rows": rows}
    (out / "scores.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    lines = [f"NTI-67 screenshot-to-UI study, {a.model_name}, {len(rows)} hand-made pages"]
    for k in ("model", "baseline_text_only", "baseline_empty"):
        m = summary["mean"][k]
        lines.append(f"{k:20s} text_f1={m['text_f1']:.3f} layout={m['layout']:.3f} "
                     f"elements={m['elements']:.3f} mean={m['mean']:.3f}")
    (out / "summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
