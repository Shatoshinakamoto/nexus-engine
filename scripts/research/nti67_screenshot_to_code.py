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
#               - layout: 1 - mean absolute grey-level difference of the two screenshots at 64 x 43 (0..1);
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
# Dependencies: Playwright (pre-installed in the cloud image) and Pillow (already used by other research scripts);
#               no new package.
# =============================================================================
"""NTI-67 screenshot-to-UI-code study harness. See the header for what it measures and how it is secured."""

from __future__ import annotations

import argparse
import collections
import json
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
    """Render HTML to a PNG with JavaScript off and all sub-requests aborted (the HTML may be untrusted)."""
    ctx = browser.new_context(viewport={"width": WIDTH, "height": HEIGHT}, java_script_enabled=False,
                              device_scale_factor=1)
    try:
        page = ctx.new_page()
        # SECURITY: abort every request the page makes (images, fonts, CSS, beacons): no network from model HTML
        # (CWE-918) and no dependence on the outside world for the score.
        page.route("**/*", lambda route: route.abort())
        page.set_content(html, wait_until="load", timeout=15000)
        page.screenshot(path=str(png), clip={"x": 0, "y": 0, "width": WIDTH, "height": HEIGHT})
    finally:
        ctx.close()


def text_f1(want: list[str], got: list[str]) -> float:
    """Word-multiset F1 between the original's visible words and the copy's."""
    a, b = collections.Counter(want), collections.Counter(got)
    hit = sum((a & b).values())
    if not hit:
        return 0.0
    p, r = hit / max(1, sum(b.values())), hit / max(1, sum(a.values()))
    return 2 * p * r / (p + r)


def layout(png_a: Path, png_b: Path) -> float:
    """1 - mean |grey difference| of the two screenshots shrunk to 64 x 43 (coarse layout and colour blocks)."""
    from PIL import Image  # local import: only needed when scoring

    size = (64, 43)
    a = Image.open(png_a).convert("L").resize(size, Image.BILINEAR)
    b = Image.open(png_b).convert("L").resize(size, Image.BILINEAR)
    diff = sum(abs(x - y) for x, y in zip(a.getdata(), b.getdata())) / (size[0] * size[1] * 255.0)
    return 1.0 - diff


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
    ap.add_argument("--runtime", required=True, help="path to the nexus-runtime binary")
    ap.add_argument("--model", required=True, help="native vision model (.nexus)")
    ap.add_argument("--model-name", default="model", help="label for the report")
    ap.add_argument("--pages", default="tests/fixtures/nti67/pages")
    ap.add_argument("--out", required=True)
    ap.add_argument("--max-tokens", type=int, default=1200)
    ap.add_argument("--timeout", type=int, default=3600)
    a = ap.parse_args()
    if not 16 <= a.max_tokens <= 4096:
        ap.error("--max-tokens must be 16..4096")

    from playwright.sync_api import sync_playwright

    out = Path(a.out)
    for d in ("shots", "answers"):
        (out / d).mkdir(parents=True, exist_ok=True)
    pages = sorted(Path(a.pages).glob("*.html"))
    if not pages:
        print("no pages found", file=sys.stderr)
        return 2
    rows = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            for page in pages:
                name = page.stem
                orig = page.read_text(encoding="utf-8")
                shot = out / "shots" / f"{name}.png"
                shoot(browser, orig, shot)
                words = " ".join(visible(orig).words)
                base_empty = score(browser, orig, shot, "<html><body></body></html>", out / "shots" / f"{name}.empty.png")
                base_text = score(browser, orig, shot, f"<html><body><p>{words}</p></body></html>",
                                  out / "shots" / f"{name}.textonly.png")
                answer, secs = ask(a.runtime, a.model, shot, a.max_tokens, a.timeout)
                (out / "answers" / f"{name}.raw.txt").write_text(answer, encoding="utf-8")
                html = extract_html(answer)
                (out / "answers" / f"{name}.html").write_text(html, encoding="utf-8")
                model_score = score(browser, orig, shot, html, out / "shots" / f"{name}.model.png")
                row = {"page": name, "seconds": round(secs, 1), "answer_chars": len(answer), "model": model_score,
                       "baseline_empty": base_empty, "baseline_text_only": base_text}
                print(json.dumps(row), flush=True)
                rows.append(row)
        finally:
            browser.close()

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
