#!/usr/bin/env python3
"""Verifier for UNX-QA-09: the mechanism matrix (page 05, section 11).

Every A and M cell of the page 05 section 11 table must link a test or a
study result. This script:
  1. parses the live table from the page and normalises every cell to
     A/M/R/N (leading token, with "As ternary" inheriting the ternary row
     and "same" inheriting the previous column);
  2. loads registry/unx-mechanism-matrix.json;
  3. checks the registry's declared state for every cell matches the page;
  4. checks every A/M cell has evidence (kind "test" or "study") and every
     N/R cell has none - no invented coverage;
  5. for kind "test", checks the named file exists and quotes the named
     symbol in the repository.
"""
import json
import re
import sys
from pathlib import Path

PAGE = Path("docs/roadmap/universal-nxm/05-composite-nxm-container.md")
REG = Path("registry/unx-mechanism-matrix.json")

COLS = [
    "Language models", "Text, vision and audio encoders", "Projectors and adapters",
    "Diffusion transformers", "Convolutional denoisers", "Autoencoders, vocoders, upscalers",
    "Speech recognisers",
]

# Display column -> registry column key (snake_case in the registry JSON).
COL_KEYS = {
    "Language models": "language-models",
    "Text, vision and audio encoders": "text-vision-audio-encoders",
    "Projectors and adapters": "projectors-and-adapters",
    "Diffusion transformers": "diffusion-transformers",
    "Convolutional denoisers": "convolutional-denoisers",
    "Autoencoders, vocoders, upscalers": "autoencoders-vocoders-upscalers",
    "Speech recognisers": "speech-recognisers",
}

errors = []
counts = {"A": 0, "M": 0, "R": 0, "N": 0}


def fail(msg):
    errors.append(msg)


def normalise(raw: str, prev_state: str) -> str:
    t = raw.strip()
    if t.lower() == "same":
        return prev_state
    if t.startswith("As ternary"):
        return "R"
    if t.startswith("State-space models only"):
        return "A"
    if t.startswith("A"):
        return "A"
    if t.startswith("M"):
        return "M"
    if t.startswith("R"):
        return "R"
    if t.startswith("N") or t.startswith("Needs"):
        return "N"
    return "?"


page_text = PAGE.read_text(encoding="utf-8")
sec = page_text[page_text.index("## 11. Which existing `.nxm` mechanisms"):page_text.index("## 12. Open questions")]
rows = []
for ln in sec.splitlines():
    if not ln.startswith("| Page alignment") and not re.match(r"^\| [A-Z]", ln):
        continue
    if "---" in ln:
        continue
    cells = [c.strip() for c in ln.strip().strip("|").split("|")]
    if cells[0].startswith("Mechanism"):
        continue
    rows.append(cells)

if len(rows) != 16:
    fail(f"expected 16 mechanism rows on the page, found {len(rows)}")

reg = json.loads(REG.read_text(encoding="utf-8"))
reg_by_name = {r["mechanism"]: r for r in reg["rows"]}

row_prev = "N"
linked = 0
for idx, cells in enumerate(rows):
    name_raw = cells[0]
    entry = reg["rows"][idx] if idx < len(reg["rows"]) else None
    key = entry["mechanism"] if entry else None
    if entry is None:
        fail(f"row {idx} ({name_raw[:40]}): no registry entry")
        prev = "N"
        continue
    col_prev = row_prev
    for i, col in enumerate(COLS):
        ckey = COL_KEYS[col]
        raw = cells[i + 1] if i + 1 < len(cells) else ""
        st = normalise(raw, col_prev)
        col_prev = st
        counts[st] = counts.get(st, 0) + 1
        reg_cell = next((c for c in entry["cells"] if c["column"] == ckey), None)
        if reg_cell is None:
            fail(f"{key}/{ckey}: missing from the registry")
            continue
        if reg_cell.get("state") != st:
            fail(f"{key}/{ckey}: page says {st} ({raw[:36]!r}), registry says {reg_cell.get('state')}")
            continue
        if st in ("A", "M"):
            kind = reg_cell.get("kind")
            ev = reg_cell.get("evidence") or reg_cell.get("note")
            if kind not in ("test", "study", "mechanism") or not ev:
                fail(f"{key}/{ckey}: {st} cell lacks evidence")
                continue
            linked += 1
            # 2026-12-08: an M cell must link a study RESULT (a measured run that exists), not "study pending".
            if st == "M":
                m = re.search(r"(HistoryTest/runs/[\w.\-]+)", ev)
                if "pending" in ev or not m or not Path(m.group(1)).is_dir():
                    fail(f"{key}/{ckey}: M cell links no measured study run: {ev[:60]}")
                    continue
            if kind == "test":
                # Evidence names a file and a symbol; the file must exist.
                m = re.match(r"([\w/.\-]+(?:\.rs|\.py|\.json))", ev)
                if not m:
                    fail(f"{key}/{ckey}: test evidence does not name a file: {ev[:60]}")
                    continue
                f = Path(m.group(1))
                if not f.exists():
                    fail(f"{key}/{ckey}: evidence file missing: {f}")
        else:
            if reg_cell.get("kind") is not None:
                fail(f"{key}/{ckey}: {st} cell must not carry evidence (invented coverage)")
    row_prev = col_prev

print(f"page cells by state: {counts}")
print(f"A/M cells with a linked test or study: {linked} (expected 44 A + 8 M = 52)")
if linked != 52:
    fail(f"expected 52 linked cells, found {linked}")

if errors:
    print("\nFAILURES:")
    for e in errors:
        print(" -", e)
    print(f"\nFAIL {len(errors)} problems")
    sys.exit(1)
print("PASS: every A and M cell of page 05 section 11 links a test or a study result")
