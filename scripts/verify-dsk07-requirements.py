#!/usr/bin/env python3
"""UNX-DSK-07 verifier: DR-29 help pages and DR-30 accessibility.

Done-when: DR-29 help pages for every new term (component, role, linked,
packed, trust level); DR-30 every requirement reachable by keyboard and screen
reader, matching the accessibility goal of the redesign.

Checks the glossary help topic, the Tabs ARIA/keyboard wiring, the Help view's
focusable named region, the UI test, and the docs row closure.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
failures = []
passes = []


def check(name, ok, detail=""):
    mark = "PASS" if ok else "FAIL"
    line = f"[{mark}] {name}"
    if detail:
        line += f"  ({detail})"
    print(line)
    if ok:
        passes.append(name)
    else:
        failures.append((name, detail))


def read(rel):
    return (ROOT / rel).read_text()


def main():
    topics = read("claude-ui/src/views/help-topics.ts")
    ui = read("claude-ui/src/components/ui.tsx")
    help_tsx = read("claude-ui/src/views/Help.tsx")

    # 1. DR-29: a glossary help topic exists.
    check("DR-29: a glossary help topic is bundled",
          'id: "glossary"' in topics and "GLOSSARY" in topics)

    # 2. DR-29: the glossary defines every new term.
    glossary_block = topics[topics.find("const GLOSSARY"):topics.find("export const HELP_TOPICS")]
    terms = ["component", "role", "linked", "packed", "trust level"]
    check("DR-29: the glossary defines component, role, linked, packed and trust level",
          all(t.lower() in glossary_block.lower() for t in terms),
          "missing: " + ", ".join(t for t in terms if t.lower() not in glossary_block.lower()) or "all present")

    # 3. DR-29: the glossary ranks the trust levels.
    check("DR-29: the glossary ranks the trust levels (derived, declared, guessed)",
          all(t in glossary_block for t in ["derived", "declared", "guessed"]))

    # 4. DR-30: Tabs renders the ARIA tabs pattern.
    tabs_body = ui[ui.find("export function Tabs"):ui.find("export function", ui.find("export function Tabs") + 10)]
    check("DR-30: Tabs renders the ARIA tabs pattern",
          'role="tablist"' in tabs_body and 'role="tab"' in tabs_body
          and "aria-selected" in tabs_body)

    # 5. DR-30: Tabs uses a roving tabindex.
    check("DR-30: Tabs uses a roving tabindex",
          "tabIndex" in tabs_body and "? 0 : -1" in tabs_body)

    # 6. DR-30: Tabs wires arrow-key navigation.
    check("DR-30: Tabs wires arrow-key navigation (WCAG 2.1.1)",
          "onKeyDown" in tabs_body and "ArrowRight" in tabs_body
          and "ArrowLeft" in tabs_body and '"Home"' in tabs_body and '"End"' in tabs_body
          and ".focus()" in tabs_body)

    # 7. DR-30: the Help article is a focusable named region.
    check("DR-30: the Help article is a focusable named region",
          "tabIndex={0}" in help_tsx and "aria-label" in help_tsx
          and 'aria-label="Help topics"' in help_tsx)

    # 8. The UI test pins the contract.
    r = subprocess.run(
        ["npx", "tsx", "--import", "./tests/support/register.mjs", "--test", "tests/help-a11y.test.ts"],
        capture_output=True, text=True, cwd=ROOT / "claude-ui",
    )
    out = (r.stdout or "") + (r.stderr or "")
    check("the UI test pins the DR-29/DR-30 contract",
          "# pass 6" in out and "# fail 0" in out,
          out.strip().splitlines()[-1] if out.strip() else "no output")

    # 9. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-DSK-07`")), "")
    check("page-09 :275 closes UNX-DSK-07 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-DSK-07",
          "UNX-DSK-07" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-DSK-07 closure",
          "UNX-DSK-07" in ch and ("help" in ch.lower() or "accessib" in ch.lower()))

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
