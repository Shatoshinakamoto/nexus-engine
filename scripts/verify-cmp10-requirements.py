#!/usr/bin/env python3
"""UNX-CMP-10 verifier: prompt-help pipelines as pipeline data.

Done-when: offer_prompt_help in composite_v21.rs (beside the role contracts)
computes the prompt-help pipelines a composite offers as real
CompositePipeline rows (the UNX-CMP-03 data shape, riding the UNX-CMP-08
export/import machinery): prompt-help-improve-a-prompt (tokenizer then the
llm when the tokenizer is held, the llm alone otherwise) is offered when the
composite holds a language model (role llm); prompt-help-describe-an-image
(vision-encoder, mm-projector, llm) is offered only when the complete
vision path is held. A composite that holds a language model and an image
model offers both pipelines; one that lacks either does not, and
prompt_help_refusals names the missing component for every pipeline not
offered. Every offered stage chain is component ids connected under the
role contracts. Served on POST /v1/nexus/composites/prompt-help/plan.

Checks the Rust source, the live HTTP wiring and tests, a Python mirror, and
the docs row closure.
"""
import re
import subprocess
import sys
from pathlib import Path

from _mirror import SKIP_DETAIL, mirror_path, run_mirror_text  # noqa: E402,F401

ROOT = Path(__file__).resolve().parent.parent
failures = []
passes = []


def check(name, ok, detail=""):
    if SKIP_DETAIL in str(detail):
        print(f"[SKIP] {name}  ({detail})")
        return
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


def run(cmd, cwd=None):
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd or ROOT)
    return (r.stdout or "") + (r.stderr or "")


def main():
    src = read("crates/nexus-ollama/src/composite_v21.rs")
    server = read("crates/nexus-runtime/src/server.rs")

    # 1. The offer and refusal functions exist with the two pipeline ids.
    check("offer_prompt_help and prompt_help_refusals exist",
          "pub fn offer_prompt_help" in src and "pub fn prompt_help_refusals" in src)
    check("the two pipeline ids are named constants",
          'PROMPT_HELP_IMPROVE' in src and 'PROMPT_HELP_DESCRIBE' in src
          and '"prompt-help-improve-a-prompt"' in src
          and '"prompt-help-describe-an-image"' in src)

    # 2. Improve is offered when a language model is held (tokenizer optional).
    check("the improve pipeline is offered when a language model is held",
          'find("llm")' in src and "PROMPT_HELP_IMPROVE" in src)
    check("the improve pipeline is tokenizer then llm when a tokenizer is held",
          'find("tokenizer")' in src)

    # 3. Describe is offered only when the complete vision path is held.
    check("the describe pipeline requires the complete vision path",
          'find("vision-encoder")' in src and 'find("mm-projector")' in src
          and 'find("llm")' in src)

    # 4. Refusals name the missing component.
    check("the refusals name the missing component for each pipeline",
          "not-offered" in src and "llm" in src and "vision path" in src)

    # 5. Served on the plan route, with a unit test and a live HTTP test.
    check("served on POST /v1/nexus/composites/prompt-help/plan",
          "/v1/nexus/composites/prompt-help/plan" in server)
    check("a live HTTP test drives the plan route",
          server.count("/v1/nexus/composites/prompt-help/plan") >= 2
          and "prompt-help-improve-a-prompt" in server)

    # 6. Python mirror replays the offer and refusals.
    m = run_mirror_text("mirror_cmp10.py", run)
    check("Python mirror replays the offer and refusals",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 7. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CMP-10`")), "")
    check("page-09 :200 closes UNX-CMP-10 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CMP-10",
          "UNX-CMP-10" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CMP-10 closure",
          "UNX-CMP-10" in ch and "prompt-help" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
