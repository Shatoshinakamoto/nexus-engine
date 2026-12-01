#!/usr/bin/env python3
"""scripts/real/fetch_wikitext_eval.py -- evaluation text for the Neuro-Synaptic quality tests (TEST TOOLING).

Purpose: the NNS perplexity tables (docs/roadmap/NEURO-SYNAPTIC-PLAN.md, sections 7.8 and 7.9) need a longer held-out
text than the 199-token passage built into the tests. This script fetches the first 600 rows of the WikiText-2 raw
*test* split (Salesforce/wikitext on Hugging Face, CC BY-SA 4.0) through the public datasets-server JSON API, keeps
paragraphs of 40 words or more, undoes WikiText's tokenised spacing, and writes one paragraph per line. It prints the
SHA-256 of the output so two machines (cloud and the owner's PC) can confirm they evaluate the same text.

Where it fits: scripts/real/. Read by nobody in the product; the file it writes is passed to
`crates/nexus-runtime/tests/nns_moe.rs` with NEXUS_NNS_EVAL_FILE. The text is never committed (licence: CC BY-SA 4.0,
attribution "WikiText-2, Merity et al. 2016, from Wikipedia"; used for measurement only).

Inputs / trust boundary: JSON from https://datasets-server.huggingface.co (untrusted). Only the `rows[].row.text`
strings are read; they are treated as plain text, never executed or evaluated. Output: OUT.txt (UTF-8, LF endings).

Security controls:
- Fixed https host and query; TLS verification stays on (urllib default context, NIST SC-8). No shell, no eval.
- json.load parses data only (CWE-502 n/a). Response size is capped per request (CWE-400).
- The output path is given by the operator; the script refuses to overwrite an existing file.

Dependencies: Python 3.9+ standard library only (chosen so the owner's PC needs no installs).
Usage: python -I scripts/real/fetch_wikitext_eval.py OUT.txt
Expected SHA-256 (2026-12-01): 477569f249f28ed3da949792e7e38e0bf627541ec8ed8e186d9061bc33db37ef (248 paragraphs).
"""
import hashlib
import json
import os
import re
import sys
import urllib.request

URL = ("https://datasets-server.huggingface.co/rows?dataset=Salesforce/wikitext"
       "&config=wikitext-2-raw-v1&split=test&offset={o}&length=100")
MAX_RESPONSE_BYTES = 8 << 20  # SECURITY: one page of 100 rows is about 30 KB; cap reads (CWE-400).


def clean(line: str) -> str:
    """Undo WikiText's spacing (" @-@ " -> "-", space before punctuation) on one paragraph."""
    line = line.replace(" @-@ ", "-").replace(" @,@ ", ",").replace(" @.@ ", ".")
    line = re.sub(r" ([,.;:!?)\]'])", r"\1", line)
    line = re.sub(r"([(\[]) ", r"\1", line)
    return line.replace(" 's", "'s").replace("n 't", "n't")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__.strip().splitlines()[-2], file=sys.stderr)
        return 2
    out_path = sys.argv[1]
    # SECURITY: never overwrite an existing file (operator mistakes stay recoverable).
    if os.path.exists(out_path):
        print("output exists; choose a new name", file=sys.stderr)
        return 2
    out = []
    for offset in range(0, 600, 100):
        with urllib.request.urlopen(URL.format(o=offset), timeout=60) as r:
            raw = r.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            print("response too large", file=sys.stderr)
            return 1
        for row in json.loads(raw)["rows"]:
            text = str(row["row"]["text"]).strip()
            # Headings ("= Title =") and short lines are dropped; only full paragraphs are kept.
            if not text or text.startswith("=") or len(text.split()) < 40:
                continue
            out.append(clean(text))
    data = "\n".join(out).encode("utf-8")
    with open(out_path, "xb") as f:  # "x": fails if the file appeared meanwhile (TOCTOU, CWE-367)
        f.write(data)
    print(len(out), "paragraphs", len(data), "bytes", "sha256", hashlib.sha256(data).hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main())
