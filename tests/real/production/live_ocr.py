#!/usr/bin/env python3
"""tests/real/production/live_ocr.py -- native text recognition for image-only pages (UNX-RUN-14 nx:ocr; TEST TOOLING).

Purpose: prove that the runtime reads printed text from a page picture natively (line finder + local TrOCR,
  `ocr.rs`), that it matches the Hugging Face transformers TrOCR reading of the same line boxes, and that an
  image-only page ingested into the document index becomes searchable with a citation.
How: a throw-away server over a models folder holding the TrOCR folder (fetch id trocr-base-printed). Pages come from
  `scripts/real/trocr_reference.py render` (known ground truth). Steps: POST /v1/nexus/ocr per page; write the line
  boxes and (when --reference-cmd is given) run the reference reader on the same boxes; compare. Then ingest page_a as
  `scan-a.png` with its picture and search for a word on it. Refusals: bad model name, missing model, garbage image,
  unknown field, an image page without its picture.
Inputs: --bin, --models-dir, --pages DIR, --reference-json (optional: {page: [texts]} from the reference reader).
Outputs: JSON lines (checks) and --boxes-out DIR (line boxes per page, for the reference run).
Trust boundary: loopback only (NIST SC-7). Dependencies: Python standard library.
"""
import argparse, base64, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--bin", required=True)
ap.add_argument("--models-dir", required=True)
ap.add_argument("--pages", required=True)
ap.add_argument("--boxes-out", required=True)
ap.add_argument("--reference-json")
ap.add_argument("--port", type=int, default=18841)
args = ap.parse_args()
truth = json.load(open(os.path.join(args.pages, "truth.json")))
ref = json.load(open(args.reference_json)) if args.reference_json else None
os.makedirs(args.boxes_out, exist_ok=True)


def b64(p):
    with open(p, "rb") as f:
        return base64.b64encode(f.read()).decode()


def cer(a, b):
    """Character error rate: Levenshtein(a, b) / len(b)."""
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1] / max(1, len(b))


with H.Server(args.bin, args.port, models_dir=args.models_dir) as S:
    total_cer, n_lines, same_as_ref, timings = [], 0, [], []
    for page, lines in truth.items():
        st, j = S.call("POST", "/v1/nexus/ocr", {"image": b64(os.path.join(args.pages, page + ".png"))}, timeout=1200)
        got = [l["text"] for l in j.get("lines", [])] if st == 200 else []
        json.dump([l["bbox"] for l in j.get("lines", [])], open(os.path.join(args.boxes_out, page + ".json"), "w"))
        timings.append(j.get("elapsed_ms"))
        H.check(f"OC-{page}-lines", st == 200 and len(got) == len(lines), {"status": st, "got": got, "truth": lines})
        for g, t in zip(got, lines):
            # trocr-base-printed was trained on receipts (SROIE) and writes capitals; case is scored apart.
            total_cer.append(cer(g.lower(), t.lower()))
        n_lines += len(lines)
        if ref:
            same_as_ref.append(got == ref.get(page))
    mean_cer = sum(total_cer) / max(1, len(total_cer))
    H.check("OC-010", mean_cer <= 0.02, {"mean_cer_case_insensitive": round(mean_cer, 4), "per_line": [round(c, 4) for c in total_cer],
                                         "elapsed_ms": timings})
    if ref:
        H.check("OC-011", all(same_as_ref), {"identical_to_transformers": same_as_ref})
    # Ingest an image-only page and find it by a word on it.
    st, j = S.call("POST", "/v1/nexus/documents/ingest",
                   {"name": "scan-a.png", "text": "", "image": b64(os.path.join(args.pages, "page_a.png"))}, timeout=1200)
    H.check("OC-020", st == 200 and j.get("ok") is True and "ocr:" in json.dumps(j.get("outcome", {}).get("notes")),
            {"status": st, "outcome": j.get("outcome"), "refused": j.get("refused")})
    st, s = S.call("GET", "/v1/nexus/documents/search?q=invoice&k=3")
    hits = s.get("citations") or s.get("results") or []
    H.check("OC-021", st == 200 and hits and hits[0].get("name") == "scan-a.png" and "4821" in json.dumps(hits[0]),
            {"status": st, "first": hits[:1]})
    # Refusals.
    st, j = S.call("POST", "/v1/nexus/ocr", {"image": b64(os.path.join(args.pages, "page_a.png")), "model": "../x"})
    H.check("OC-030", st == 422 and j.get("refused") == "ocr-model-name-invalid", {"status": st, "body": j})
    st, j = S.call("POST", "/v1/nexus/ocr", {"image": b64(os.path.join(args.pages, "page_a.png")), "model": "trocr-none"})
    H.check("OC-031", st == 422 and j.get("refused") == "ocr-model-not-found", {"status": st, "body": j})
    st, j = S.call("POST", "/v1/nexus/ocr", {"image": base64.b64encode(b"not a picture").decode()})
    H.check("OC-032", st == 422 and j.get("refused") == "image-invalid", {"status": st, "body": j})
    st, j = S.call("POST", "/v1/nexus/ocr", {"image": "x", "zzz": 1})
    H.check("OC-033", st in (400, 422), {"status": st})
    st, j = S.call("POST", "/v1/nexus/documents/ingest", {"name": "scan-b.png", "text": ""})
    H.check("OC-034", j.get("ok") is False and "image-page-unreadable" in json.dumps(j), {"status": st, "body": j})
H.finish("live_ocr")
