#!/usr/bin/env python3
"""NTI-135 gate scorer.

Reads the `nexus explain --json --summarize` outputs in DIR and reports per commit:
- file coverage: text files (not binary, with hunks, at most 40) that got a non-empty summary;
- symbol coverage: changed symbols (outline) that got a sentence;
- grounding re-check: every kept sentence's code-like words must appear in the change (an independent Python
  re-implementation of explain_summary::code_words; any violation fails the gate);
- the overall paragraph is present.
Accuracy is graded by reading each kept sentence against the diff (grades.json, written separately).

Security: reads local JSON only; no network, no execution of content.
"""
import json
import re
import sys
from pathlib import Path

EXT = {"rs", "py", "ts", "tsx", "js", "mjs", "jsx", "go", "md", "toml", "json", "yml", "yaml", "lock", "css",
       "html", "sh", "c", "h", "cpp", "java", "kt", "rb", "txt"}


def code_words(sentence):
    out = re.findall(r"`([^`]+)`", sentence)
    plain = re.sub(r"`[^`]*`", " ", sentence)
    for raw in re.split(r"[\s,;\"'\[\]{}]+", plain):
        w = raw.strip(".:!?()*")
        call = raw.rstrip(".,:;!?").endswith("()")
        w = w[:-2] if w.endswith("()") else w
        if re.fullmatch(r"[A-Z]{2,}-\d[A-Za-z0-9-]*", w):
            out.append(w)
            continue
        if "." in w:
            stem, ext = w.rsplit(".", 1)
            if stem and ext in EXT and re.fullmatch(r"[A-Za-z0-9_\-/.]+", stem):
                out.append(w)
                continue
        if len(w) < 3 or not re.match(r"[A-Za-z_]", w) or not re.fullmatch(r"[A-Za-z0-9_:]+", w):
            continue
        if "_" in w or "::" in w or re.search(r"[a-z][A-Z]", w) or call:
            out.append(w)
    return out


def sentences(text):
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n", text) if s.strip()]


def ok(word, corpus):
    word = word.removesuffix("()")
    last = word.rsplit("::", 1)[-1]
    return word in corpus or (len(last) >= 3 and last in corpus)


def main(d):
    report = {}
    for f in sorted(Path(d).glob("*.json")):
        j = json.loads(f.read_text())
        changes = {c["path"]: c for c in j["changes"]["files"]}
        s = j["summary"]
        text_files = [c for c in j["changes"]["files"] if c["status"] != "binary" and c["text"]][:40]
        summed = {x["path"]: x for x in s["files"]}
        files_ok = sum(1 for c in text_files if summed.get(c["path"], {}).get("text"))
        sym_total = sum(1 for m in j["symbols"] if m["path"] in summed)
        sym_ok = sum(len(x["symbols"]) for x in s["files"])
        all_corpus = "\n".join(p + "\n" + c["text"] for p, c in changes.items()) + "\n" + "\n".join(
            m["handle"] for m in j["symbols"])
        bad = []
        for x in s["files"]:
            names = "\n".join(m["handle"] for m in j["symbols"] if m["path"] == x["path"])
            corpus = x["path"] + "\n" + names + "\n" + changes.get(x["path"], {}).get("text", "")
            for t in [x["text"]] + [y["text"] for y in x["symbols"]]:
                for sen in sentences(t):
                    miss = [w for w in code_words(sen) if not ok(w, corpus)]
                    if miss:
                        bad.append({"path": x["path"], "sentence": sen, "missing": miss})
        for sen in sentences(s["overall"]):
            miss = [w for w in code_words(sen) if not ok(w, all_corpus)]
            if miss:
                bad.append({"path": "(overall)", "sentence": sen, "missing": miss})
        report[f.stem] = {
            "text_files": len(text_files), "files_summarized": files_ok,
            "symbols_in_summarized_files": sym_total, "symbols_with_sentence": sym_ok,
            "overall_present": bool(s["overall"]), "calls": s["calls"], "failed_calls": s["failed_calls"],
            "dropped": s["dropped"], "dropped_text": s["dropped_text"], "grounding_violations": bad,
            "not_summarized": s["not_summarized"],
        }
    print(json.dumps(report, indent=1))
    tf = sum(r["text_files"] for r in report.values())
    fs = sum(r["files_summarized"] for r in report.values())
    st = sum(r["symbols_in_summarized_files"] for r in report.values())
    so = sum(r["symbols_with_sentence"] for r in report.values())
    v = sum(len(r["grounding_violations"]) for r in report.values())
    print(f"TOTAL files {fs}/{tf} = {100 * fs / max(tf, 1):.1f}%  symbols {so}/{st} = {100 * so / max(st, 1):.1f}%  "
          f"grounding violations {v}")


if __name__ == "__main__":
    main(sys.argv[1])
