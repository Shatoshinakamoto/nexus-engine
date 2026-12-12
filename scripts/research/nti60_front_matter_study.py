#!/usr/bin/env python3
"""NTI-60 study: structured-field front matter for converted documents - rules vs a local model.

Purpose
    Plan row NTI-60: after `nexus-docconv` turns a file into Markdown, NEXUS could add YAML front matter with
    structured fields (title, authors, date, document type, organisation, language), the idea MarkItDown takes from
    Azure Content Understanding - but with a LOCAL model only. Gate: field accuracy on a fixture set. This script
    measures three extractors on the same fixtures:
        rules    deterministic patterns (first heading, labelled lines, date grammar, keyword type table)
        model    a local model on a loopback OpenAI-compatible NEXUS runtime, JSON answer, temperature 0
        hybrid   the model's answer, but every value must be grounded in the text (found verbatim, or a date that
                 parses from a span of the text); ungrounded values fall back to the rules value
    Build only what measures better (owner rule): the write-up compares accuracy and the hallucination rate.

    Fixture set (self-made, seeded, reproducible): Markdown in the shape the converters emit (headings, labelled
    lines, tables, signatures) for ten document types in four languages. Each has ground truth for six fields;
    some fields are deliberately absent (truth null) so made-up values are counted. Bodies carry distractor dates,
    names and organisations so the first match is not always right.

Inputs
    make  --out DIR [--n 48] [--seed 60]        writes DIR/NNN.md + DIR/truth.jsonl (files created with mode "x")
    run   --fixtures DIR --method rules|model|hybrid [--endpoint URL --model NAME] --out FILE.jsonl
          [--reuse MODEL.jsonl]  hybrid only: take the model answers from an earlier `model` run (temperature 0,
          so the same answers) instead of asking again
    score --fixtures DIR --pred FILE.jsonl...   prints per-method, per-field accuracy + hallucinations as JSON
    all   --work DIR --heldout DIR --endpoint URL --model NAME --out FILE.json
          makes the synthetic set in DIR/synthetic, runs all three methods on it and on the hand-written held-out
          set, and writes both score reports to FILE.json (the HistoryTest entry point)

Outputs
    JSONL predictions (one object per fixture) and a JSON score report on stdout.

Security
    The endpoint must be loopback (127.0.0.1 / ::1 / localhost): document text never leaves the machine (NIST
    SC-7, plan rule "local model only"). Model output is parsed with json.loads only (no eval, CWE-95), size-capped
    (CWE-400), and each field is validated against an allow-list shape before it is scored; fixture text is
    synthetic (no personal data, no secrets). Files are written with mode "x" so nothing is overwritten.

Dependencies
    Python 3.10+ standard library only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import random
import re
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

FIELDS = ["title", "authors", "date", "doc_type", "organization", "language"]
DOC_TYPES = ["memo", "letter", "report", "invoice", "minutes", "paper", "press_release", "policy", "manual",
             "other"]
LANGS = ["en", "de", "fr", "es"]
MAX_ANSWER = 16_384  # SECURITY: cap the model answer we parse (CWE-400)

# ---------------------------------------------------------------- fixture generation (synthetic data only)
PEOPLE = ["Ana Ruiz", "Tomas Berg", "Mei Lin", "Olu Adeyemi", "Priya Nair", "Jonas Keller", "Claire Dubois",
          "Sven Holm", "Lucia Ferri", "Hana Sato", "Diego Morales", "Ingrid Vik", "Marek Nowak", "Sara Cohen"]
ORGS = ["Northwind Robotics", "Bluefield Water Authority", "Orchid Health Clinic", "Granite Logistics GmbH",
        "Lumen Labs", "Harbor City Council", "Vela Insurance SA", "Cedar Valley School District"]
TOPICS = ["warehouse automation", "water quality testing", "patient intake", "fleet maintenance",
          "battery recycling", "street lighting", "claims handling", "remote learning"]
MONTHS = {"en": ["January", "February", "March", "April", "May", "June", "July", "August", "September",
                 "October", "November", "December"],
          "de": ["Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August", "September", "Oktober",
                 "November", "Dezember"],
          "fr": ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre",
                 "novembre", "décembre"],
          "es": ["enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre",
                 "noviembre", "diciembre"]}


def fmt_date(d: dt.date, lang: str, style: int) -> str:
    """Render a date in one of several human styles (style picks the form) for language `lang`."""
    m = MONTHS[lang][d.month - 1]
    if lang == "en":
        return [f"{d.day} {m} {d.year}", f"{m} {d.day}, {d.year}", d.isoformat(),
                f"{d.month:02d}/{d.day:02d}/{d.year}" if d.day > 12 else f"{m} {d.day}, {d.year}"][style % 4]
    if lang == "de":
        return [f"{d.day}. {m} {d.year}", f"{d.day:02d}.{d.month:02d}.{d.year}"][style % 2]
    return f"{d.day} {m} {d.year}" if lang == "fr" else f"{d.day} de {m} de {d.year}"


def rand_date(r: random.Random) -> dt.date:
    """A date in 2023-2026, day chosen so US-style dates are never ambiguous when that style is used."""
    return dt.date(r.randint(2023, 2026), r.randint(1, 12), r.randint(13, 28))


def make_doc(i: int, r: random.Random) -> tuple[str, dict]:
    """Build one fixture: returns (markdown, truth). Truth fields may be None when the document lacks them."""
    lang = "en" if i % 6 not in (1, 3, 5) else ["de", "fr", "es"][(i // 2) % 3]
    kind = DOC_TYPES[i % 9] if i % 12 != 11 else "other"
    org, topic = r.choice(ORGS), r.choice(TOPICS)
    authors = r.sample(PEOPLE, r.choice([1, 1, 2]))
    d = rand_date(r)
    other_d = rand_date(r)
    other_org = r.choice([o for o in ORGS if o != org])
    other_person = r.choice([p for p in PEOPLE if p not in authors])
    ds, ods = fmt_date(d, lang, i), fmt_date(other_d, lang, i + 1)
    drop = r.random()
    has_date, has_author, has_org = drop > 0.15, (drop < 0.85 or kind == "letter"), not (0.4 < drop < 0.5)
    t = {"title": None, "authors": authors if has_author else [], "date": d.isoformat() if has_date else None,
         "doc_type": kind, "organization": org if has_org else None, "language": lang}
    L: list[str] = []
    if lang == "en":
        title = {"memo": f"Memo: {topic.title()} Changes", "letter": None, "report": f"{topic.title()} Annual Report",
                 "invoice": f"Invoice INV-{1000 + i}", "minutes": f"Minutes of the {topic.title()} Working Group",
                 "paper": f"Measuring {topic.title()} Outcomes at Scale",
                 "press_release": f"{org if has_org else 'Company'} Announces New {topic.title()} Programme",
                 "policy": f"{topic.title()} Policy", "manual": f"{topic.title()} Operator Manual",
                 "other": f"Notes on {topic}"}[kind]
        if kind == "letter":
            L += [f"**{org}**" if has_org else "", ds if has_date else "", "", f"Dear {other_person},", "",
                  f"Thank you for your letter of {ods} about {topic}. We reviewed it with {other_org}.", "",
                  "Sincerely,", "", authors[0]]
            t["authors"] = [authors[0]]
        elif kind == "memo":
            L += [f"# {title}", "", f"**To:** {other_person}",
                  f"**From:** {', '.join(authors)}" if has_author else "", f"**Date:** {ds}" if has_date else "",
                  f"**Company:** {org}" if has_org else "", "",
                  f"From {ods} the {topic} rota changes. Questions go to {other_org}."]
        elif kind == "invoice":
            L += [f"# {title}", "", f"{org}" if has_org else "", "", "| Field | Value |", "|---|---|",
                  f"| Invoice date | {ds} |" if has_date else "", f"| Due | {ods} |",
                  f"| Bill to | {other_org} |", "", "| Item | Qty | Price |", "|---|---|---|",
                  f"| {topic} service | 3 | 120.00 |"]
            if has_author:
                L += ["", f"Issued by {authors[0]}"]
                t["authors"] = [authors[0]]
        elif kind == "minutes":
            L += [f"# {title}", "", f"Meeting held on {ds} at {org}." if has_date and has_org else
                  (f"Meeting held on {ds}." if has_date else (f"Meeting held at {org}." if has_org else "")), "",
                  f"Minutes taken by {authors[0]}." if has_author else "", "",
                  f"Present: {other_person}, {', '.join(authors)}", "",
                  f"1. Review of actions from {ods}.", f"2. {other_org} to send the {topic} figures."]
            t["authors"] = [authors[0]] if has_author else []
        elif kind == "paper":
            L += [f"# {title}", "", ", ".join(authors) if has_author else "", f"*{org}*" if has_org else "",
                  ds if has_date else "", "", "## Abstract", "",
                  f"We study {topic} using data collected until {ods}, compared with {other_org} (2021)."]
        elif kind == "press_release":
            L += ["FOR IMMEDIATE RELEASE", "", f"# {title}", "",
                  f"CITY, {ds} - " if has_date else "",
                  f"{org} today announced a {topic} programme." if has_org else f"Today a {topic} programme was announced.",
                  f"\"We are proud of this,\" said {other_person}, partner at {other_org}.", "",
                  f"Media contact: {authors[0]}" if has_author else ""]
            t["authors"] = [authors[0]] if has_author else []
        else:
            L += [f"# {title}", "", f"Author: {' and '.join(authors)}" if has_author else "",
                  f"Organisation: {org}" if has_org else "", f"Effective date: {ds}" if has_date else "",
                  f"Version 3 (previous version {ods})", "", "## Scope", "",
                  f"This document covers {topic}. It replaces guidance from {other_org}."]
        t["title"] = title
    else:
        words = {"de": ("Bericht über", "Verfasst von", "Datum", "Organisation", "Sitzung vom"),
                 "fr": ("Rapport sur", "Rédigé par", "Date", "Organisation", "Réunion du"),
                 "es": ("Informe sobre", "Redactado por", "Fecha", "Organización", "Reunión del")}[lang]
        title = f"{words[0]} {topic}"
        L += [f"# {title}", "", f"{words[1]}: {' / '.join(authors)}" if has_author else "",
              f"{words[2]}: {ds}" if has_date else "", f"{words[3]}: {org}" if has_org else "", "",
              f"{words[4]} {ods} — {other_person}, {other_org}.", "", "## 1", "", f"{topic} ..."]
        t["title"] = title
        # The non-English template is report-shaped whatever slot it took.
        t["doc_type"] = "report" if kind != "other" else "other"
    md = "\n".join(L).replace("\n\n\n", "\n\n").strip() + "\n"
    return md, t


def cmd_make(a) -> int:
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=False)  # SECURITY: never write into an existing folder
    r = random.Random(a.seed)
    with open(out / "truth.jsonl", "x", encoding="utf-8") as tf:
        for i in range(a.n):
            md, t = make_doc(i, r)
            name = f"{i:03d}.md"
            with open(out / name, "x", encoding="utf-8") as f:
                f.write(md)
            tf.write(json.dumps({"file": name, **t}, ensure_ascii=False) + "\n")
    print(json.dumps({"fixtures": a.n, "dir": str(out)}))
    return 0


# ---------------------------------------------------------------- date grammar (shared by rules and grounding)
MONTH_IDX = {m.lower(): i + 1 for lang in MONTHS for i, m in enumerate(MONTHS[lang])}
DATE_RES = [
    (re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b"), lambda m: (int(m[1]), int(m[2]), int(m[3]))),
    (re.compile(r"\b(\d{1,2})\.(\d{1,2})\.(\d{4})\b"), lambda m: (int(m[3]), int(m[2]), int(m[1]))),
    (re.compile(r"\b(\d{1,2})/(\d{1,2})/(\d{4})\b"), lambda m: (int(m[3]), int(m[1]), int(m[2]))),
    (re.compile(r"\b(\d{1,2})\.? (?:de )?([A-Za-zäéû]+) (?:de )?(\d{4})\b"),
     lambda m: (int(m[3]), MONTH_IDX.get(m[2].lower(), 0), int(m[1]))),
    (re.compile(r"\b([A-Za-z]+) (\d{1,2}), (\d{4})\b"), lambda m: (int(m[3]), MONTH_IDX.get(m[1].lower(), 0),
                                                                   int(m[2]))),
]


def dates_in(text: str) -> list[tuple[int, str]]:
    """All (offset, iso) dates in text, in order. Unknown month names are skipped."""
    found = []
    for rx, conv in DATE_RES:
        for m in rx.finditer(text):
            try:
                y, mo, d = conv(m)
                found.append((m.start(), dt.date(y, mo, d).isoformat()))
            except ValueError:
                continue
    return sorted(found)


# ---------------------------------------------------------------- rules extractor
LABEL_DATE = re.compile(r"(?im)^(?:\*\*|\|\s*)?(?:date|datum|fecha|invoice date|effective date)\b[^\n]*")
LABEL_AUTH = re.compile(r"(?im)^(?:\*\*)?(?:from|author|authors|prepared by|verfasst von|rédigé par|redactado por|"
                        r"minutes taken by|media contact|issued by)\s*:?\**\s*:?\s*(.+)$")
LABEL_ORG = re.compile(r"(?im)^(?:\*\*)?(?:company|organisation|organization|organización)\s*:?\**\s*:?\s*(.+)$")
TYPE_WORDS = [("invoice", "invoice"), ("minutes", "minutes"), ("memo", "memo"), ("for immediate release",
              "press_release"), ("abstract", "paper"), ("policy", "policy"), ("manual", "manual"),
              ("dear ", "letter"), ("report", "report"), ("bericht", "report"), ("rapport", "report"),
              ("informe", "report")]
LANG_WORDS = {"de": [" und ", " der ", " vom ", "über", "verfasst"], "fr": [" le ", " du ", " sur ", "rédigé"],
              "es": [" de ", " del ", " sobre ", "redactado"], "en": [" the ", " and ", " of ", " to "]}


def split_people(s: str) -> list[str]:
    s = re.sub(r"[*.]+$", "", s.strip()).strip()
    parts = re.split(r"\s*(?:,| and | / | & )\s*", s)
    return [p for p in parts if re.fullmatch(r"[A-Z][a-zé]+(?: [A-Z][a-zé]+){1,2}", p)]


def rules(md: str) -> dict:
    """Deterministic extractor. Returns the six fields (None / [] when not found)."""
    low = md.lower()
    h1 = re.search(r"(?m)^# (.+)$", md)
    out: dict = {"title": h1[1].strip() if h1 else None}
    m = LABEL_DATE.search(md)
    ds = dates_in(m[0]) if m else []
    if not ds:  # first date in the first five non-empty lines (letter / paper / press-release headers)
        head = "\n".join([ln for ln in md.splitlines() if ln.strip()][:5])
        ds = [x for x in dates_in(head) if "Due" not in head]
    out["date"] = ds[0][1] if ds else None
    authors: list[str] = []
    for m in LABEL_AUTH.finditer(md):
        authors = split_people(m[1])
        if authors:
            break
    if not authors:
        sig = re.search(r"(?is)(?:sincerely|regards),?\s*\n+\s*([^\n]+)", md)
        if sig:
            authors = split_people(sig[1])
    if not authors:  # paper byline: the line right after the title
        lines = [ln for ln in md.splitlines() if ln.strip()]
        if len(lines) > 1 and lines[0].startswith("# "):
            authors = split_people(lines[1]) if "," in lines[1] or len(lines[1].split()) <= 3 else []
    out["authors"] = authors
    m = LABEL_ORG.search(md)
    org = m[1].strip(" *") if m else None
    if not org:
        b = re.search(r"(?m)^\*\*([^*]+)\*\*$|^\*([^*]+)\*$", md)
        org = (b[1] or b[2]).strip() if b else None
    if not org:
        m = re.search(r"(?m)^([A-Z][\w]+(?: [A-Z][\w]+)+(?: GmbH| SA| Ltd)?)\s*$", md)
        org = m[1] if m and not m[1].startswith("FOR ") else None
    if not org:
        m = re.search(r"\b((?:[A-Z][a-z]+ ){1,3}(?:Robotics|Authority|Clinic|GmbH|Labs|Council|SA|District))\b"
                      r" today announced|held on [^\n]* at ([^.\n]+)\.", md)
        org = (m[1] or m[2]).strip() if m else None
    out["organization"] = org
    dtyp = "other"
    for w, k in TYPE_WORDS:
        if w in low:
            dtyp = k
            break
    out["doc_type"] = dtyp
    score = {k: sum(low.count(w) for w in ws) for k, ws in LANG_WORDS.items()}
    if any(c in md for c in "äöüß"):
        score["de"] += 3
    out["language"] = max(score, key=score.get)
    return out


# ---------------------------------------------------------------- model extractor (loopback only)
PROMPT = ("Extract metadata from the document below. Answer with ONE JSON object and nothing else, keys: "
          "title (string or null), authors (list of person names, may be empty), date (the document's own date "
          "as YYYY-MM-DD, or null), doc_type (one of: " + ", ".join(DOC_TYPES) + "), organization (the issuing "
          "organisation or null), language (ISO 639-1 code). Use null when the document does not say.\n\n"
          "DOCUMENT:\n")


def check_loopback(url: str) -> None:
    """SECURITY: refuse any non-loopback endpoint; document text must stay on this machine (NIST SC-7)."""
    host = urllib.parse.urlparse(url).hostname or ""
    if host != "localhost":
        try:
            if not ipaddress.ip_address(host).is_loopback:
                raise ValueError
        except ValueError:
            sys.exit(f"refused: endpoint must be loopback, got {host!r}")


def ask_model(md: str, endpoint: str, model: str) -> tuple[dict, float]:
    body = json.dumps({"model": model, "temperature": 0, "max_tokens": 256,
                       "messages": [{"role": "user", "content": PROMPT + md[:3000]}]}).encode()
    req = urllib.request.Request(endpoint + "/v1/chat/completions", data=body,
                                 headers={"Content-Type": "application/json"})
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=600) as resp:  # loopback only, checked by check_loopback
        raw = resp.read(MAX_ANSWER * 8)
    took = time.time() - t0
    txt = json.loads(raw)["choices"][0]["message"]["content"][:MAX_ANSWER]
    m = re.search(r"\{.*\}", txt, re.S)
    try:
        obj = json.loads(m[0]) if m else {}  # SECURITY: json.loads only, never eval (CWE-95)
    except json.JSONDecodeError:
        obj = {}
    return sanitize(obj if isinstance(obj, dict) else {}), took


def sanitize(o: dict) -> dict:
    """Allow-list each field's shape; anything else becomes None / []."""
    s = lambda v: v.strip()[:300] if isinstance(v, str) and v.strip() and v.strip().lower() != "null" else None
    authors = o.get("authors")
    if isinstance(authors, str):
        authors = [authors]
    authors = [a.strip()[:100] for a in authors if isinstance(a, str) and a.strip()][:10] if isinstance(
        authors, list) else []
    date = s(o.get("date"))
    date = date if date and re.fullmatch(r"\d{4}-\d{2}-\d{2}", date) else None
    dtyp = s(o.get("doc_type"))
    lang = s(o.get("language"))
    return {"title": s(o.get("title")), "authors": authors, "date": date,
            "doc_type": dtyp.lower() if dtyp and dtyp.lower() in DOC_TYPES else "other",
            "organization": s(o.get("organization")),
            "language": lang.lower()[:2] if lang and lang.lower()[:2] in LANGS else None}


def grounded(field: str, value, md: str) -> bool:
    """True if a model value is supported by the text: substring for strings/names, a parsed date for dates."""
    norm = lambda x: re.sub(r"[\s*#]+", " ", x).strip().lower()
    body = norm(md)
    if field == "date":
        return value in {iso for _, iso in dates_in(md)}
    if field == "authors":
        return all(norm(a) in body for a in value)
    if field == "title" or field == "organization":
        return norm(value) in body
    return True  # doc_type and language are classifications, not quotes


def hybrid(model_out: dict, rule_out: dict, md: str) -> dict:
    out = {}
    for f in FIELDS:
        v = model_out.get(f)
        out[f] = v if v not in (None, []) and grounded(f, v, md) else (rule_out.get(f) if v not in (None, [])
                                                                       else v)
    return out


def cmd_run(a) -> int:
    fx = Path(a.fixtures)
    truth = [json.loads(l) for l in open(fx / "truth.jsonl", encoding="utf-8")]
    reuse = {}
    if a.reuse:
        if a.method != "hybrid":
            sys.exit("--reuse is for --method hybrid")
        reuse = {r["file"]: r for r in map(json.loads, open(a.reuse, encoding="utf-8"))}
    elif a.method != "rules":
        check_loopback(a.endpoint)
    with open(a.out, "x", encoding="utf-8") as out:
        for t in truth:
            md = (fx / t["file"]).read_text(encoding="utf-8")
            row: dict = {"file": t["file"], "method": a.method}
            if a.method == "rules":
                row.update(rules(md))
            elif reuse:
                prev = reuse[t["file"]]
                row["seconds"] = prev.get("seconds", 0)
                row.update(hybrid(sanitize(prev), rules(md), md))
            else:
                m, took = ask_model(md, a.endpoint, a.model)
                row["seconds"] = round(took, 2)
                row.update(m if a.method == "model" else hybrid(m, rules(md), md))
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
            out.flush()
    return 0


# ---------------------------------------------------------------- scoring
def same(field: str, p, t) -> bool:
    n = lambda x: re.sub(r"\s+", " ", str(x)).strip().lower().rstrip(".")
    if field == "authors":
        return sorted(map(n, p or [])) == sorted(map(n, t or []))
    if t is None:
        return p in (None, "")
    return p is not None and n(p) == n(t)


def cmd_score(a) -> int:
    fx = Path(a.fixtures)
    truth = {r["file"]: r for r in map(json.loads, open(fx / "truth.jsonl", encoding="utf-8"))}
    report = {}
    for path in a.pred:
        rows = [json.loads(l) for l in open(path, encoding="utf-8")]
        meth = rows[0]["method"] if rows else Path(path).stem
        per = {f: 0 for f in FIELDS}
        halluc = 0
        absent = 0
        misses: list = []
        for r in rows:
            t = truth[r["file"]]
            md = (fx / r["file"]).read_text(encoding="utf-8")
            for f in FIELDS:
                ok = same(f, r.get(f), t[f])
                per[f] += ok
                if not ok:
                    misses.append([r["file"], f, r.get(f), t[f]])
                if f in ("title", "date", "organization", "authors"):
                    if t[f] in (None, []):
                        absent += 1
                    pv = r.get(f)
                    if pv not in (None, [], "") and not grounded(f, pv, md):
                        halluc += 1
        n = len(rows)
        report[meth] = {"docs": n, "field_accuracy": {f: round(per[f] / n, 3) for f in FIELDS},
                        "overall": round(sum(per.values()) / (n * len(FIELDS)), 3),
                        "all_fields_right_docs": sum(1 for r in rows if all(same(f, r.get(f), truth[r["file"]][f])
                                                                              for f in FIELDS)),
                        "ungrounded_values": halluc, "absent_truth_slots": absent,
                        "mean_seconds": round(sum(r.get("seconds", 0) for r in rows) / n, 2),
                        "misses": misses}
    print(json.dumps(report, ensure_ascii=False, indent=1))
    return 0


def cmd_all(a) -> int:
    import contextlib
    import io
    work = Path(a.work)
    work.mkdir(parents=True, exist_ok=False)
    cmd_make(argparse.Namespace(out=str(work / "synthetic"), n=48, seed=60))
    report = {"model": a.model}
    for name, fx in (("synthetic", work / "synthetic"), ("heldout", Path(a.heldout))):
        preds = []
        for meth in ("rules", "model", "hybrid"):
            out = work / f"{name}-{meth}.jsonl"
            cmd_run(argparse.Namespace(fixtures=str(fx), method=meth, endpoint=a.endpoint, model=a.model,
                                       out=str(out), reuse=str(work / f"{name}-model.jsonl") if meth == "hybrid"
                                       else ""))
            preds.append(str(out))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_score(argparse.Namespace(fixtures=str(fx), pred=preds))
        report[name] = json.loads(buf.getvalue())
    with open(a.out, "x", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)
    for name in ("synthetic", "heldout"):
        for meth, v in report[name].items():
            print(name, meth, "overall", v["overall"], "all-right docs", v["all_fields_right_docs"], "/", v["docs"],
                  "ungrounded", v["ungrounded_values"], "s/doc", v["mean_seconds"], v["field_accuracy"])
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make")
    m.add_argument("--out", required=True)
    m.add_argument("--n", type=int, default=48)
    m.add_argument("--seed", type=int, default=60)
    r = sub.add_parser("run")
    r.add_argument("--fixtures", required=True)
    r.add_argument("--method", choices=["rules", "model", "hybrid"], required=True)
    r.add_argument("--endpoint", default="http://127.0.0.1:11560")
    r.add_argument("--model", default="")
    r.add_argument("--out", required=True)
    r.add_argument("--reuse", default="")
    s = sub.add_parser("score")
    s.add_argument("--fixtures", required=True)
    s.add_argument("--pred", nargs="+", required=True)
    w = sub.add_parser("all")
    w.add_argument("--work", required=True)
    w.add_argument("--heldout", required=True)
    w.add_argument("--endpoint", default="http://127.0.0.1:11560")
    w.add_argument("--model", required=True)
    w.add_argument("--out", required=True)
    a = p.parse_args()
    return {"make": cmd_make, "run": cmd_run, "score": cmd_score, "all": cmd_all}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
