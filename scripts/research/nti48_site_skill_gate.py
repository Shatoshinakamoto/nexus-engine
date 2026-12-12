#!/usr/bin/env python3
"""NTI-48 gate: learned web sites exported as Agent Skills folders pass NEXUS's skill-import checks.

Purpose
    Plan row NTI-48 ("learn this site as a skill", Skill_Seekers idea) gate: "a generated skill passes the
    skill-import checks". This script takes a catdb file that already holds learned sites (taught by
    `nexus-sitelearn learn` + `run`; the evidence run learned three public Rust documentation folders live),
    exports each site category with `nexus-catdb skills export`, and checks:
      1. each export is accepted by `skills::import_dir` (the export command runs it; this script also runs
         `skills import` on the folder separately): no errors, no injection flags in SKILL.md, no tools requested,
         one reference file per page;
      2. the skills are usable: imported into a FRESH catdb, `skills pick` must put the right site's skill first for
         questions about that site (written before looking at the learned pages; reported as a rate, not a gate).

Inputs
    --catdb BIN   nexus-catdb binary;  --db FILE  catdb with learned sites;  --sites a,b,c  category paths
    --questions FILE  JSON {"<category>": ["question", ...]};  --work DIR (empty);  --out FILE (mode "x")

Outputs
    JSON report: per site pages, passages, import errors, flags, pick results. Exit 0 when the import checks pass
    for every site, 1 otherwise, 2 on bad arguments.

Security
    Child processes get PATH only (CWE-526); argv lists, no shell (CWE-78). Learned page text is untrusted: the
    report keeps only counts, names and titles' lengths, never page text. Run with `python3 -I`.

Dependencies
    Python standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys


def run(bin_: str, db: str, *args: str) -> tuple[int, object]:
    p = subprocess.run([bin_, "--db", db, *args], capture_output=True, timeout=600,
                       env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")})
    try:
        return p.returncode, json.loads(p.stdout.decode())
    except ValueError:
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace")[:300]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for a in ("--catdb", "--db", "--sites", "--questions", "--work", "--out"):
        ap.add_argument(a, required=True)
    a = ap.parse_args()
    if not os.path.isdir(a.work) or os.listdir(a.work):
        print("--work must be an existing empty directory", file=sys.stderr)
        return 2
    with open(a.questions, encoding="utf-8") as f:
        questions = json.load(f)
    out_dir = os.path.join(a.work, "skills")
    os.mkdir(out_dir)
    report: dict = {"sites": {}, "checks": []}
    names = {}
    ok_all = True
    for cat in a.sites.split(","):
        name = cat.rsplit("/", 1)[-1]
        names[name] = cat
        rc, v = run(a.catdb, a.db, "skills", "export", "--category", cat, "--name", name, "--out", out_dir)
        ex = v.get("export", {}) if isinstance(v, dict) else {}
        chk = v.get("import_check", {}) if isinstance(v, dict) else {}
        ok = rc == 0 and chk.get("ok") is True and not chk.get("flags") and chk.get("resources") == ex.get("pages")
        ok_all &= ok
        report["sites"][cat] = {"rc": rc, "pages": ex.get("pages"), "passages": ex.get("passages"),
                                "page_flags": ex.get("flags"), "skill_flags": chk.get("flags"),
                                "import_errors": chk.get("errors"), "resources": chk.get("resources")}
        report["checks"].append({"check": f"{cat}: export accepted by the skill importer (0 errors, 0 SKILL.md flags, "
                                          f"1 reference per page)", "pass": ok})
    # Separate import of the whole folder into a fresh database (the path a person would take).
    fresh = os.path.join(a.work, "fresh.catdb")
    rc, imp = run(a.catdb, fresh, "skills", "import", "--from", out_dir, "--collection", "learned-sites")
    ok = rc == 0 and isinstance(imp, dict) and imp.get("imported") == len(names) and not imp.get("errors") \
        and not imp.get("flagged") and imp.get("tools_requested_by") == 0 and imp.get("with_scripts") == 0
    ok_all &= ok
    report["import"] = imp if isinstance(imp, dict) else {"raw": imp}
    report["checks"].append({"check": "skills import of the exported folder: all imported, no errors, no flags, "
                                      "no tools requested, no scripts", "pass": ok})
    # Usefulness: pick.
    hits, total, misses = 0, 0, []
    for cat, qs in questions.items():
        want = cat.rsplit("/", 1)[-1]
        for q in qs:
            total += 1
            rc, p = run(a.catdb, fresh, "skills", "pick", q, "--k", "3")
            picks = p.get("picks", []) if isinstance(p, dict) else []
            top = picks[0].get("name") if picks else None
            if top == want:
                hits += 1
            else:
                misses.append({"question": q, "want": want, "got": top})
    report["pick"] = {"top1": hits, "total": total, "rate": round(hits / total, 3) if total else None, "misses": misses}
    with open(a.out, "x", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    for c in report["checks"]:
        print(("PASS " if c["pass"] else "FAIL ") + c["check"])
    for cat, s in report["sites"].items():
        print(f"  {cat}: pages={s['pages']} passages={s['passages']} page_flags={s['page_flags']}")
    print(f"pick top-1: {hits}/{total}")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
