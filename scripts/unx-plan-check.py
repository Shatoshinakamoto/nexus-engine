#!/usr/bin/env python3
"""Consistency check for the unified multi-modal .nxm plan (docs/roadmap/universal-nxm/).

Purpose:
    Proves that the plan's tables still fit together after an edit, so a person or an
    agent can change the plan without breaking its traceability. It checks that:
      * every parity row on page 07 (PAR-A1 ... PAR-L9) is carried by a backend (BR-*) and a
        desktop (DR-*) requirement, or is listed as an exception;
      * BR and DR numbering is contiguous and every BR names tasks that exist on page 09;
      * task ids on page 09 are unique and numbered in order per workstream, each has a
        "Done when" cell, and no task depends on a task of a later phase or on an unknown id;
      * every DR is handed over by exactly one UNX-DSK-* task;
      * every task id mentioned on pages 07 and 09 exists;
      * every table on every plan page has the same number of cells in each row;
      * no plan page contains invisible or bidirectional control characters.
    Written in the 2026-11-24 review thread of the plan; see
    docs/commands/unx-plan-check.md.

Inputs:   optional plan folder (default: docs/roadmap/universal-nxm next to this script's
          repository); optional --verbose to print the parity-row exceptions.
Outputs:  a short report on stdout; exit 0 when everything holds, 1 on any failure,
          2 on a usage error.
Trust boundary: reads Markdown files from the repository only (trusted, but reviewed text).
Security: read-only; no network, no subprocess, no writes; Python standard library only
          (re, sys, pathlib). Hidden-character check guards against CWE-451.
Dependencies: none beyond Python 3.9+.
"""
import re
import sys
import pathlib

# Parse arguments by hand: two optional values do not justify argparse output noise.
args = [a for a in sys.argv[1:] if a != '--verbose']
VERBOSE = '--verbose' in sys.argv[1:]
if len(args) > 1 or any(a.startswith('-') for a in args):
    print('usage: unx-plan-check.py [PLAN_FOLDER] [--verbose]', file=sys.stderr)
    sys.exit(2)
plan = pathlib.Path(args[0]) if args else pathlib.Path(__file__).resolve().parent.parent / 'docs' / 'roadmap' / 'universal-nxm'
if not (plan / '07-nexus-parity-map.md').is_file() or not (plan / '09-roadmap-goals-and-tasks.md').is_file():
    print('not a plan folder (pages 07 and 09 missing): %s' % plan, file=sys.stderr)
    sys.exit(2)
p07 = (plan / '07-nexus-parity-map.md').read_text(encoding='utf-8')
p09 = (plan / '09-roadmap-goals-and-tasks.md').read_text(encoding='utf-8')
fail = []  # every problem found; the exit code is 1 when it is not empty

def cells(line):
    return [c.strip() for c in line.strip().strip('|').split('|')]

# ---- page 07 ----
par = {}   # id -> (backend needs, desktop needs)
br = {}    # id -> (from rows, tasks)
dr = {}    # id -> from rows
for ln in p07.splitlines():
    m = re.match(r'^\| `(PAR-[A-L]\d+)` \|', ln)
    if m:
        c = cells(ln)
        if len(c) != 8:
            fail.append('PAR row with %d cells: %s' % (len(c), m.group(1)))
            continue
        par[m.group(1)] = (c[4], c[5])
    m = re.match(r'^\| `(BR-\d\d)` \|', ln)
    if m:
        c = cells(ln)
        if len(c) != 5: fail.append('BR row with %d cells: %s' % (len(c), m.group(1)))
        br[m.group(1)] = (c[2], c[4] if len(c) > 4 else '')
    m = re.match(r'^\| `(DR-\d\d)` \|', ln)
    if m:
        c = cells(ln)
        if len(c) != 5: fail.append('DR row with %d cells: %s' % (len(c), m.group(1)))
        dr[m.group(1)] = c[3]

def expand_rows(text):
    """'A7, I1' / 'G1 to G4' / 'H1 to H3' -> set of PAR ids."""
    out = set()
    for a, b in re.findall(r'\b([A-L]\d+) to ([A-L]\d+)\b', text):
        if a[0] != b[0]:
            fail.append('range crosses sections: %s to %s' % (a, b))
            continue
        for n in range(int(a[1:]), int(b[1:]) + 1):
            out.add('PAR-%s%d' % (a[0], n))
    for a in re.findall(r'\b([A-L]\d+)\b', text):
        out.add('PAR-' + a)
    return out

br_cited, dr_cited = set(), set()
for k, (rows, _) in br.items():
    c = expand_rows(rows)
    for x in c:
        if x not in par: fail.append('%s cites unknown row %s' % (k, x))
    br_cited |= c
for k, rows in dr.items():
    c = expand_rows(rows)
    for x in c:
        if x not in par: fail.append('%s cites unknown row %s' % (k, x))
    dr_cited |= c

def exceptions(section_title):
    start = p07.find(section_title)
    if start < 0:
        fail.append('missing section on page 07: ' + section_title)
        return set()
    seg = p07[start:]
    m = re.search(r'\*\*Rows of section 3 with no requirement here\.\*\*(.*)', seg)
    if not m:
        fail.append('no exception list under ' + section_title)
        return set()
    text = m.group(1)
    out = set()
    for a, b in re.findall(r'`PAR-([A-L]\d+)` to `PAR-([A-L]\d+)`', text):
        for n in range(int(a[1:]), int(b[1:]) + 1):
            out.add('PAR-%s%d' % (a[0], n))
    out |= set(re.findall(r'`(PAR-[A-L]\d+)`', text))
    return out

ex_br = exceptions('## 4. Backend requirements')
ex_dr = exceptions('## 5. Desktop requirements')
for k in par:
    if k not in br_cited and k not in ex_br: fail.append('no backend requirement and not excepted: ' + k)
    if k in br_cited and k in ex_br: fail.append('both cited and excepted (backend): ' + k)
    if k not in dr_cited and k not in ex_dr: fail.append('no desktop requirement and not excepted: ' + k)
    if k in dr_cited and k in ex_dr: fail.append('both cited and excepted (desktop): ' + k)

# sanity on the exceptions: the needs cell must really be empty / keep / none / out of scope
for k in sorted(ex_br) if VERBOSE else []:
    print('backend exception %-8s needs cell: %r' % (k, par[k][0]))
for k in sorted(ex_dr) if VERBOSE else []:
    print('desktop exception %-8s needs cell: %r' % (k, par[k][1]))

# numbering
for name, d in (('BR', br), ('DR', dr)):
    nums = sorted(int(k.split('-')[1]) for k in d)
    if nums != list(range(1, len(nums) + 1)): fail.append(name + ' numbering not contiguous')
print('PAR rows', len(par), 'BR', len(br), 'DR', len(dr))

# ---- page 09 ----
tasks = {}  # id -> (task, phase, deps, done)
order = []
for ln in p09.splitlines():
    m = re.match(r'^\| `(UNX-(?:API|CMP|CON|DET|DOC|DSK|FMT|QA|RSH|RUN|SEC|TAX)-\d\d)` \|', ln)
    if m:
        c = cells(ln)
        if len(c) != 5: fail.append('task row with %d cells: %s' % (len(c), m.group(1)))
        if m.group(1) in tasks: fail.append('duplicate task ' + m.group(1))
        tasks[m.group(1)] = (c[1], c[2], c[3], c[4] if len(c) > 4 else '')
        order.append(m.group(1))
ws = {}
for t in order:
    w = t.split('-')[1]
    ws.setdefault(w, []).append(int(t.split('-')[2]))
for w, nums in ws.items():
    if nums != list(range(1, len(nums) + 1)): fail.append('workstream %s numbering not contiguous/in order: %s' % (w, nums))
print('tasks', len(tasks), {w: len(n) for w, n in sorted(ws.items())})
for t, (_, _, _, done) in tasks.items():
    if not done: fail.append('empty Done when: ' + t)

def expand_tasks(text):
    out = set()
    for a, b in re.findall(r'`(UNX-[A-Z]+-\d\d)` to `(UNX-[A-Z]+-\d\d)`', text):
        pa, pb = a.rsplit('-', 1), b.rsplit('-', 1)
        if pa[0] != pb[0]:
            fail.append('task range crosses workstreams: %s to %s' % (a, b))
            continue
        for n in range(int(pa[1]), int(pb[1]) + 1):
            out.add('%s-%02d' % (pa[0], n))
    out |= set(re.findall(r'`(UNX-(?:API|CMP|CON|DET|DOC|DSK|FMT|QA|RSH|RUN|SEC|TAX)-\d\d)`', text))
    return out

# every BR names tasks that exist
for k, (_, tk) in br.items():
    ids = expand_tasks(tk)
    if not ids and 'roadmap phase N3' not in tk: fail.append('%s names no task' % k)
    for i in ids:
        if i not in tasks: fail.append('%s names unknown task %s' % (k, i))

# dependencies exist and do not point to a later phase
decisions = {'UNX-D%d' % i for i in range(1, 19)}
def first_phase(ph):
    nums = [int(x) for x in re.findall(r'P(\d)', ph)]
    return min(nums) if nums else None
def last_phase(ph):
    nums = [int(x) for x in re.findall(r'P(\d)', ph)]
    return max(nums) if nums else None
for t, (_, ph, deps, _) in tasks.items():
    for d in re.findall(r'`(UNX-[A-Z0-9]+(?:-\d\d)?)`', deps):
        if d in decisions: continue
        if d not in tasks: fail.append('%s depends on unknown %s' % (t, d)); continue
        a, b = last_phase(ph), first_phase(tasks[d][1])
        if a is not None and b is not None and b > a:
            fail.append('%s (phase %s) depends on later-phase %s (%s)' % (t, ph, d, tasks[d][1]))

# desktop hand-over covers every DR exactly once
cover = {}
for t in order:
    if not t.startswith('UNX-DSK-'): continue
    text = tasks[t][0]
    ids = set()
    for a, b in re.findall(r'`DR-(\d\d)` to `DR-(\d\d)`', text):
        for n in range(int(a), int(b) + 1): ids.add('DR-%02d' % n)
    ids |= set(re.findall(r'`(DR-\d\d)`', text))
    for i in ids: cover.setdefault(i, []).append(t)
for k in dr:
    if k not in cover: fail.append('no hand-over task for ' + k)
    elif len(cover[k]) > 1: fail.append('%s handed over twice: %s' % (k, cover[k]))
for k in cover:
    if k not in dr: fail.append('hand-over names unknown ' + k)

# every task id mentioned anywhere on page 09 or 07 exists
for name, text in (('07', p07), ('09', p09)):
    for i in set(re.findall(r'UNX-(?:API|CMP|CON|DET|DOC|DSK|FMT|QA|RSH|RUN|SEC|TAX)-\d\d', text)):
        if i not in tasks: fail.append('page %s mentions unknown task %s' % (name, i))


# ---- every page: table shape and hidden characters ----
# SECURITY: invisible and bidirectional control characters can hide text from a
# reviewer (CWE-451, "Trojan Source"); none may appear in the plan pages.
HIDDEN = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
          0x2066, 0x2067, 0x2068, 0x2069}
SEP = re.compile(r'^\|[\s:|-]+\|$')
pages = sorted(plan.glob('*.md')) + sorted((plan / 'review').glob('*.md'))
for page in pages:
    text = page.read_text(encoding='utf-8')
    for ch in sorted({ord(c) for c in text} & HIDDEN):
        fail.append('%s contains hidden character U+%04X' % (page.name, ch))
    lines = text.split('\n')
    i = 0
    while i < len(lines):
        if lines[i].startswith('|') and i + 1 < len(lines) and SEP.match(lines[i + 1]):
            width = len(re.split(r'(?<!\\)\|', lines[i]))
            j = i + 2
            while j < len(lines) and lines[j].startswith('|'):
                if len(re.split(r'(?<!\\)\|', lines[j])) != width:
                    fail.append('%s line %d: table row has a different number of cells' % (page.name, j + 1))
                j += 1
            i = j
        else:
            i += 1
print('pages checked', len(pages))

print('FAIL' if fail else 'OK')
for f in fail: print(' -', f)
sys.exit(1 if fail else 0)
