#!/usr/bin/env python3
"""Build a traceable, conservative task census from the master roadmap.

Inputs: local Markdown reachable from docs/roadmap/MASTER-UNIFIED-ROADMAP.md.
Outputs: the checklist and numerical summary beside that file; --check compares
without writing. Reads repository files only, never executes document content or
fetches links. HistoryTest and generated/dependency directories are excluded.
A record is a source inventory unit, not necessarily one unique engineering task.
CWE-22: resolved links must remain under the checkout root. Python 3.9+ only.
"""
from __future__ import annotations

import argparse
import hashlib
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
import re
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
MASTER = Path('docs/roadmap/MASTER-UNIFIED-ROADMAP.md')
CHECKLIST = Path('docs/roadmap/MASTER-ROADMAP-CHECKLIST.txt')
TOTALS = Path('docs/roadmap/MASTER-ROADMAP-TOTALS.txt')
UNX = Path('docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md')
PARITY = Path('docs/roadmap/universal-nxm/07-nexus-parity-map.md')
CAP = Path('docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md')
CAP_TEXT = CAP.with_suffix('.txt')
PRUNE = {'HistoryTest', '.git', 'node_modules', 'target', 'build', 'dist', '.venv', '__pycache__'}
LINK = re.compile(r'\[[^\]]+\]\(([^)\s]+)(?:\s+[^)]*)?\)')
CHECK = re.compile(r'^\s*(?:[-*+]\s+|\d+[.)]\s+)\[([ xX])\]\s+(.+)$')
BULLET = re.compile(r'^\s*(?:[-*+]\s+|\d+[.)]\s+)(?!\[([ xX])\]\s)(.+)$')
UNX_ROW = re.compile(r'^\|\s*`(UNX-[A-Z]+-\d+)`\s*\|\s*(.*?)\s*\|\s*(.*?)\s*\|\s*(.*?)\s*\|\s*(.*)\|\s*$')
PAR_ROW = re.compile(r'^\|\s*`((?:PAR-[A-Z]\d+|BR-\d+|DR-\d+))`\s*\|\s*(.*?)\s*\|')
CAP_ID = re.compile(r'\bCAP-(\d+)\b')
# Independent review applies only to the exact reviewed row, not future edits.
# A row is "independently verified" only while its text is exactly the text
# that was reviewed: any later edit drops the mark until it is reviewed again.
# Each entry names the review that checked it.
REVIEWED_ROWS = {
    # Owner decisions recorded; checked in the initial source review.
    'UNX-DOC-01': '218620968e3ac7a62783e81cee7b4e2cf711ca94b4371faa5f4ae0311f299f23',
    # Executed review 2026-11-28 (see MASTER-ROADMAP-INITIAL-REVIEW.txt, "EXECUTED REVIEW"):
    # unit, route and live Hub tests run; HistoryTest 2026-11-28_121340Z and 121624Z.
    'UNX-DET-10': '78efb9c4d47aac7edbe0e6094fff005ae8ebe13be7b1be97077e7ab944db7b27',
    # Executed review 2026-11-28 (W8, from W5 run 2026-11-28_132212Z_w5-media-consent_6e3f172):
    # real route, nine rules, locked rule refused, presets, consent records, job gate.
    'UNX-SEC-07': '963923c4ea71613ba3d7550ba3fd7f2abc36625706fce4c60318e96994311930',
    # UNX-RUN-02 was marked here on 2026-11-28 (crash loop, budget, backoff, health probe
    # and sweep tests; HistoryTest 2026-11-28_121624Z) and un-marked the same day: W1 found
    # that no engine or server code calls the supervisor, so it is Partial (RRB-054).
}

# Other non-checkbox plans need explicit section boundaries; prose is not a
# reliable task language. Headings are included in the output for context.
# This registry deliberately avoids interpreting all design prose as tasks.
PLAN_SECTIONS = {
 'docs/roadmap/NXLLM-ROADMAP.md': ('## 6. Phased plan', '## 7. What the desktop app is for', 'lists'),
 'docs/architecture/p2p-ai-porting-and-orchestration-plan.md': ('## 3. Phased Porting', '## 4. Security', 'lists'),
 'docs/track2/universal-model-design.md': ('## 8. Suggested incremental milestones', '## 9.', 'lists'),
 'docs/track2/fourth-mode-and-nextgen-format-brainstorm.md': ('## 9. Pre-Coding Architecture Roadmap', None, 'lists'),
 'docs/reports/20261120-comprehensive-remediation-plan.md': ('## Resolution sequence and acceptance evidence', '## Evidence', 'lists'),
 'docs/reports/20261120-remediation-brainstorm-and-build-plan.md': ('## 8. Suggested backlog', '### Coverage', 'tables'),
 'docs/track2/agent-capability-roadmap.md': ('## 9. Delivery milestones', '## 10.', 'tables'),
 'docs/track2/nexus-evidence-mode.md': ('## 9. Delivery plan', '## References', 'tables'),
 'docs/track2/nexus-brain-desktop-continuous-learning.md': ('## 6. Implementation and evaluation roadmap', '## 7.', 'lists'),
 'docs/track2/nexus-relational-reasoning-frontier.md': ('## 7. Roadmap, product usefulness', '## References', 'lists'),
 'docs/track2/nexus-native-frontier-architecture.md': ('## 5. Decision sequence', '## References', 'lists'),
 'docs/track2/nexus-intent-to-outcome-frontier.md': ('## 8. Build sequence', '## References', 'lists'),
 'docs/track2/nexus-anti-degradation-and-repair.md': ('## 8. Staged path', '## References', 'lists'),
 'docs/track2/nexus-native-model-research.md': ('## 6. A practical first experiment', '## 7.', 'lists'),
 'docs/architecture/claude-desktop-redesign-plan.md': ('## 11. Delivery plan', '### 11.3 ', 'desktop'),
 'docs/track2/unified-nxm-format-consolidation-plan.md': ('## 3. Debugging', None, 'lists'),
 'docs/roadmap/universal-nxm/10-handoff-and-next-steps.md': ('## 5. What to do next', None, 'lists'),
}

@dataclass(frozen=True)
class Item:
    kind: str
    source: str
    line: int
    key: str
    title: str
    state: str
    audit: bool = False
    note: str = ''


def safe_target(root: Path, source: Path, raw: str) -> Path | None:
    raw = unquote(raw.split('#', 1)[0].split('?', 1)[0])
    if not raw or '://' in raw or raw.startswith(('mailto:', 'file:', '/')):
        return None
    target = (root / source.parent / raw).resolve()
    try:
        rel = target.relative_to(root.resolve())
    except ValueError:
        return None
    if any(part in PRUNE for part in rel.parts) or rel.suffix.lower() != '.md':
        return None
    return rel if target.is_file() else None


def reachable(root: Path) -> list[Path]:
    todo, seen = [MASTER], set()
    while todo:
        p = todo.pop()
        if p in seen:
            continue
        seen.add(p)
        text = (root / p).read_text(encoding='utf-8', errors='replace')
        for match in LINK.finditer(text):
            target = safe_target(root, p, match.group(1))
            if target is not None and target not in seen:
                todo.append(target)
    return sorted(seen)


def visible_lines(text: str):
    """Ignore Markdown fenced code blocks so examples do not become tasks."""
    fence = None
    for number, line in enumerate(text.splitlines(), 1):
        f = re.match(r'^\s*(`{3,}|~{3,})', line)
        if f:
            token = f.group(1)
            if fence is None:
                fence = (token[0], len(token))
            elif token[0] == fence[0] and len(token) >= fence[1]:
                fence = None
            continue
        if fence is None:
            yield number, line


def source_kind(path: Path) -> str:
    name = path.as_posix()
    if name.startswith('OldDeprecated_') or name.startswith('deprecated/'):
        return 'Historical/deprecated checkboxes'
    if name in {'.github/PULL_REQUEST_TEMPLATE.md', 'CONTRIBUTING.md'}:
        return 'Contributor template checkboxes'
    if name in {'RELEASE_CHECKLIST.md', 'docs/RELEASE-VALIDATION.md'}:
        return 'Release checkboxes'
    if path == CAP:
        return 'Fourth Mode CAP catalog'
    return 'Other linked document checkboxes'


def unx_state(detail: str) -> tuple[str, str]:
    labels = re.findall(r'\*\*([^*]+)\*\*', detail)
    for label in labels:
        if re.match(r'^(?:Partial|Partly|Source partly|P0 part|Linux part)', label, re.I):
            return 'source-partial', label
        if re.match(r'^(?:Met|Done|Source done|Reader done|Recorded|First host measurement|Windows host verified|P7 note|P0 draft)\b', label, re.I):
            # A source-done claim may explicitly acknowledge partial delivery.
            if (re.search(r'partial|partly|\bopen\b|await|provisional', label, re.I)
                    or re.search(r'\b(?:row stays|row remains)\s+partial\b', detail, re.I)):
                return 'source-partial', label
            return 'source-claims-done', label
    return 'source-unmarked', ''


def extract(root: Path, paths: list[Path]) -> list[Item]:
    items = []
    for p in paths:
        text = (root / p).read_text(encoding='utf-8', errors='replace')
        heading = ''
        in_section = False
        cfg = PLAN_SECTIONS.get(p.as_posix())
        for number, line in visible_lines(text):
            if line.startswith('#'):
                heading = line.lstrip('#').strip()
                if cfg and line.startswith(cfg[0]):
                    in_section = True
                elif cfg and cfg[1] and line.startswith(cfg[1]):
                    in_section = False
            if p == UNX:
                m = UNX_ROW.match(line)
                if m:
                    ident, title, phase, deps, detail = m.groups()
                    state, label = unx_state(detail)
                    row_digest = hashlib.sha256(line.encode('utf-8')).hexdigest()
                    items.append(Item('UNX task backlog', p.as_posix(), number, ident,
                                      title, state, REVIEWED_ROWS.get(ident) == row_digest,
                                      f'phase={phase}; dependencies={deps or "none"}; label={label or "none"}'))
            if p == PARITY:
                m = PAR_ROW.match(line)
                if m:
                    ident, title = m.groups()
                    items.append(Item('UNX parity/backend/desktop requirements', p.as_posix(), number, ident, title, 'source-unmarked'))
            m = CHECK.match(line)
            if m:
                mark, title = m.groups()
                match = CAP_ID.search(title) if p == CAP else None
                key = f'CAP-{int(match.group(1)):03}' if match else f'{p.as_posix()}:{number}'
                if p == CAP and not match:
                    raise ValueError(f'CAP checkbox missing identifier: {p}:{number}')
                items.append(Item(source_kind(p), p.as_posix(), number, key, title,
                                  'source-checked' if mark.lower() == 'x' else 'source-unchecked',
                                  note=f'section={heading}'))
                continue
            if not cfg or not in_section:
                continue
            mode = cfg[2]
            if mode in {'lists', 'desktop'}:
                b = BULLET.match(line)
                if b:
                    items.append(Item('Unmarked plan actions and milestones', p.as_posix(), number,
                                      f'{p.as_posix()}:{number}', b.group(2), 'source-unmarked', note=f'section={heading}'))
            if mode in {'tables', 'desktop'} and line.startswith('|'):
                cells = [x.strip() for x in line.strip().strip('|').split('|')]
                if len(cells) < 2 or re.match(r'^:?-{2,}', cells[0]):
                    continue
                # Tables in these registered sections describe milestones; desktop
                # contains unrelated justification tables, so only named steps.
                if mode == 'desktop' and not re.match(r'^(?:\*\*)?(?:\d+(?: \(optional\))?|[NU]\d+)(?:\*\*)?$', cells[0]):
                    continue
                if mode == 'tables' and not re.match(r'^\d+\.', cells[0]):
                    continue
                items.append(Item('Unmarked plan actions and milestones', p.as_posix(), number,
                                  f'{p.as_posix()}:{number}', ' | '.join(cells[:3]), 'source-unmarked', note=f'section={heading}'))
    return items


def validate(items: list[Item], root: Path) -> None:
    ids = [x.key for x in items if x.kind == 'UNX task backlog']
    if len(ids) != len(set(ids)) or not ids:
        raise ValueError('UNX backlog missing or contains duplicate IDs')
    parity = [x.key for x in items if x.kind == 'UNX parity/backend/desktop requirements']
    if len(parity) != len(set(parity)) or not parity:
        raise ValueError('Parity requirements missing or contain duplicate IDs')
    caps = [x for x in items if x.kind == 'Fourth Mode CAP catalog']
    if len(caps) != len({x.key for x in caps}) or not caps:
        raise ValueError('CAP entries missing or duplicated')
    # The plain text encyclopedia is a mirror, not another set of work.
    mirror = {}
    for _, line in visible_lines((root / CAP_TEXT).read_text(encoding='utf-8')):
        m = CHECK.match(line)
        if m:
            cap_id = CAP_ID.search(m.group(2))
            if cap_id:
                key = f'CAP-{int(cap_id.group(1)):03}'
                if key in mirror:
                    raise ValueError(f'duplicate CAP mirror entry: {key}')
                mirror[key] = m.group(1).lower() == 'x'
    if mirror != {x.key: x.state == 'source-checked' for x in caps}:
        raise ValueError('CAP Markdown and text mirror IDs/statuses disagree')


def entry_counts(items: list[Item]) -> tuple[int, int, int, int]:
    """Return total, source-claimed complete, needs review, independently verified."""
    states = Counter(item.state for item in items)
    known = {'source-checked', 'source-claims-done', 'source-partial',
             'source-unchecked', 'source-unmarked'}
    if states.keys() - known:
        raise ValueError(f'unknown inventory states: {states.keys() - known}')
    completed = states['source-checked'] + states['source-claims-done']
    needs_review = states['source-partial'] + states['source-unchecked'] + states['source-unmarked']
    return len(items), completed, needs_review, sum(item.audit for item in items)


def render(items: list[Item], paths: list[Path]) -> tuple[str, str]:
    counts = Counter(x.state for x in items)
    groups = defaultdict(list)
    per_source = defaultdict(list)
    for item in items:
        groups[item.kind].append(item)
        per_source[item.source].append(item)
    _, _, _, verified = entry_counts(items)
    out = [f'''NEXUS MASTER ROADMAP - COMBINED RECURSIVE CHECKLIST
Source snapshot: current checkout; run python3 -I scripts/master-roadmap-inventory.py

SCOPE AND COUNTING
{len(paths)} reachable local Markdown documents traced recursively from
{MASTER.as_posix()}; HistoryTest, external URLs and generated/dependency
folders are excluded. Every Markdown checklist item outside fenced code is
included, including release, contributor and historical lists (labeled).
Also included: all UNX section-3 task rows, PAR/BR/DR requirement rows, and
selected explicitly registered non-checkbox action/milestone sections. See
PLAN_SECTIONS in the generator for exact section boundaries. Source lines are
navigation hints; the full source supplies context and acceptance criteria.

TOTAL INVENTORY ENTRIES = {len(items)}. This is a source-entry count, NOT a
count of unique engineering tasks or a workload estimate. It deliberately
includes overlapping plans, hierarchical milestones/subtasks, research
proposals, recurring release work, historical items and templates. CAP mirror
IDs and checkbox states are reconciled and counted only once; their text is not
compared.
Semantic duplicates across plans are NOT silently merged. More unstructured
prose, uncatalogued tables and external plans may contain additional tasks.

[x] = source itself checks off this item (or explicitly labels a UNX row done);
      this is a SOURCE CLAIM, not an independent proof. A source-done UNX row
      can still contain limitations. [ ] = source-unchecked, source-partial, or
      source-unmarked; unmarked does not mean unimplemented. For every item the
      status and source are printed. Independent verification is a separate
      field: only {verified} item(s) are marked independently verified, not {counts['source-checked'] + counts['source-claims-done']}.
      The initial review and practical next priorities are preserved in
      docs/roadmap/MASTER-ROADMAP-INITIAL-REVIEW.txt.

Each section header and scan-coverage row shows total source entries,
source-claimed complete ([x]), needs review ([ ]), independently verified, and
not independently verified. "Needs review" includes partial, unchecked and
unmarked entries; it is not a
count of proven unfinished work. The source-claimed complete count is not an
independent completion count. Section entries can overlap across plans. Do not
interpret CAP receipt checks as 16,860 independent feature validations.
Run with --check to detect source/checklist drift; change the source or the
explicit extraction rules, then regenerate. Moving lines changes line IDs.

''']
    out.append('===== SCAN COVERAGE: REACHABLE MARKDOWN DOCUMENTS (navigation, not a task section) =====\n')
    out.append('checkboxes=all files; registered plans/UNX/parity also have special extractors.\n')
    for path in paths:
        mode = 'checkbox-only'
        if path == UNX:
            mode = 'checkboxes + UNX backlog'
        elif path == PARITY:
            mode = 'checkboxes + parity rows'
        elif path.as_posix() in PLAN_SECTIONS:
            mode = 'checkboxes + registered plan section'
        elif path == CAP:
            mode = 'CAP checkbox catalog'
        total, completed, needs_review, independently_verified = entry_counts(per_source.get(path.as_posix(), []))
        out.append(f'{path.as_posix()} | {mode} | total={total} | source-claimed complete={completed} | needs review={needs_review} | independently verified={independently_verified} | not independently verified={total - independently_verified}\n')
    order = ['UNX task backlog', 'Unmarked plan actions and milestones',
             'UNX parity/backend/desktop requirements', 'Other linked document checkboxes',
             'Release checkboxes', 'Historical/deprecated checkboxes',
             'Contributor template checkboxes', 'Fourth Mode CAP catalog']
    for kind in [name for name in order if name in groups] + sorted(set(groups) - set(order)):
        rows = groups[kind]
        total, completed, needs_review, independently_verified = entry_counts(rows)
        out.append(f'\n===== {kind} | total={total} | source-claimed complete={completed} | needs review={needs_review} | independently verified={independently_verified} | not independently verified={total - independently_verified} =====\n')
        for x in rows:
            mark = 'x' if x.state in {'source-checked', 'source-claims-done'} else ' '
            title = re.sub(r'\s+', ' ', x.title).strip()
            note = re.sub(r'\s+', ' ', x.note).strip()
            out.append(f'[{mark}] {x.key} | {title}\n    source={x.source}:{x.line} | {x.state} | independently-verified={"yes" if x.audit else "no"}')
            if note:
                out.append(f' | {note}')
            out.append('\n')
    by_group = []
    for name in sorted(groups):
        c = Counter(i.state for i in groups[name])
        by_group.append(f'{name}: total={len(groups[name])}; checked={c["source-checked"]}; claims-done={c["source-claims-done"]}; partial={c["source-partial"]}; unchecked={c["source-unchecked"]}; unmarked={c["source-unmarked"]}; independently-verified={sum(x.audit for x in groups[name])}')
    source_rows = []
    for path in sorted(per_source):
        records = per_source[path]
        c = Counter(x.state for x in records)
        source_rows.append(f'{path}: total={len(records)}; checked-or-claimed={c["source-checked"] + c["source-claims-done"]}; partial-unchecked-or-unmarked={c["source-partial"] + c["source-unchecked"] + c["source-unmarked"]}')
    total = f'''NEXUS MASTER ROADMAP - RECURSIVE NUMERICAL CENSUS
Source: {MASTER.as_posix()}; generator: scripts/master-roadmap-inventory.py
Reachable Markdown documents: {len(paths)}

SOURCE_ENTRIES_TOTAL = {len(items)}
SOURCE_CHECKED_CHECKBOXES = {counts['source-checked']}
SOURCE_CLAIMS_DONE_UNX_ROWS = {counts['source-claims-done']}
SOURCE_PARTIAL_UNX_ROWS = {counts['source-partial']}
SOURCE_UNCHECKED_CHECKBOXES = {counts['source-unchecked']}
SOURCE_UNMARKED_ENTRIES = {counts['source-unmarked']}
SOURCE_CHECKED_OR_CLAIMED_DONE = {counts['source-checked'] + counts['source-claims-done']}
SOURCE_PARTIAL_UNCHECKED_OR_UNMARKED = {counts['source-partial'] + counts['source-unchecked'] + counts['source-unmarked']}
INDEPENDENTLY_VERIFIED = {verified}
NOT_INDEPENDENTLY_VERIFIED = {len(items)-verified}

These numbers count extracted source entries, NOT distinct engineering work.
Items can overlap, be nested, obsolete, recurring, aspirational or blocked.
Checked and claims-done are documentary claims, not independent completion.
Unchecked/unmarked/partial are candidates for review, not all missing features.
The number of remaining development tasks and overall completion percentage
cannot yet be inferred without deduplication and individual acceptance checks.

BY CATEGORY (states sum to the category total)
''' + '\n'.join(by_group) + '\n\nBY SOURCE DOCUMENT (source entries, not deduplicated)\n' + '\n'.join(source_rows) + '''

Scope: all reachable Markdown checkbox items, 191-style UNX backlog rows,
PAR/BR/DR parity rows and registered action/phase sections; no HistoryTest,
external links, fenced examples or second copy of the CAP encyclopedia.
Unstructured prose and unregistered tables are not automatically counted.
Potential overlap and source-status details: MASTER-ROADMAP-CHECKLIST.txt.
Review evidence and known limitations: MASTER-ROADMAP-INITIAL-REVIEW.txt.
'''
    return ''.join(out), total


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--check', action='store_true', help='fail if output does not match current inputs')
    args = ap.parse_args()
    paths = reachable(ROOT)
    missing = [p for p in [UNX, PARITY, CAP, *(Path(x) for x in PLAN_SECTIONS)] if p not in paths]
    if missing:
        raise ValueError(f'Expected plan(s) not reachable from master: {missing}')
    items = extract(ROOT, paths)
    validate(items, ROOT)
    checklist, totals = render(items, paths)
    for path, content in [(CHECKLIST, checklist), (TOTALS, totals)]:
        target = ROOT / path
        if args.check:
            if not target.exists() or target.read_text(encoding='utf-8') != content:
                print(f'STALE: {path}; regenerate with python3 -I scripts/master-roadmap-inventory.py')
                return 1
        else:
            target.write_text(content, encoding='utf-8')
    print(f'PASS: {len(paths)} reachable Markdown documents, {len(items)} source entries')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
