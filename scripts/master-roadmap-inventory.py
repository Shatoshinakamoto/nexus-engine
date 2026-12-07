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
 # 2026-12-07: section 6 is the merge procedure, not roadmap work, so the section ends there.
 'docs/roadmap/universal-nxm/10-handoff-and-next-steps.md': ('## 5. What to do next', '## 6. How to get work merged', 'lists'),
}

# Feature plans added after the universal .nxm backlog keep their tasks in
# Markdown tables whose first cell starts with the task id and whose LAST cell
# is the status (owner request 2026-12-01: these plans were missing from the
# counts and totals). Each entry: plan path -> (regex of a task id, group name).
# Goal rows (`RCR-G1`), decision rows (`SWM-D1`), security rules (`SWM-SR-1`)
# and mechanism rows (`NNS-M1`) are deliberately not tasks and do not match.
# SECURITY: the regexes are anchored and have no nested quantifiers (CWE-1333).
FEATURE_PLAN_KIND = 'Feature-plan task rows'
FEATURE_PLANS = {
 'docs/roadmap/NATIVE-RUNTIME-PLAN.md': r'NRT-\d+[a-z]?',
 'docs/roadmap/NATIVE-FORMAT-LOADING-PLAN.md': r'NFL-\d+[a-z]?',
 'docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md': r'RCR-\d+[a-z]?',
 'docs/roadmap/NEURO-SYNAPTIC-PLAN.md': r'NNS-\d+[a-z]?',
 'docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md': r'OGEC-\d+[a-z]?',
 'docs/roadmap/MID-PROMPT-INJECTION-PLAN.md': r'MPI-\d+[a-z]?',
 'docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md': r'MPX-\d+[a-z]?',
 'docs/roadmap/PEER-SWARM-PLAN.md': r'SWM-\d+[a-z]?',
 'docs/roadmap/NETWORK-TRAINING-ROADMAP.md': r'NT-\d+[a-z]?',
 'docs/roadmap/SWEEP-MODES-ROADMAP.md': r'SWP-(?:[CRWB])?\d+',
 'docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md': r'MDC-\d+[a-z]?',
 'docs/roadmap/ALTERNATIVE-RUNTIMES-PLAN.md': r'ALR-\d+[a-z]?',
 # 2026-12-02: drive health, benchmark archive and opt-in diagnostics (thread "Archive benchmarks and protect drives").
 'docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md': r'(?:DRV|BENCH|DIAG)-\d+[a-z]?',
 'docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md': r'(?:DEV|CLI)-\d+[a-z]?',
 'docs/roadmap/RUNTIME-METHODS-PLAN.md': r'RTM-\d+[a-z]?',
 # 2026-12-06: latency audit (thread "Find latency improvements across source code").
 'docs/roadmap/LATENCY-PLAN.md': r'LAT-D?\d+[a-z]?',
 # 2026-12-07: coordinator workflows (thread "Build coordinator workflows into NEXUS").
 'docs/roadmap/COORDINATOR-WORKFLOWS-PLAN.md': r'CWF-\d+[a-z]?',
 # 2026-12-07: native documenter and summaries (thread "Build native documenter and project summaries").
 'docs/roadmap/DOCUMENTER-AND-SUMMARIES-PLAN.md': r'DOC-\d+[a-z]?',
 'docs/roadmap/QUALITY-HUB-PLAN.md': r'QAH-\d+[a-z]?',
}
FEATURE_ROW = {path: re.compile(r'^\|\s*`?(' + ident + r')`?(?=[\s|])([^|]*)\|(.*)\|\s*$')
               for path, ident in FEATURE_PLANS.items()}


def feature_state(status: str) -> str:
    """Map a feature plan's own status cell to an inventory state.

    The cell is the plan author's documentary claim, never verification.
    An explicit mark decides on its own: `[x]` done, `[~]` partial, `[ ]` not
    done. A status word is read conservatively: "done" that also names
    something open, pending, awaited or still to do counts as partial (the rule
    `unx_state` applies to the universal backlog), and so does a cell that only
    mentions "done" for one part ("fixtures done; real run open").
    Returns one of the five known states; an empty cell is `source-unmarked`.
    """
    text = re.sub(r'[*`]', '', status).strip()
    if not text or text in {'-', '\u2014'}:
        return 'source-unmarked'
    mark = re.match(r'^\[([ xX~])\]', text)
    if mark:
        return {'x': 'source-claims-done', '~': 'source-partial', ' ': 'source-unchecked'}[mark.group(1).lower()]
    if re.match(r'^(?:part\b|partly\b|partial\b)', text, re.I):
        return 'source-partial'
    if re.match(r'^(?:done\b|in this PR\b)', text, re.I):
        if re.search(r'\b(?:open|pending|await\w*|provisional|not yet|still (?:to|todo|open))\b', text, re.I):
            return 'source-partial'
        return 'source-claims-done'
    if re.match(r'^(?:todo\b|planned\b|research\b|next\b|blocked\b|not started\b)', text, re.I):
        return 'source-unchecked'
    if re.search(r'\bdone\b', text, re.I):
        return 'source-partial'
    return 'source-unmarked'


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
        status_col = None
        plan_status_col = None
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
            frow = FEATURE_ROW.get(p.as_posix())
            if frow is not None:
                if not line.startswith('|'):
                    status_col = None          # a table ended; forget its header
                elif status_col is None and not frow.match(line):
                    # A header row names the status column, wherever it sits.
                    head = [c.strip().lower() for c in line.strip().strip('|').split('|')]
                    if 'status' in head:
                        status_col = head.index('status')
                m = frow.match(line)
                if m:
                    ident, lead, rest = m.groups()
                    cells = [c.strip() for c in rest.split('|')]
                    # Title: text after the id in the first cell (NRT / NFL
                    # style), else the second cell. Status: the cell under the
                    # table's "Status" header; a table without one is unmarked.
                    title = lead.strip() or (cells[0] if cells else '')
                    status = ''
                    if status_col is not None and 1 <= status_col <= len(cells):
                        status = cells[status_col - 1]
                    state = feature_state(status)
                    items.append(Item(FEATURE_PLAN_KIND, p.as_posix(), number, ident,
                                      title, state, False,
                                      'status=' + (re.sub(r'\s+', ' ', status)[:160] or 'none')))
                    continue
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
            if mode in {'tables', 'desktop'} and not line.startswith('|'):
                plan_status_col = None           # a table ended; forget its header
            if mode in {'tables', 'desktop'} and line.startswith('|'):
                cells = [x.strip() for x in line.strip().strip('|').split('|')]
                if len(cells) < 2 or re.match(r'^:?-{2,}', cells[0]):
                    continue
                low = [c.lower() for c in cells]
                if 'status' in low and plan_status_col is None:
                    plan_status_col = low.index('status')   # header row names the column
                    continue
                # Tables in these registered sections describe milestones; desktop
                # contains unrelated justification tables, so only named steps.
                if mode == 'desktop' and not re.match(r'^(?:\*\*)?(?:\d+(?: \(optional\))?|[NU]\d+)(?:\*\*)?$', cells[0]):
                    continue
                if mode == 'tables' and not re.match(r'^\d+\.', cells[0]):
                    continue
                # 2026-12-07 (thread "Finish desktop redesign and release checklists"): a
                # registered table may carry a "Status" column; its cell is read with the same
                # conservative rules as the feature plans (feature_state). Without one, a row
                # stays unmarked as before.
                state = 'source-unmarked'
                if plan_status_col is not None and plan_status_col < len(cells):
                    state = feature_state(cells[plan_status_col])
                items.append(Item('Unmarked plan actions and milestones', p.as_posix(), number,
                                  f'{p.as_posix()}:{number}', ' | '.join(cells[:3]), state, note=f'section={heading}'))
    return items


def validate(items: list[Item], root: Path) -> None:
    ids = [x.key for x in items if x.kind == 'UNX task backlog']
    if len(ids) != len(set(ids)) or not ids:
        raise ValueError('UNX backlog missing or contains duplicate IDs')
    parity = [x.key for x in items if x.kind == 'UNX parity/backend/desktop requirements']
    if len(parity) != len(set(parity)) or not parity:
        raise ValueError('Parity requirements missing or contain duplicate IDs')
    feature = [(x.source, x.key) for x in items if x.kind == FEATURE_PLAN_KIND]
    if len(feature) != len(set(feature)):
        dup = sorted({k for k in feature if feature.count(k) > 1})
        raise ValueError(f'Feature-plan task id listed twice in one plan: {dup}')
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
Also included: all UNX section-3 task rows, the task rows of the registered
feature plans (NRT, NFL, RCR, NNS, OGEC, MPI, MPX, SWM, NT, SWP, DEV, CLI, MDC, ALR; see FEATURE_PLANS
in the generator), PAR/BR/DR requirement rows, and selected explicitly
registered non-checkbox action/milestone sections. See PLAN_SECTIONS in the
generator for exact section boundaries. Source lines are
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
        elif path.as_posix() in FEATURE_PLANS:
            mode = 'checkboxes + feature-plan task rows'
        elif path == CAP:
            mode = 'CAP checkbox catalog'
        total, completed, needs_review, independently_verified = entry_counts(per_source.get(path.as_posix(), []))
        out.append(f'{path.as_posix()} | {mode} | total={total} | source-claimed complete={completed} | needs review={needs_review} | independently verified={independently_verified} | not independently verified={total - independently_verified}\n')
    order = ['UNX task backlog', FEATURE_PLAN_KIND, 'Unmarked plan actions and milestones',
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
SOURCE_CLAIMS_DONE_ROWS = {counts['source-claims-done']}
SOURCE_PARTIAL_ROWS = {counts['source-partial']}
SOURCE_UNCHECKED_CHECKBOXES = {counts['source-unchecked']}
SOURCE_UNMARKED_ENTRIES = {counts['source-unmarked']}
SOURCE_CHECKED_OR_CLAIMED_DONE = {counts['source-checked'] + counts['source-claims-done']}
SOURCE_PARTIAL_UNCHECKED_OR_UNMARKED = {counts['source-partial'] + counts['source-unchecked'] + counts['source-unmarked']}
FEATURE_PLAN_TASK_ROWS = {len(groups.get(FEATURE_PLAN_KIND, []))}
FEATURE_PLAN_ROWS_CLAIMED_DONE = {sum(x.state == 'source-claims-done' for x in groups.get(FEATURE_PLAN_KIND, []))}
FEATURE_PLAN_ROWS_PARTIAL = {sum(x.state == 'source-partial' for x in groups.get(FEATURE_PLAN_KIND, []))}
FEATURE_PLAN_ROWS_NOT_STARTED = {sum(x.state in ('source-unchecked', 'source-unmarked') for x in groups.get(FEATURE_PLAN_KIND, []))}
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
feature-plan task rows (NRT, NFL, RCR, NNS, OGEC, MPI, MPX, SWM, NT, SWP, MDC, ALR),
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
    missing = [p for p in [UNX, PARITY, CAP, *(Path(x) for x in PLAN_SECTIONS),
                           *(Path(x) for x in FEATURE_PLANS)] if p not in paths]
    if missing:
        raise ValueError(f'Expected plan(s) not reachable from master: {missing}')
    items = extract(ROOT, paths)
    validate(items, ROOT)
    # Fail closed if a registered feature plan yields no task rows: a changed
    # table layout must not silently drop a whole plan from the totals.
    for plan in FEATURE_PLANS:
        if not any(x.kind == FEATURE_PLAN_KIND and x.source == plan for x in items):
            raise ValueError(f'Feature plan has no task rows (table format changed?): {plan}')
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
