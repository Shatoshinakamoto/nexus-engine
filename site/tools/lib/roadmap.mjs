/**
 * File: site/tools/lib/roadmap.mjs
 * Purpose: Load the roadmap census the repository already generates and turn it
 *          into the data behind the site's "Roadmap and status" pages, using the
 *          project's own status vocabulary (docs/qa/real-run/README.md):
 *
 *            verified
 *            implemented, tests pass, acceptance not run
 *            implemented, not tested
 *            partial
 *            blocked
 *            planned
 *
 * How a row gets its label (the site never invents a stronger one):
 *   - "verified" only when the census marks the row independently verified
 *     (the REVIEWED_ROWS list in scripts/master-roadmap-inventory.py).
 *   - A row the plan itself claims done is "implemented, tests pass, acceptance
 *     not run" only when at least one archived test run in HistoryTest/ names
 *     the row's id and that run's verdict is "pass"; otherwise it is
 *     "implemented, not tested" (the vocabulary's default when no run mentions it).
 *   - "partial", "blocked" and "planned" are taken from the plan as written.
 *
 * Inputs:  docs/roadmap/MASTER-ROADMAP-CHECKLIST.txt, MASTER-ROADMAP-TOTALS.txt,
 *          MASTER-ROADMAP-EVIDENCE.txt, PROJECT.md,
 *          docs/roadmap/DESKTOP-UI-PORT-GOALS.md,
 *          docs/roadmap/NXLLM-ROADMAP.md,
 *          docs/roadmap/VERIFICATION-AND-DEBUG-GOALS.md,
 *          docs/RELEASE-VALIDATION.md, the plan files, HistoryTest/INDEX.csv and
 *          HistoryTest/runs/<run>/RUN.md (all read only).
 * Outputs: plain data for build.mjs.
 *
 * Security controls: read-only; fixed paths below the repository root (CWE-22);
 *          linear scans (CWE-1333); extracted roadmap text passed through
 *          `scrubText()` (CWE-200). The run folders are a development record:
 *          only run ids, dates, areas and verdicts are taken from them, never
 *          log contents (CWE-532).
 *
 * Dependencies: Node standard library only, plus `./scrub.mjs`.
 */

import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { scrubText } from './scrub.mjs';

/** The registered feature plans: id prefix -> plan file and display title. */
export const PLANS = [
  { key: 'NRT', file: 'docs/roadmap/NATIVE-RUNTIME-PLAN.md', title: 'Native runtime for every model type', learn: 'learn/engine.html' },
  { key: 'NFL', file: 'docs/roadmap/NATIVE-FORMAT-LOADING-PLAN.md', title: 'Native loading of other formats (GGUF, safetensors, Ollama, LM Studio)', learn: 'learn/direct-loading.html' },
  { key: 'RCR', file: 'docs/roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md', title: 'Rubik\'s Cube runtime', learn: 'learn/rubiks-cube-runtime.html' },
  { key: 'NNS', file: 'docs/roadmap/NEURO-SYNAPTIC-PLAN.md', title: 'Neuro-Synaptic runtime and the .nxn container', learn: 'learn/neuro-synaptic.html' },
  { key: 'OGEC', file: 'docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md', title: 'Omnimodal generative cortex', learn: 'learn/generative-cortex.html' },
  { key: 'MPI', file: 'docs/roadmap/MID-PROMPT-INJECTION-PLAN.md', title: 'Mid-prompt injection', learn: 'learn/mid-prompt-injection.html' },
  { key: 'MPX', file: 'docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md', title: 'Mid-prompt extensions: context updates, queued follow-ups, budget extension', learn: 'learn/mid-prompt-injection.html' },
  { key: 'SWM', file: 'docs/roadmap/PEER-SWARM-PLAN.md', title: 'Peer swarm: automatic peering and slice swarms', learn: 'learn/peer-swarm.html' },
  { key: 'NT', file: 'docs/roadmap/NETWORK-TRAINING-ROADMAP.md', title: 'Network training (.nxu and .nxz)', learn: 'learn/network-training.html' },
  { key: 'SWP', file: 'docs/roadmap/SWEEP-MODES-ROADMAP.md', title: 'Sweep modes and retrieval settings', learn: 'learn/sweep-modes.html' },
  { key: 'DBA', file: 'docs/roadmap/DBRT-ARCHITECTURE-PLAN.md', title: 'Database architectures (.dbrt, .dbex, .dbar)', learn: 'lab/dbrt-architecture.html' },
  { key: 'LRN', file: 'docs/roadmap/DB-SELF-LEARNING-PLAN.md', title: 'Self-learning databases and experience memory', learn: 'lab/experience-memory.html' },
  { key: 'EMB', file: 'docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md', title: 'Embodied intelligence databases (nexus-embodb)', learn: 'lab/embodied-databases.html' },
  { key: 'ARX', file: 'docs/roadmap/ARTEX-INTEGRATION-PLAN.md', title: 'ARTEX integration and native agent safety', learn: 'reference/commands/nexus-artex.html' },
];

/** Status keys in display order with their exact vocabulary wording. */
export const STATUS = [
  { key: 'verified', label: 'verified', help: 'The row\'s whole done-when text ran on real code and the run is archived. Set only by an independent review.' },
  { key: 'tested', label: 'implemented, tests pass, acceptance not run', help: 'Code is merged and an archived passing test run names this task. The full acceptance text has not been run independently.' },
  { key: 'untested', label: 'implemented, not tested', help: 'The plan says it is built, but no archived test run names this task.' },
  { key: 'partial', label: 'partial', help: 'Some of the done-when text is built; the rest is missing or blocked.' },
  { key: 'blocked', label: 'blocked', help: 'Needs an owner decision, a credential, or hardware that is not available.' },
  { key: 'planned', label: 'planned', help: 'Not built.' },
];

/** Parse the generated checklist into sections of entries. */
function parseChecklist(text) {
  const sections = [];
  let cur = null; let last = null;
  for (const line of text.split('\n')) {
    const head = /^===== (.+?) \| total=(\d+) \|/.exec(line);
    if (head) { cur = { name: head[1], total: Number(head[2]), entries: [] }; sections.push(cur); last = null; continue; }
    if (!cur) continue;
    const item = /^\[( |x)\] (.*)$/.exec(line);
    if (item) {
      const bar = item[2].indexOf(' | ');
      last = { mark: item[1], id: bar === -1 ? item[2] : item[2].slice(0, bar), title: bar === -1 ? '' : item[2].slice(bar + 3) };
      cur.entries.push(last);
      continue;
    }
    const meta = /^\s+source=([^|]+?):(\d+) \| ([a-z-]+) \| independently-verified=(yes|no)(?: \| (.*))?$/.exec(line);
    if (meta && last) {
      last.file = meta[1]; last.line = Number(meta[2]); last.state = meta[3]; last.verified = meta[4] === 'yes'; last.detail = meta[5] || '';
    }
  }
  return sections;
}

/** `KEY = number` pairs of the totals file. */
function parseTotals(text) {
  const out = {};
  for (const m of text.matchAll(/^([A-Z_]+) = (\d+)$/gm)) out[m[1]] = Number(m[2]);
  const cats = [];
  for (const m of text.matchAll(/^(.+?): total=(\d+); checked=(\d+); claims-done=(\d+); partial=(\d+); unchecked=(\d+); unmarked=(\d+); independently-verified=(\d+)$/gm)) {
    cats.push({ name: m[1], total: +m[2], checked: +m[3], claimsDone: +m[4], partial: +m[5], unchecked: +m[6], unmarked: +m[7], verified: +m[8] });
  }
  return { numbers: out, categories: cats };
}

/** Split one Markdown table row into trimmed cells (pipes inside `code` are kept). */
function cells(line) {
  const out = []; let cur = ''; let tick = false;
  const body = line.trim().replace(/^\|/, '').replace(/\|\s*$/, '');
  for (let i = 0; i < body.length; i += 1) {
    const c = body[i];
    if (c === '`') tick = !tick;
    if (c === '\\' && body[i + 1] === '|') { cur += '|'; i += 1; continue; }
    if (c === '|' && !tick) { out.push(cur.trim()); cur = ''; continue; }
    cur += c;
  }
  out.push(cur.trim());
  return out;
}

/**
 * Index of archived test runs: id, date, area, verdict and the task ids each RUN.md names.
 * @returns {{runs: Map<string, object>, byTask: Map<string, string[]>}}
 */
function loadRuns(repo, idPattern) {
  const runs = new Map(); const byTask = new Map();
  const index = join(repo, 'HistoryTest/INDEX.csv');
  if (!existsSync(index)) return { runs, byTask };
  for (const line of readFileSync(index, 'utf8').replace(/\r\n/g, '\n').split('\n').slice(1)) {
    const f = line.split(',');
    if (f.length < 7) continue;
    runs.set(f[0], { id: f[0], date: f[1], area: f[2], verdict: f[6].trim() });
  }
  const dir = join(repo, 'HistoryTest/runs');
  if (!existsSync(dir)) return { runs, byTask };
  for (const run of readdirSync(dir)) {
    const p = join(dir, run, 'RUN.md');
    if (!existsSync(p)) continue;
    const text = readFileSync(p, 'utf8');
    const seen = new Set(text.match(idPattern) || []);
    for (const id of seen) {
      if (!byTask.has(id)) byTask.set(id, []);
      byTask.get(id).push(run);
    }
  }
  return { runs, byTask };
}

/** Parse PROJECT.md milestone table (`M1`..`M10+`) and capability table (`F-01`..`F-NN`). */
function parseProjectTables(text) {
  const milestones = [];
  const capabilities = [];
  for (const line of text.split('\n')) {
    if (!line.startsWith('|')) continue;
    const c = cells(line);
    if (c.length >= 5 && /^\d+$/.test(c[0]) && /\*\*M\d+/.test(c[1])) {
      const mId = (c[1].match(/M\d+/) || [''])[0];
      milestones.push({
        num: Number(c[0]),
        id: mId,
        name: scrubText(c[1].replace(/\*\*/g, '')),
        scope: scrubText(c[2]),
        deps: scrubText(c[3]),
        status: scrubText(c[4]),
      });
    } else if (c.length >= 4 && /^F-\d+/.test(c[0])) {
      capabilities.push({
        id: scrubText(c[0]),
        name: scrubText(c[1]),
        summary: scrubText(c[2]),
        milestone: scrubText(c[3]),
        spec: scrubText(c[4] || ''),
      });
    }
  }
  return { milestones, capabilities };
}

/** Parse UIP-01..UIP-13 desktop parity checklist from DESKTOP-UI-PORT-GOALS.md. */
function parseUipGoals(text) {
  const out = [];
  for (const line of text.split('\n')) {
    const m = /^-\s+\[([ xX])\]\s+\*\*(UIP-\d+)\*\*\s+(.+)$/.exec(line);
    if (m) out.push({ id: m[2], done: m[1].toLowerCase() === 'x', text: scrubText(m[3].trim()) });
  }
  return out;
}

/**
 * Parse `docs/roadmap/NXLLM-ROADMAP.md` Section 6 (`N1`–`N10` / `M9` / `M10` /
 * `UNX-P0…P9`) phases, exit gates, and all `- [x]` / `- [ ]` checklist items.
 */
function parseNxllmRoadmap(text) {
  const lines = text.split('\n');
  const phases = [];
  const checklist = [];
  let inSection6 = false;
  let curPhase = null;
  let curCheck = null;
  let curExitGate = false;

  for (const rawLine of lines) {
    if (/^##\s+6\.\s+Phased plan\b/i.test(rawLine)) { inSection6 = true; continue; }
    if (inSection6 && /^##\s+7\.\s+/.test(rawLine)) { inSection6 = false; curPhase = null; curCheck = null; curExitGate = false; break; }
    if (!inSection6) continue;

    const pm = /^###\s+(.+?)\s*$/.exec(rawLine);
    if (pm) {
      const heading = scrubText(pm[1].trim());
      const parts = heading.split(/\s+[—-]\s+/);
      const id = (parts[0] || heading).trim();
      const title = (parts.slice(1).join(' — ') || heading).trim();
      curPhase = { id, title, heading, exitGate: '', items: [] };
      phases.push(curPhase);
      curCheck = null;
      curExitGate = false;
      continue;
    }

    if (!curPhase) continue;

    const cm = /^-\s+\[([ xX])\]\s+(.+)$/.exec(rawLine);
    if (cm) {
      curExitGate = false;
      curCheck = {
        phase: curPhase.id,
        done: cm[1].toLowerCase() === 'x',
        text: scrubText(cm[2].trim()),
      };
      curPhase.items.push(curCheck);
      checklist.push(curCheck);
      continue;
    }

    const eg = /^(?:-\s+)?\*\*Exit gates?:\*\*\s*(.*)$/i.exec(rawLine.trim());
    if (eg) {
      curCheck = null;
      curExitGate = true;
      curPhase.exitGate = scrubText(eg[1].trim());
      continue;
    }

    // Multi-line continuation of an active checkbox or exit-gate paragraph.
    if (curCheck && /^\s{2,}\S/.test(rawLine)) {
      curCheck.text = scrubText(`${curCheck.text} ${rawLine.trim()}`);
      continue;
    }
    if (curExitGate && rawLine.trim() && !/^[-*#]/.test(rawLine.trim())) {
      curPhase.exitGate = scrubText(`${curPhase.exitGate} ${rawLine.trim()}`.trim());
      continue;
    }
    if (!rawLine.trim()) {
      curCheck = null;
      curExitGate = false;
    }
  }

  const done = checklist.filter((c) => c.done).length;
  return {
    phases,
    checklist,
    done,
    open: checklist.length - done,
    total: checklist.length,
  };
}

/**
 * Parse `docs/roadmap/VERIFICATION-AND-DEBUG-GOALS.md`:
 * `G1.1`–`G10.5` verified goals and all live root-cause defect rows.
 */
function parseVdgGoals(text) {
  const goals = [];
  const groups = [];
  const defects = [];
  let curGroup = null;
  let inDefectTable = false;

  for (const line of text.split('\n')) {
    const gm = /^###\s+Goal\s+(\d+)\s+[—-]\s+(.+)$/.exec(line);
    if (gm) {
      curGroup = { num: Number(gm[1]), id: `G${gm[1]}`, title: scrubText(gm[2].trim()), total: 0, done: 0 };
      groups.push(curGroup);
      continue;
    }

    const item = /^-\s+\[([ xX])\]\s+\*\*(G\d+\.\d+)\*\*\s+(.+)$/.exec(line);
    if (item) {
      const done = item[1].toLowerCase() === 'x';
      goals.push({
        id: item[2],
        group: curGroup ? curGroup.id : item[2].split('.')[0],
        groupTitle: curGroup ? curGroup.title : '',
        done,
        text: scrubText(item[3].trim()),
      });
      if (curGroup) {
        curGroup.total += 1;
        if (done) curGroup.done += 1;
      }
      continue;
    }

    if (/^##\s+Live Defect\b/i.test(line)) { inDefectTable = true; continue; }
    if (inDefectTable && /^##\s+/.test(line)) { inDefectTable = false; continue; }
    if (inDefectTable && line.startsWith('|')) {
      const c = cells(line);
      if (c.length >= 5 && /^\d+$/.test(c[0])) {
        defects.push({
          num: Number(c[0]),
          area: scrubText(c[1]),
          defect: scrubText(c[2]),
          rootCause: scrubText(c[3]),
          status: scrubText(c[4]),
        });
      }
    }
  }

  const done = goals.filter((g) => g.done).length;
  return {
    groups,
    goals,
    defects,
    done,
    open: goals.length - done,
    total: goals.length,
  };
}

/** Parse `M5` Gate F & Gate H checklists from `docs/RELEASE-VALIDATION.md`. */
function parseM5ReleaseGates(text) {
  const gates = [];
  let cur = null;
  let curItem = null;

  for (const line of text.split('\n')) {
    const hm = /^##\s+\d+\.\s+(Gate\s+[FH])\s+[—-]\s+(.+)$/i.exec(line);
    if (hm) {
      cur = { id: hm[1], title: scrubText(hm[2].trim()), items: [] };
      gates.push(cur);
      curItem = null;
      continue;
    }
    if (/^##\s+/.test(line)) {
      cur = null;
      curItem = null;
      continue;
    }
    if (!cur) continue;

    const cm = /^-\s+\[([ xX])\]\s+(.+)$/.exec(line);
    if (cm) {
      curItem = {
        gate: cur.id,
        done: cm[1].toLowerCase() === 'x',
        text: scrubText(cm[2].trim()),
      };
      cur.items.push(curItem);
      continue;
    }
    if (curItem && /^\s{2,}\S/.test(line)) {
      curItem.text = scrubText(`${curItem.text} ${line.trim()}`);
      continue;
    }
    if (!line.trim()) curItem = null;
  }

  const items = gates.flatMap((g) => g.items);
  const done = items.filter((i) => i.done).length;
  return {
    gates,
    items,
    done,
    open: items.length - done,
    total: items.length,
  };
}

/** Vocabulary status of one census entry. */
function statusOf(entry, evidence, runs) {
  if (entry.verified) return 'verified';
  const text = (entry.status || '').trim().toLowerCase();
  if (entry.state === 'source-claims-done' || entry.state === 'source-checked') {
    const passed = (evidence || []).some((r) => runs.get(r) && runs.get(r).verdict === 'pass');
    return passed ? 'tested' : 'untested';
  }
  if (entry.state === 'source-partial') return 'partial';
  if (text.startsWith('blocked')) return 'blocked';
  return 'planned';
}

/**
 * Load everything the roadmap pages need.
 * @param {string} repo absolute repository root
 */
export function loadRoadmap(repo) {
  const read = (p) => readFileSync(join(repo, p), 'utf8').replace(/\r\n/g, '\n');
  const sections = parseChecklist(read('docs/roadmap/MASTER-ROADMAP-CHECKLIST.txt'));
  const totals = parseTotals(read('docs/roadmap/MASTER-ROADMAP-TOTALS.txt'));
  const feature = sections.find((s) => s.name === 'Feature-plan task rows');
  const unxSec = sections.find((s) => s.name === 'UNX task backlog');
  if (!feature || !unxSec) throw new Error('roadmap.mjs: census sections not found; run scripts/master-roadmap-inventory.py');

  const idPattern = /\b(?:NRT|NFL|RCR|NNS|OGEC|MPI|MPX|SWM|NT|SWP|UIP|UNX)-(?:[A-Z]+-?)?\d+[a-z]?\b/g;
  const { runs, byTask } = loadRuns(repo, idPattern);

  // Full status text: the census truncates it, so read the Status cell from the plan line itself.
  const fileLines = new Map();
  const lineOf = (file, n) => {
    if (!fileLines.has(file)) fileLines.set(file, existsSync(join(repo, file)) ? read(file).split('\n') : []);
    return fileLines.get(file)[n - 1] || '';
  };
  const statusCol = new Map();
  const statusColumn = (file, n) => {
    const lines = (lineOf(file, 1), fileLines.get(file));
    for (let i = n - 2; i >= 0; i -= 1) {
      if (!lines[i].trim().startsWith('|')) return -1;
      if (/^\|\s*:?-{3,}/.test(lines[i]) && i > 0) {
        const head = cells(lines[i - 1]).map((c) => c.toLowerCase());
        return head.indexOf('status');
      }
    }
    return -1;
  };

  const plans = PLANS.map((p) => ({ ...p, rows: [], counts: {} }));
  for (const e of feature.entries) {
    const plan = plans.find((p) => p.file === e.file);
    if (!plan) continue;
    const key = `${e.file}`;
    const row = cells(lineOf(e.file, e.line));
    let col = statusCol.get(`${key}:${e.line}`);
    if (col === undefined) { col = statusColumn(e.file, e.line); statusCol.set(`${key}:${e.line}`, col); }
    e.status = col >= 0 && row[col] !== undefined ? row[col] : '';
    e.evidence = (byTask.get(e.id) || []).sort();
    e.site = statusOf(e, e.evidence, runs);
    plan.rows.push(e);
  }
  for (const p of plans) for (const s of STATUS) p.counts[s.key] = p.rows.filter((r) => r.site === s.key).length;

  // UNX rows: the repository's own evidence triage supplies the class.
  const triage = new Map();
  const evPath = join(repo, 'docs/roadmap/MASTER-ROADMAP-EVIDENCE.txt');
  if (existsSync(evPath)) {
    for (const m of readFileSync(evPath, 'utf8').replace(/\r\n/g, '\n').matchAll(/^(UNX-[A-Z]+-\d+) \| ([^|]+?) \|/gm)) triage.set(m[1], m[2].trim());
  }
  const unx = unxSec.entries.map((e) => {
    const phase = /phase=([^;]+)/.exec(e.detail || '');
    const cls = triage.get(e.id) || '';
    let site;
    if (e.verified) site = 'verified';
    else if (e.state === 'source-partial') site = 'partial';
    else if (/^tests pass/.test(cls)) site = 'tested';
    else site = 'untested';
    return { ...e, phase: phase ? phase[1].trim() : '', triage: cls, site, evidence: (byTask.get(e.id) || []).sort() };
  });
  const unxCounts = {};
  for (const s of STATUS) unxCounts[s.key] = unx.filter((r) => r.site === s.key).length;

  const all = {};
  for (const s of STATUS) all[s.key] = plans.reduce((n, p) => n + p.counts[s.key], 0);

  const projectMeta = existsSync(join(repo, 'PROJECT.md')) ? parseProjectTables(read('PROJECT.md')) : { milestones: [], capabilities: [] };
  const uipGoals = existsSync(join(repo, 'docs/roadmap/DESKTOP-UI-PORT-GOALS.md')) ? parseUipGoals(read('docs/roadmap/DESKTOP-UI-PORT-GOALS.md')) : [];
  const nxllm = existsSync(join(repo, 'docs/roadmap/NXLLM-ROADMAP.md'))
    ? parseNxllmRoadmap(read('docs/roadmap/NXLLM-ROADMAP.md'))
    : { phases: [], checklist: [], done: 0, open: 0, total: 0 };
  const vdg = existsSync(join(repo, 'docs/roadmap/VERIFICATION-AND-DEBUG-GOALS.md'))
    ? parseVdgGoals(read('docs/roadmap/VERIFICATION-AND-DEBUG-GOALS.md'))
    : { groups: [], goals: [], defects: [], done: 0, open: 0, total: 0 };
  const m5Gates = existsSync(join(repo, 'docs/RELEASE-VALIDATION.md'))
    ? parseM5ReleaseGates(read('docs/RELEASE-VALIDATION.md'))
    : { gates: [], items: [], done: 0, open: 0, total: 0 };

  return {
    totals, sections: sections.map((s) => ({ name: s.name, total: s.total })), plans, featureCounts: all,
    unx, unxCounts, runs, runCount: runs.size,
    milestones: projectMeta.milestones, capabilities: projectMeta.capabilities, uipGoals,
    nxllm, vdg, m5Gates,
    verdicts: [...runs.values()].reduce((a, r) => { a[r.verdict] = (a[r.verdict] || 0) + 1; return a; }, {}),
  };
}
