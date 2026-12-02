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
 *          MASTER-ROADMAP-EVIDENCE.txt, the plan files, HistoryTest/INDEX.csv and
 *          HistoryTest/runs/<run>/RUN.md (all read only).
 * Outputs: plain data for build.mjs.
 *
 * Security controls: read-only; fixed paths below the repository root (CWE-22);
 *          linear scans (CWE-1333). The run folders are a development record:
 *          only run ids, dates, areas and verdicts are taken from them, never
 *          log contents (CWE-532).
 *
 * Dependencies: Node standard library only.
 */

import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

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
      milestones.push({ num: Number(c[0]), id: mId, name: c[1].replace(/\*\*/g, ''), scope: c[2], deps: c[3], status: c[4] });
    } else if (c.length >= 4 && /^F-\d+/.test(c[0])) {
      capabilities.push({ id: c[0], name: c[1], summary: c[2], milestone: c[3], spec: c[4] || '' });
    }
  }
  return { milestones, capabilities };
}

/** Parse UIP-01..UIP-13 desktop parity checklist from DESKTOP-UI-PORT-GOALS.md. */
function parseUipGoals(text) {
  const out = [];
  for (const line of text.split('\n')) {
    const m = /^-\s+\[([ xX])\]\s+\*\*(UIP-\d+)\*\*\s+(.+)$/.exec(line);
    if (m) out.push({ id: m[2], done: m[1].toLowerCase() === 'x', text: m[3].trim() });
  }
  return out;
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

  return {
    totals, sections: sections.map((s) => ({ name: s.name, total: s.total })), plans, featureCounts: all,
    unx, unxCounts, runs, runCount: runs.size,
    milestones: projectMeta.milestones, capabilities: projectMeta.capabilities, uipGoals,
    verdicts: [...runs.values()].reduce((a, r) => { a[r.verdict] = (a[r.verdict] || 0) + 1; return a; }, {}),
  };
}
