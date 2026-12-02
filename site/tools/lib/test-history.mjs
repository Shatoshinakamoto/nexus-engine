/**
 * File: site/tools/lib/test-history.mjs
 * Purpose: Read `HistoryTest/INDEX.csv` and every run directory inside
 *          `HistoryTest/runs/` to build the public TestHistory archive pages
 *          and the scrubbed JSON dataset (`site/assets/history-runs.json`) that
 *          powers the interactive browser search, verdict filter, area filter
 *          and expandable run inspection cards.
 *
 * Inputs:  `HistoryTest/INDEX.csv` and `HistoryTest/runs/<id>/{RUN.md,command.txt,
 *          manifest.json,INVALID.md,results/summary.txt}` (read only).
 * Outputs: `{ runs, stats, areas, waves, clientJson }` + HTML gen blocks.
 *
 * Trust boundary: `HistoryTest/` is a development evidence archive that may
 *          reference local paths, machine identifiers or command flags. Every
 *          field placed into public HTML or `history-runs.json` passes through
 *          `scrubText()` before emission (CWE-200, CWE-532).
 *
 * Security controls:
 *   - CWE-22: reads strictly inside fixed `HistoryTest/` paths under `repo`.
 *   - CWE-79: all HTML output escaped with `esc` / `escAttr`.
 *   - CWE-200 / CWE-532: all summaries, commands, machine labels, artifact
 *     filenames and RUN.md excerpts are scrubbed and length-bounded; raw
 *     unredacted logs are never dumped.
 *
 * Dependencies: Node standard library (`fs`, `path`), `./md.mjs`, `./scrub.mjs`.
 */

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { esc, escAttr } from './md.mjs';
import { scrubText } from './scrub.mjs';

const TASK_RE = /\b(?:NRT|NFL|RCR|NNS|OGEC|MPI|MPX|SWM|NT|SWP|UIP|UNX)-(?:[A-Z]+-?)?\d+[a-z]?\b/g;

/** Parse one RFC-4180 CSV line cleanly (handles quoted commas). */
function parseCsvLine(line) {
  const out = [];
  let cur = '';
  let inQ = false;
  for (let i = 0; i < line.length; i += 1) {
    const c = line[i];
    if (inQ) {
      if (c === '"' && line[i + 1] === '"') { cur += '"'; i += 1; }
      else if (c === '"') inQ = false;
      else cur += c;
    } else if (c === '"') {
      inQ = true;
    } else if (c === ',') {
      out.push(cur); cur = '';
    } else {
      cur += c;
    }
  }
  out.push(cur);
  return out;
}

/** Pick up to 8 high-signal artifact filenames from a run directory, strictly scrubbed. */
function selectArtifactFiles(fileList) {
  const boilerplate = new Set(['RUN.md', 'manifest.json', 'environment.md', 'command.txt']);
  const cleaned = [];
  for (const raw of fileList) {
    const f = scrubText(String(raw || '')).replace(/\\/g, '/').trim();
    if (!f || f.length > 100) continue;
    cleaned.push(f);
  }
  const unique = [...new Set(cleaned)];
  // Prefer results/, artifacts/, INVALID.md, NOTES.md, logs/ before boilerplate metadata files.
  const priority = (f) => {
    if (/INVALID\.md|NOTES\.md/i.test(f)) return 0;
    if (/^results\//i.test(f)) return 1;
    if (/\.(jsonl?|csv|md|svg|png)$/i.test(f) && !boilerplate.has(f)) return 2;
    if (/^artifacts\//i.test(f)) return 3;
    if (/^logs\//i.test(f)) return 4;
    if (!boilerplate.has(f)) return 5;
    return 6;
  };
  unique.sort((a, b) => priority(a) - priority(b) || a.localeCompare(b));
  return unique.slice(0, 8);
}

/**
 * Extract a compact (<= 260 chars), strictly scrubbed findings/verdict excerpt
 * from RUN.md beyond the 1-line summary.
 */
function extractRunNote(mdRaw, summary) {
  if (!mdRaw) return '';
  const text = mdRaw.replace(/\r\n/g, '\n');
  const sections = new Map();
  let curHeading = '';
  let buf = [];
  for (const line of text.split('\n')) {
    const hm = /^##\s+(.+?)\s*$/.exec(line);
    if (hm) {
      if (curHeading) sections.set(curHeading.toLowerCase(), buf.join('\n').trim());
      curHeading = hm[1];
      buf = [];
      continue;
    }
    if (curHeading) buf.push(line);
  }
  if (curHeading) sections.set(curHeading.toLowerCase(), buf.join('\n').trim());

  const cleanBlock = (raw) => {
    if (!raw) return '';
    const kept = [];
    for (const line of raw.split('\n')) {
      const t = line.trim();
      if (!t) continue;
      if (/^(?:none recorded\.?|no reason recorded\.?|none\.?|n\/a)$/i.test(t)) continue;
      if (/^passed\s+.+failed\s+/i.test(t)) continue;
      if (/^the run was made elsewhere/i.test(t)) continue;
      if (/^(?:commands|environment):\s*see\b/i.test(t)) continue;
      if (/^collected from\b/i.test(t)) continue;
      kept.push(t.replace(/^[-*]\s+/, ''));
    }
    return scrubText(kept.join(' ')).replace(/\s+/g, ' ').trim();
  };

  // Assemble highest-value non-redundant context: verdict rationale, failures/analysis, results, then what was tested.
  const verdictKey = [...sections.keys()].find((k) => k.startsWith('verdict'));
  const parts = [];
  const candidates = [
    verdictKey ? cleanBlock(sections.get(verdictKey)) : '',
    cleanBlock(sections.get('failures and analysis')),
    cleanBlock(sections.get('results')),
    cleanBlock(sections.get('what was tested and why')),
  ].filter(Boolean);

  const normSummary = (summary || '').toLowerCase().replace(/\s+/g, ' ').trim();
  for (const c of candidates) {
    const normC = c.toLowerCase();
    if (normSummary && (normC === normSummary || normSummary.includes(normC))) continue;
    if (parts.some((p) => p.toLowerCase().includes(normC))) continue;
    parts.push(c);
    if (parts.join(' · ').length >= 260) break;
  }

  let joined = scrubText(parts.join(' · ')).trim();
  if (joined.length > 260) {
    joined = `${joined.slice(0, 257).replace(/\s+\S*$/, '')}…`;
  }
  return joined;
}

/**
 * Load all archived HistoryTest runs with scrubbed metadata.
 * @param {string} repo absolute repository root
 */
export function loadTestHistory(repo) {
  const indexMap = new Map();
  const csvPath = join(repo, 'HistoryTest', 'INDEX.csv');
  if (existsSync(csvPath)) {
    const lines = readFileSync(csvPath, 'utf8').replace(/\r\n/g, '\n').split('\n').slice(1);
    for (const line of lines) {
      if (!line.trim()) continue;
      const f = parseCsvLine(line);
      if (f.length < 7) continue;
      indexMap.set(f[0].trim(), {
        id: scrubText(f[0].trim()),
        date: scrubText(f[1].trim()),
        area: scrubText(f[2].trim()) || 'other',
        commit: scrubText(f[3].trim()),
        branch: scrubText(f[4].trim()),
        machine: scrubText(f[5].trim()),
        verdict: scrubText((f[6].trim() || 'unknown').toLowerCase()),
        passed: f[7] ? Number(f[7]) : null,
        failed: f[8] ? Number(f[8]) : null,
        skipped: f[9] ? Number(f[9]) : null,
        summary: scrubText((f[10] || '').trim()),
      });
    }
  }

  const runsDir = join(repo, 'HistoryTest', 'runs');
  const allDirs = existsSync(runsDir) ? readdirSync(runsDir).sort() : [];
  const runs = [];

  for (const id of allDirs) {
    const abs = join(runsDir, id);
    if (!statSync(abs).isDirectory()) continue;
    const base = indexMap.get(id) || {
      id: scrubText(id),
      date: scrubText(id.slice(0, 10)),
      area: scrubText(id.split('_')[2] || 'other'),
      commit: scrubText(id.split('_').pop() || ''),
      branch: '',
      machine: '',
      verdict: 'recorded',
      passed: null,
      failed: null,
      skipped: null,
      summary: '',
    };

    const cmdPath = join(abs, 'command.txt');
    const command = existsSync(cmdPath)
      ? scrubText(readFileSync(cmdPath, 'utf8')).trim().replace(/\s+/g, ' ').slice(0, 220)
      : '';

    const invalidPath = join(abs, 'INVALID.md');
    const invalidNote = existsSync(invalidPath)
      ? scrubText(readFileSync(invalidPath, 'utf8')).trim().replace(/\s+/g, ' ').slice(0, 220)
      : '';

    let filesCount = 0;
    let rawFiles = [];
    const manifestPath = join(abs, 'manifest.json');
    if (existsSync(manifestPath)) {
      try {
        const mj = JSON.parse(readFileSync(manifestPath, 'utf8'));
        rawFiles = Object.keys(mj.files || {});
        filesCount = rawFiles.length;
      } catch { /* ignore */ }
    }
    if (!rawFiles.length) {
      try {
        rawFiles = readdirSync(abs);
        filesCount = rawFiles.length;
      } catch { /* ignore */ }
    }
    const files = selectArtifactFiles(rawFiles);

    let tasks = [];
    let note = '';
    const runMdPath = join(abs, 'RUN.md');
    if (existsSync(runMdPath)) {
      const md = readFileSync(runMdPath, 'utf8');
      tasks = [...new Set(md.match(TASK_RE) || [])].slice(0, 12);
      note = extractRunNote(md, base.summary);
    }

    runs.push({
      ...base,
      verdict: invalidNote && base.verdict === 'recorded' ? 'invalid' : base.verdict,
      command,
      invalidNote,
      filesCount,
      files,
      note,
      tasks,
    });
  }

  // Sort newest first for display.
  runs.sort((a, b) => b.id.localeCompare(a.id));

  const verdicts = { pass: 0, fail: 0, partial: 0, invalid: 0, other: 0 };
  const areaMap = new Map();
  for (const r of runs) {
    if (r.verdict in verdicts) verdicts[r.verdict] += 1;
    else verdicts.other += 1;
    if (!areaMap.has(r.area)) areaMap.set(r.area, { area: r.area, total: 0, pass: 0, fail: 0, partial: 0, invalid: 0, latest: r.date });
    const a = areaMap.get(r.area);
    a.total += 1;
    if (r.verdict === 'pass') a.pass += 1;
    else if (r.verdict === 'fail') a.fail += 1;
    else if (r.verdict === 'partial') a.partial += 1;
    else if (r.verdict === 'invalid') a.invalid += 1;
  }
  const areas = [...areaMap.values()].sort((a, b) => b.total - a.total || a.area.localeCompare(b.area));

  // Real-run waves W1..W8 highlighted summary
  const waves = runs.filter((r) => /^w[1-8]\b|w[1-8]-/i.test(r.area) || /_w[1-8]-/i.test(r.id));

  // Compact client JSON payload for browser-side interactive search & expandable inspection.
  const clientData = {
    total: runs.length,
    verdicts,
    areas: areas.map((a) => ({ area: a.area, total: a.total, pass: a.pass, fail: a.fail })),
    runs: runs.map((r) => ({
      id: r.id,
      d: r.date.slice(0, 10),
      a: r.area,
      c: r.commit,
      m: r.machine,
      v: r.verdict,
      p: r.passed,
      f: r.failed,
      s: r.summary.slice(0, 220),
      cmd: r.command,
      fc: r.filesCount,
      files: r.files,
      note: r.note,
      inv: r.invalidNote,
      t: r.tasks,
    })),
  };

  return { runs, verdicts, areas, waves, clientJson: JSON.stringify(clientData) };
}

/** Build-time HTML generators for the TestHistory tab. */
export function testHistoryGenerators(ctx) {
  const th = ctx.testHistory;
  return {
    'history-stats': () => `<div class="stats">` +
      `<span class="stat"><b>${th.runs.length}</b> archived runs in <code>HistoryTest/runs/</code></span>` +
      `<span class="stat"><b>${th.verdicts.pass}</b> pass verdicts</span>` +
      `<span class="stat"><b>${th.verdicts.partial}</b> partial verdicts</span>` +
      `<span class="stat"><b>${th.verdicts.fail}</b> fail verdicts</span>` +
      `<span class="stat"><b>${th.verdicts.invalid}</b> invalidated runs</span>` +
      `<span class="stat"><b>${th.areas.length}</b> subsystem areas</span>` +
      `</div>\n`,

    'history-explorer': () => `<div class="history-app" data-history-explorer data-repo-url="${escAttr(ctx.repoUrl)}">` +
      `<div class="filter-bar">` +
      `<input type="search" data-h-search placeholder="Filter by run ID, commit SHA, area, task ID (MPX-1, RCR-14, UNX-...), file or findings…" aria-label="Search HistoryTest runs">` +
      `<select data-h-area aria-label="Filter by area"><option value="all">All areas (${th.areas.length})</option>` +
      th.areas.map((a) => `<option value="${escAttr(a.area)}">${esc(a.area)} (${a.total})</option>`).join('') +
      `</select>` +
      `<button class="btn is-on" type="button" data-h-verdict="all">All (${th.runs.length})</button>` +
      `<button class="btn" type="button" data-h-verdict="pass">Pass (${th.verdicts.pass})</button>` +
      `<button class="btn" type="button" data-h-verdict="partial">Partial (${th.verdicts.partial})</button>` +
      `<button class="btn" type="button" data-h-verdict="fail">Fail (${th.verdicts.fail})</button>` +
      `<button class="btn" type="button" data-h-verdict="invalid">Invalid (${th.verdicts.invalid})</button>` +
      `<span class="muted" data-h-count>Loading ${th.runs.length} runs…</span>` +
      `</div>` +
      `<div data-h-list><noscript><p class="muted">Enable JavaScript to interactively filter all ${th.runs.length} runs, or browse the static tables below.</p></noscript></div>` +
      `<div class="history-pager" data-h-pager></div>` +
      `</div>\n`,

    'history-areas': () => {
      const rows = th.areas.map((a) => `<tr><td><code>${esc(a.area)}</code></td><td class="num"><strong>${a.total}</strong></td><td class="num">${a.pass}</td><td class="num">${a.partial}</td><td class="num">${a.fail}</td><td class="num">${a.invalid}</td><td>${esc(a.latest.slice(0, 10))}</td></tr>`).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr><th>Subsystem Area</th><th>Total Runs</th><th>Pass</th><th>Partial</th><th>Fail</th><th>Invalid</th><th>Latest Date</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    'history-recent': (info) => {
      const n = Math.min(200, Math.max(10, Number(info.limit) || 60));
      const rows = th.runs.slice(0, n).map((r) => `<tr><td><a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/tree/main/HistoryTest/runs/${r.id}`)}"><code>${esc(r.id)}</code></a></td><td>${esc(r.date.slice(0, 10))}</td><td><code>${esc(r.area)}</code></td><td><code>${esc(r.commit)}</code></td><td><span class="chip">${esc(r.verdict)}</span></td><td>${esc(r.summary || r.command || '—')}</td></tr>`).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr><th>Run ID</th><th>Date</th><th>Area</th><th>Commit</th><th>Verdict</th><th>Summary</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    'history-waves': () => {
      const rows = th.waves.slice(0, 80).map((r) => `<tr><td><a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/tree/main/HistoryTest/runs/${r.id}`)}"><code>${esc(r.id)}</code></a></td><td><code>${esc(r.area)}</code></td><td><code>${esc(r.commit)}</code></td><td><span class="chip">${esc(r.verdict)}</span></td><td>${esc(r.summary || '—')}</td></tr>`).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr><th>Real-Run Wave Record</th><th>Area</th><th>Commit</th><th>Verdict</th><th>Outcome</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },
  };
}
