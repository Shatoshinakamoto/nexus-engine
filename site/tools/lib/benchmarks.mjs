/**
 * File: site/tools/lib/benchmarks.mjs
 * Purpose: Discover, decompress (when `.gz`), parse and summarise every benchmark
 *          harness and recorded benchmark run in `benchmarks/` and
 *          `HistoryTest/runs/` (W4 HTTP & native CPU benchmarks, conformance
 *          suites, size-ladder slicing runs, Rubik's Cube serve_bench/cube_bench
 *          runs, and Neuro-Synaptic elastic runs). Produces clean data and
 *          CSP-safe HTML/SVG charts for the public Benchmarks tab.
 *
 * Inputs:  repository root (read only): `benchmarks/`, `HistoryTest/runs/`,
 *          `docs/reports/20261201-rubiks-cube-benchmarks.md`.
 * Outputs: structured benchmark inventory + HTML generators (zero inline styles).
 *
 * Trust boundary: benchmark JSON/logs come from developer & CI test runs and
 *          may include local paths or host identifiers; every string goes
 *          through `scrubText()` before reaching HTML/JSON (CWE-200, CWE-532).
 *
 * Security controls:
 *   - CWE-22: reads strictly below fixed repository directories.
 *   - CWE-400: bounds decompressed `.gz` reads to 8 MiB max.
 *   - CWE-79 / CSP: all text escaped with `esc` / `escAttr`; SVG charts use
 *     classes & numeric attributes, never inline `style=""` attributes.
 *
 * Dependencies: Node standard library (`fs`, `path`, `zlib`), `./md.mjs`, `./scrub.mjs`.
 */

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, posix } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { esc, escAttr } from './md.mjs';
import { scrubText } from './scrub.mjs';

const MAX_GZ_BYTES = 8 * 1024 * 1024;

/** Safely read text or gunzipped text up to a bounded byte cap (CWE-400). */
function readMaybeGz(absPath) {
  const buf = readFileSync(absPath);
  if (absPath.endsWith('.gz')) {
    // SECURITY: cap decompressed buffer size to prevent zip-bomb exhaustion (CWE-400).
    return gunzipSync(buf, { maxOutputLength: MAX_GZ_BYTES }).toString('utf8');
  }
  return buf.toString('utf8');
}

/** Recursively list files under a fixed repo-relative dir. */
function walkFiles(repo, relDir, out = []) {
  const abs = join(repo, relDir);
  if (!existsSync(abs)) return out;
  for (const name of readdirSync(abs).sort()) {
    const rel = posix.join(relDir, name);
    const st = statSync(join(repo, rel));
    if (st.isDirectory()) walkFiles(repo, rel, out);
    else out.push({ rel, size: st.size });
  }
  return out;
}

/** Format bytes cleanly. */
function fmtBytes(n) {
  const v = Number(n) || 0;
  if (v >= 1024 ** 3) return `${(v / 1024 ** 3).toFixed(2)} GiB`;
  if (v >= 1024 ** 2) return `${(v / 1024 ** 2).toFixed(1)} MiB`;
  if (v >= 1024) return `${(v / 1024).toFixed(1)} KiB`;
  return `${v} B`;
}

/**
 * Load all benchmark harnesses, compressed archives, and archived benchmark runs.
 * @param {string} repo absolute repository root
 */
export function loadBenchmarks(repo) {
  const harnessFiles = walkFiles(repo, 'benchmarks');
  const compressedArchives = [];
  const nativeModels = [];
  const httpEndpoints = [];
  const sizeLadder = [];
  const benchRuns = [];
  let hardwareProfile = null;
  let conformanceSummary = '';

  // Scan benchmarks/ for any JSON or .json.gz benchmark outputs directly committed there.
  for (const f of harnessFiles) {
    if (!/\.(json|json\.gz|jsonl|jsonl\.gz)$/i.test(f.rel) || f.rel.endsWith('package.json') || f.rel.endsWith('tsconfig.json')) continue;
    try {
      const raw = scrubText(readMaybeGz(join(repo, f.rel)));
      compressedArchives.push({ path: f.rel, size: f.size, preview: raw.slice(0, 600) });
    } catch { /* ignore unreadable */ }
  }

  // Scan HistoryTest/runs/ for all benchmark runs and JSON artifacts.
  const runsDir = join(repo, 'HistoryTest', 'runs');
  if (existsSync(runsDir)) {
    const dirs = readdirSync(runsDir).sort();
    for (const runId of dirs) {
      const lower = runId.toLowerCase();
      const isBenchDir = /bench|cube|size-ladder|elastic|w4-benchmarks|w8-600b|ollama/.test(lower);
      if (!isBenchDir) continue;
      const runAbs = join(runsDir, runId);
      if (!statSync(runAbs).isDirectory()) continue;

      const summaryPath = join(runAbs, 'results', 'summary.txt');
      const runMdPath = join(runAbs, 'RUN.md');
      const summary = existsSync(summaryPath)
        ? scrubText(readFileSync(summaryPath, 'utf8')).trim()
        : '';
      let verdict = 'recorded';
      if (existsSync(runMdPath)) {
        const md = readFileSync(runMdPath, 'utf8');
        const vm = /\*\*Verdict:\*\*\s*`?([a-zA-Z0-9_-]+)`?/i.exec(md) || /verdict[:\s]+`?([a-zA-Z0-9_-]+)`?/i.exec(md);
        if (vm) verdict = vm[1].toLowerCase();
      }
      benchRuns.push({
        id: runId,
        date: runId.slice(0, 10),
        category: /cube/.test(lower) ? 'Rubik\'s Cube (RCR)'
          : /elastic|nns/.test(lower) ? 'Neuro-Synaptic (NNS)'
            : /w8-600b/.test(lower) ? '600B+ Big Model'
              : /ollama/.test(lower) ? 'Size-Ladder Slicing'
                : 'HTTP / Native / Conformance',
        verdict,
        summary: summary.split('\n').slice(0, 3).join(' · ').slice(0, 260),
      });

      // Parse W4 native.json, http.json, hardware.json, conformance.md
      const benchSub = join(runAbs, 'results', 'bench');
      if (existsSync(benchSub)) {
        const hwFile = join(benchSub, 'hardware.json');
        if (existsSync(hwFile)) {
          try { hardwareProfile = JSON.parse(scrubText(readFileSync(hwFile, 'utf8'))); } catch { /* skip */ }
        }
        const natFile = join(benchSub, 'native.json');
        if (existsSync(natFile)) {
          try {
            const j = JSON.parse(scrubText(readFileSync(natFile, 'utf8')));
            for (const m of j.models || []) {
              const trials = m.trials || m.repetitions || m.samples || [];
              const rates = trials.map((t) => Number(t.tokens_per_second ?? t.tok_s ?? t.decode_tok_s ?? 0)).filter((x) => x > 0);
              const walls = trials.map((t) => Number(t.wall_seconds ?? t.elapsed_seconds ?? t.wall_s ?? 0)).filter((x) => x > 0);
              const avgRate = rates.length ? rates.reduce((a, b) => a + b, 0) / rates.length : Number(m.summary?.mean_tokens_per_second ?? m.mean_tokens_per_second ?? 0);
              const avgWall = walls.length ? walls.reduce((a, b) => a + b, 0) / walls.length : Number(m.summary?.mean_wall_seconds ?? m.mean_wall_seconds ?? 0);
              nativeModels.push({
                runId,
                model: scrubText(String(m.path || m.name || 'model')).split('/').pop(),
                sizeBytes: Number(m.size_bytes || 0),
                integrity: m.integrity_status || 'recorded',
                trials: trials.length,
                tokPerSec: avgRate,
                wallSec: avgWall,
              });
            }
          } catch { /* skip malformed */ }
        }
        const httpFile = join(benchSub, 'http.json');
        if (existsSync(httpFile)) {
          try {
            const j = JSON.parse(scrubText(readFileSync(httpFile, 'utf8')));
            for (const ep of j.endpoints || []) {
              const trials = ep.trials || ep.samples || ep.repetitions || [];
              const rates = trials.map((t) => Number(t.output_tokens_per_wall_second ?? t.tokens_per_second ?? 0)).filter((x) => x > 0);
              const ttfts = trials.map((t) => Number(t.first_content_seconds ?? t.ttft_seconds ?? 0)).filter((x) => x > 0);
              httpEndpoints.push({
                runId,
                name: scrubText(ep.label || ep.name || ep.url || 'endpoint'),
                model: scrubText(ep.model || j.workload?.model || 'configured'),
                trials: trials.length,
                tokPerSec: rates.length ? rates.reduce((a, b) => a + b, 0) / rates.length : Number(ep.summary?.mean_output_tokens_per_wall_second ?? 0),
                ttftMs: ttfts.length ? (ttfts.reduce((a, b) => a + b, 0) / ttfts.length) * 1000 : Number(ep.summary?.mean_first_content_seconds ?? 0) * 1000,
                status: ep.status || 'completed',
              });
            }
          } catch { /* skip */ }
        }
        const confFile = join(benchSub, 'conformance.md');
        if (existsSync(confFile) && !conformanceSummary) {
          conformanceSummary = scrubText(readFileSync(confFile, 'utf8')).slice(0, 3500);
        }
      }

      // Parse size-ladder/bench__*.json
      const ladderDir = join(runAbs, 'logs', 'size-ladder');
      if (existsSync(ladderDir)) {
        for (const fn of readdirSync(ladderDir).sort()) {
          if (!/^bench__.*\.json(\.gz)?$/i.test(fn)) continue;
          try {
            const j = JSON.parse(scrubText(readMaybeGz(join(ladderDir, fn))));
            const sweeps = j.sweeps || [];
            const cold = sweeps[0] || {};
            const warm = sweeps.length > 1 ? sweeps[sweeps.length - 1] : cold;
            sizeLadder.push({
              runId,
              file: fn.replace(/\.json(\.gz)?$/i, ''),
              paramsB: (Number(j.total_params || 0) / 1e9),
              tensorBytes: Number(j.total_tensor_bytes || 0),
              budgetBytes: Number(j.budget_bytes || 0),
              slices: Number(j.planned_slices || 0),
              workers: Number(j.workers || 0),
              peakInflightBytes: Number(j.peak_inflight_bytes || 0),
              peakPrivateBytes: Number(j.process_private_peak || 0),
              budgetRespected: Boolean(j.budget_never_exceeded),
              coldGibS: Number(cold.gib_per_s || 0),
              warmGibS: Number(warm.gib_per_s || 0),
              warmWallS: Number(warm.wall_s || 0),
              sweepCount: sweeps.length,
            });
          } catch { /* skip */ }
        }
      }
    }
  }

  // Recorded RCR-14 Rubik's Cube benchmark summary from docs/reports/20261201-rubiks-cube-benchmarks.md
  const rubiksServed = [
    { profile: 'Cloud 4 vCPU · Qwen 2.5 0.5B q8', sessions: 1, tokS: 15.3, tokPerGb: 28.9, ttft: '393 ms', itl: '54 / 66 ms', inject: '161 ms', undo: '60 ms', kvFrag: '14.3%' },
    { profile: 'Cloud 4 vCPU · Qwen 2.5 0.5B q8', sessions: 4, tokS: 23.1, tokPerGb: 43.6, ttft: '1.5 s', itl: '134 / 176 ms', inject: '317 ms', undo: '143 ms', kvFrag: '14.3%' },
    { profile: 'Cloud 4 vCPU · Qwen 2.5 0.5B q8', sessions: 8, tokS: 25.7, tokPerGb: 48.5, ttft: '3.2 s', itl: '233 / 339 ms', inject: '510 ms', undo: '304 ms', kvFrag: '14.3%' },
    { profile: 'Cloud 4 vCPU · Qwen 2.5 0.5B q8', sessions: 12, tokS: 25.4, tokPerGb: 48.0, ttft: '4.3 s', itl: '357 / 495 ms', inject: '754 ms', undo: '341 ms', kvFrag: '14.3%' },
    { profile: 'Desktop Ryzen 9 5900X · Llama 3.2 1B q8', sessions: 1, tokS: 10.5, tokPerGb: 8.0, ttft: '282 ms', itl: '168 / 178 ms', inject: '191 ms', undo: '173 ms', kvFrag: '14.3%' },
    { profile: 'Desktop Ryzen 9 5900X · Llama 3.2 1B q8', sessions: 4, tokS: 26.5, tokPerGb: 20.1, ttft: '1.2 s', itl: '121 / 243 ms', inject: '428 ms', undo: '122 ms', kvFrag: '14.3%' },
    { profile: 'Desktop Ryzen 9 5900X · Llama 3.2 1B q8', sessions: 8, tokS: 33.4, tokPerGb: 25.3, ttft: '2.2 s', itl: '182 / 368 ms', inject: '691 ms', undo: '185 ms', kvFrag: '14.2%' },
    { profile: 'Desktop Ryzen 9 5900X · Llama 3.2 1B q8', sessions: 12, tokS: 37.0, tokPerGb: 28.1, ttft: '3.2 s', itl: '245 / 487 ms', inject: '713 ms', undo: '238 ms', kvFrag: '14.2%' },
  ];
  const rubiksSlices = [
    { model: 'Cloud · Qwen 2.5 0.5B (8 sess)', whole: 31.2, s2: 13.6, s4: 18.2, s8: 20.9, best: 'whole (1)' },
    { model: 'Cloud · Granite 3 MoE 1B (pre-parallel experts)', whole: 17.5, s2: 13.6, s4: 23.2, s8: 33.2, best: '8 slices (1.9×)' },
    { model: 'Cloud · Granite 3 MoE 1B (parallel experts fix)', whole: 28.7, s2: 13.6, s4: 23.2, s8: 28.6, best: 'tied (whole = 8 slices)' },
    { model: 'Desktop · Llama 3.2 1B (8 sess)', whole: 46.4, s2: 14.8, s4: 20.7, s8: 23.3, best: 'whole (1)' },
  ];

  return {
    harnessFiles,
    compressedArchives,
    hardwareProfile,
    nativeModels,
    httpEndpoints,
    sizeLadder,
    benchRuns: benchRuns.reverse(), // newest first
    rubiksServed,
    rubiksSlices,
    conformanceSummary,
  };
}

/** Render a CSP-safe horizontal SVG bar chart (no inline styles). */
export function renderBarChart(title, rows) {
  const max = Math.max(...rows.map((r) => Number(r.value) || 0), 1);
  const body = rows.map((r) => {
    const pct = Math.max(1, Math.min(100, ((Number(r.value) || 0) / max) * 100));
    return `<div class="bench-bar-row${r.cls ? ` is-${escAttr(r.cls)}` : ''}"><span>${esc(r.label)}</span>` +
      `<svg viewBox="0 0 100 10" preserveAspectRatio="none" role="img" aria-label="${escAttr(`${r.label}: ${r.display}`)}"><rect x="0" y="0" width="${pct.toFixed(2)}" height="10"></rect></svg>` +
      `<span>${esc(r.display)}</span></div>`;
  }).join('\n');
  return `<div class="bench-chart"><p class="bench-chart-title">${esc(title)}</p>${body}</div>\n`;
}

/** Render benchmark tables & charts for gen blocks. */
export function benchmarkGenerators(ctx) {
  const b = ctx.benchmarks;
  return {
    'bench-rubiks-chart': () => renderBarChart(
      'Rubik\'s Cube Served-Path Aggregate Throughput (tok/s across 1–12 concurrent chats, RCR-14)',
      b.rubiksServed.map((r) => ({
        label: `${r.profile.split('·')[1].trim()} (${r.sessions} sess)`,
        value: r.tokS,
        display: `${r.tokS.toFixed(1)} tok/s`,
        cls: r.sessions >= 8 ? 'good' : r.sessions >= 4 ? 'cyan' : '',
      })),
    ),

    'bench-rubiks-table': () => {
      const rows = b.rubiksServed.map((r) => `<tr><td>${esc(r.profile)}</td><td class="num">${r.sessions}</td><td class="num"><strong>${r.tokS.toFixed(1)}</strong></td><td class="num">${r.tokPerGb.toFixed(1)}</td><td>${esc(r.ttft)}</td><td>${esc(r.itl)}</td><td>${esc(r.inject)}</td><td>${esc(r.undo)}</td><td class="num">${esc(r.kvFrag)}</td></tr>`).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr><th>Machine &amp; Model</th><th>Sessions</th><th>tok/s</th><th>tok/s / GB</th><th>TTFT p50</th><th>ITL p50/p95</th><th>Inject p50</th><th>Undo p50</th><th>KV Frag</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    'bench-rubiks-slices': () => {
      const rows = b.rubiksSlices.map((r) => `<tr><td>${esc(r.model)}</td><td class="num">${r.whole.toFixed(1)}</td><td class="num">${r.s2.toFixed(1)}</td><td class="num">${r.s4.toFixed(1)}</td><td class="num">${r.s8.toFixed(1)}</td><td><strong>${esc(r.best)}</strong></td></tr>`).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr><th>Workload (8 concurrent sessions)</th><th>Whole (1)</th><th>2 slices</th><th>4 slices</th><th>8 slices</th><th>Winner</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    'bench-size-ladder': () => {
      if (!b.sizeLadder.length) return '<p class="muted">No size-ladder JSON benchmark records found.</p>\n';
      const rows = b.sizeLadder.map((s) => `<tr><td><code>${esc(s.file)}</code></td><td class="num">${s.paramsB.toFixed(2)}B</td><td>${esc(fmtBytes(s.tensorBytes))}</td><td>${esc(fmtBytes(s.budgetBytes))}</td><td>${esc(fmtBytes(s.peakPrivateBytes))}</td><td class="num">${s.slices} (${s.workers}w)</td><td class="num">${s.coldGibS.toFixed(3)} GiB/s</td><td class="num"><strong>${s.warmGibS.toFixed(3)} GiB/s</strong></td><td>${s.budgetRespected ? '<span class="status status-verified">never exceeded</span>' : '<span class="status status-blocked">exceeded</span>'}</td></tr>`).join('');
      const chart = renderBarChart(
        'Dynamic Size-Ladder Slicing Warm Throughput (GiB/s) — Memory Budget Strictly Enforced',
        b.sizeLadder.map((s) => ({
          label: `${s.file} (${s.paramsB.toFixed(1)}B)`,
          value: s.warmGibS,
          display: `${s.warmGibS.toFixed(3)} GiB/s · peak ${fmtBytes(s.peakPrivateBytes)}`,
          cls: s.file.includes('pressure') ? 'amber' : 'violet',
        })),
      );
      return `${chart}<div class="table-wrap"><table class="fields"><thead><tr><th>Benchmark Profile</th><th>Params</th><th>Tensor Bytes</th><th>RAM Budget</th><th>Peak RSS</th><th>Slices (Workers)</th><th>Cold Sweep</th><th>Warm Sweep</th><th>Budget Gate</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    'bench-w4-native': () => {
      if (!b.nativeModels.length && !b.httpEndpoints.length) return '<p class="muted">No W4 JSON benchmark outputs found.</p>\n';
      let out = '';
      if (b.hardwareProfile) {
        out += `<p><strong>Recorded Cloud Benchmark Host (W4):</strong> <code>${esc(b.hardwareProfile.cpu || 'CPU')}</code> · ${esc(String(b.hardwareProfile.cores || '?'))} cores · ${esc(b.hardwareProfile.os || '')} · GPU: <code>${esc(b.hardwareProfile.gpu || 'none')}</code>.</p>\n`;
      }
      if (b.nativeModels.length) {
        const rows = b.nativeModels.map((m) => `<tr><td><code>${esc(m.model)}</code></td><td>${esc(fmtBytes(m.sizeBytes))}</td><td class="num">${m.trials}</td><td class="num">${m.tokPerSec ? m.tokPerSec.toFixed(2) : 'see log'}</td><td class="num">${m.wallSec ? `${m.wallSec.toFixed(2)} s` : '—'}</td><td><code>${esc(m.integrity)}</code></td><td><a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/tree/main/HistoryTest/runs/${m.runId}`)}"><code>${esc(m.runId.slice(0, 19))}</code></a></td></tr>`).join('');
        out += `<div class="table-wrap"><table class="fields"><thead><tr><th>Model File</th><th>Size</th><th>Trials</th><th>Mean tok/s</th><th>Mean Wall</th><th>SHA-256 Integrity</th><th>Archived Run</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
      }
      if (b.httpEndpoints.length) {
        const rows = b.httpEndpoints.map((ep) => `<tr><td><code>${esc(ep.name)}</code></td><td><code>${esc(ep.model)}</code></td><td class="num">${ep.trials}</td><td class="num">${ep.tokPerSec ? ep.tokPerSec.toFixed(2) : 'see log'}</td><td class="num">${ep.ttftMs ? `${ep.ttftMs.toFixed(0)} ms` : '—'}</td><td><code>${esc(ep.status)}</code></td></tr>`).join('');
        out += `<div class="table-wrap"><table class="fields"><thead><tr><th>HTTP Endpoint</th><th>Model</th><th>Trials</th><th>Output tok/s</th><th>Mean First Content</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
      }
      return out;
    },

    'bench-harness-files': () => {
      const rows = b.harnessFiles.map((f) => `<tr><td><a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/blob/main/${f.rel}`)}"><code>${esc(f.rel)}</code></a></td><td class="num">${esc(fmtBytes(f.size))}</td></tr>`).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr><th>Benchmark Harness / Script in <code>benchmarks/</code></th><th>Size</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },

    'bench-runs-list': () => {
      const rows = b.benchRuns.map((r) => `<tr><td><a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/tree/main/HistoryTest/runs/${r.id}`)}"><code>${esc(r.id)}</code></a></td><td>${esc(r.date)}</td><td>${esc(r.category)}</td><td><span class="chip">${esc(r.verdict)}</span></td><td>${esc(r.summary || 'Archived benchmark artifacts (JSON/logs/hardware.json)')}</td></tr>`).join('');
      return `<div class="table-wrap"><table class="fields"><thead><tr><th>Archived Benchmark Run</th><th>Date</th><th>Category</th><th>Verdict</th><th>Summary</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
    },
  };
}
