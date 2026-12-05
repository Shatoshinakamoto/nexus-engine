/**
 * File: site/tools/lib/benchmarks.mjs
 * Purpose: Discover, decompress (when `.gz`), parse and summarise every benchmark
 *          harness and recorded benchmark run in `benchmarks/`,
 *          `HistoryTest/runs/` (W4 HTTP & native CPU benchmarks, conformance
 *          suites, size-ladder slicing runs, OGEC streaming TTS vs Piper,
 *          Rubik's Cube serve_bench/cube_bench JSONL runs, Neuro-Synaptic
 *          elastic precision runs, and 36B/671B model fusion runs), and
 *          `docs/qa/real-run/w5-cap-trace.csv`. Produces clean data and
 *          CSP-safe HTML/SVG charts for the public Benchmarks tab.
 *
 * Inputs:  repository root (read only): `benchmarks/`, `HistoryTest/runs/`,
 *          `docs/qa/real-run/w5-cap-trace.csv`,
 *          `docs/reports/20261201-rubiks-cube-benchmarks.md`.
 * Outputs: structured benchmark inventory + HTML generators (zero inline styles).
 *
 * Trust boundary: benchmark JSON/JSONL/CSV/logs come from developer & CI test
 *          runs and may include local paths or host identifiers; every string
 *          goes through `scrubText()` before reaching HTML/JSON (CWE-200, CWE-532).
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

/** Parse a JSONL file into scrubbed objects (skipping blank or malformed lines). */
function readJsonl(absPath) {
  if (!existsSync(absPath)) return [];
  const raw = readFileSync(absPath, 'utf8').replace(/\r\n/g, '\n');
  const out = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      out.push(JSON.parse(scrubText(trimmed)));
    } catch { /* skip malformed line */ }
  }
  return out;
}

/** Parse one RFC-4180 CSV line cleanly (handles quoted commas & doubled quotes). */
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

/** Mean of finite numbers, or null when empty. */
function mean(arr) {
  const vals = arr.filter((x) => Number.isFinite(x));
  return vals.length ? vals.reduce((a, b) => a + b, 0) / vals.length : null;
}

/** Parse OGEC TTS vs Piper real PC benchmark JSONL files. */
function loadOgecTts(repo) {
  const runId = '2026-12-01_150926Z_ogec-tts-pc_0224562';
  const base = join(repo, 'HistoryTest', 'runs', runId, 'results', 'results');
  const f32Rows = readJsonl(join(base, 'nexus_f32.jsonl'));
  const q8Rows = readJsonl(join(base, 'nexus_q8.jsonl'));
  const piperRows = readJsonl(join(base, 'piper_inproc.jsonl'));
  const piperWerRows = readJsonl(join(base, 'piper_wer.jsonl'));

  const profiles = [];
  const addNexusGroups = (rows, precisionLabel) => {
    const order = ['whole', 'c20x10l3', 'c43x20l3', 'cancel'];
    const labels = {
      whole: 'whole clip',
      c20x10l3: 'stream 20:10:3',
      c43x20l3: 'stream 43:20:3',
      cancel: 'barge-in cancel',
    };
    for (const key of order) {
      const grp = rows.filter((r) => String(r.run || '') === key);
      if (!grp.length) continue;
      const snrs = grp
        .map((r) => (r.snr_vs_whole_db === null || r.snr_vs_whole_db === undefined ? NaN : Number(r.snr_vs_whole_db)))
        .filter((x) => Number.isFinite(x) && x < 900);
      const wers = grp
        .map((r) => (r.wer === null || r.wer === undefined ? NaN : Number(r.wer)))
        .filter((x) => Number.isFinite(x));
      profiles.push({
        id: `${precisionLabel.toLowerCase()}-${key}`,
        engine: scrubText(`NEXUS Parler-tiny (${precisionLabel})`),
        mode: labels[key] || scrubText(key),
        runKey: key,
        samples: grp.length,
        loadMs: mean(grp.map((r) => Number(r.load_ms))),
        firstAudioMs: mean(grp.map((r) => Number(r.first_chunk_ms))),
        totalMs: mean(grp.map((r) => Number(r.total_ms))),
        audioS: mean(grp.map((r) => Number(r.audio_s))),
        rtf: mean(grp.map((r) => Number(r.rtf))),
        snrDb: mean(snrs),
        wer: mean(wers),
        cancelled: grp.every((r) => Boolean(r.cancelled)),
      });
    }
  };

  addNexusGroups(f32Rows, 'F32');
  addNexusGroups(q8Rows, 'Q8');

  if (piperRows.length) {
    const piperWerMean = mean(piperWerRows.map((r) => Number(r.wer)));
    profiles.push({
      id: 'piper-inproc',
      engine: scrubText(String(piperRows[0].engine || 'piper-1.8.0-ljspeech-medium-inproc')),
      mode: 'in-proc ONNX CPU (3×3 reps)',
      runKey: 'piper',
      samples: piperRows.length,
      loadMs: mean(piperRows.map((r) => Number(r.load_ms))),
      firstAudioMs: mean(piperRows.map((r) => Number(r.first_audio_ms))),
      totalMs: mean(piperRows.map((r) => Number(r.total_ms))),
      audioS: mean(piperRows.map((r) => Number(r.audio_s))),
      rtf: mean(piperRows.map((r) => Number(r.rtf))),
      snrDb: null,
      wer: piperWerMean,
      cancelled: false,
    });
  }

  // Per-sentence WER comparison across NEXUS F32 whole, NEXUS Q8 whole, and Piper 1.8.0.
  const sentences = piperWerRows.map((pw, idx) => {
    const f32w = f32Rows.find((r) => Number(r.sentence_index) === idx && r.run === 'whole');
    const q8w = q8Rows.find((r) => Number(r.sentence_index) === idx && r.run === 'whole');
    return {
      index: idx + 1,
      file: scrubText(String(pw.file || `s${idx + 1}.wav`)),
      text: scrubText(String(pw.text || '')),
      f32Wer: f32w && f32w.wer !== null && f32w.wer !== undefined ? Number(f32w.wer) : null,
      q8Wer: q8w && q8w.wer !== null && q8w.wer !== undefined ? Number(q8w.wer) : null,
      piperWer: pw.wer !== null && pw.wer !== undefined ? Number(pw.wer) : null,
      piperTranscript: scrubText(String(pw.transcript || '')),
    };
  });

  return {
    runId,
    profiles,
    sentences,
    rawCounts: {
      f32: f32Rows.length,
      q8: q8Rows.length,
      piperInproc: piperRows.length,
      piperWer: piperWerRows.length,
    },
  };
}

/** Parse real Rubik's Cube JSONL artifacts across MoE, cloud served, and 12-core PC runs. */
function loadCubeJsonl(repo) {
  const moeRunId = '2026-12-01_101200Z_runtime-cube_de9d944';
  const cloudRunId = '2026-12-01_153845Z_runtime-cube_a179ac3';
  const pcServedRunId = '2026-12-01_153100Z_runtime-cube_a179ac3';
  const pcMatrixRunId = '2026-12-01_093359Z_runtime-cube_cb207cb';

  const moeBench = readJsonl(join(repo, 'HistoryTest', 'runs', moeRunId, 'results', 'moe_bench.jsonl')).map((r) => ({
    runId: moeRunId,
    mode: scrubText(String(r.mode || '')),
    sessions: Number(r.sessions || 0),
    tokensPerSession: Number(r.tokens_per_session || 0),
    slices: Number(r.slices || 1),
    threads: Number(r.matvec_threads || 0),
    seconds: Number(r.seconds || 0),
    tokS: Number(r.tokens_per_second || 0),
    shaPrefix: scrubText(String(r.ids_sha256 || '')).slice(0, 12),
  }));

  const parseServedAndSlices = (relPath, runId, label) => {
    const rows = readJsonl(join(repo, relPath));
    const served = [];
    const slices = [];
    let autoTune = null;
    for (const r of rows) {
      if (r.auto_tune) {
        autoTune = {
          runId,
          label: scrubText(label),
          sessions: Number(r.auto_tune.sessions || 0),
          bestSlices: Number(r.auto_tune.best_slices || 1),
          tokS: Number(r.auto_tune.tokens_per_second || 0),
          advice: scrubText(String(r.auto_tune.advice || '')),
        };
      } else if (r.mode === 'served') {
        served.push({
          runId,
          label: scrubText(label),
          sessions: Number(r.sessions || 0),
          modelGb: Number(r.model_gb || 0),
          seconds: Number(r.seconds || 0),
          tokS: Number(r.tokens_per_second || 0),
          tokPerGb: Number(r.tokens_per_second_per_gb || 0),
          ttftMs: Number(r.ttft_ms_p50 || 0),
          itlP50Ms: Number(r.itl_ms_p50 || 0),
          itlP95Ms: Number(r.itl_ms_p95 || 0),
          injectP50Ms: Number(r.inject_ms_p50 || 0),
          undoP50Ms: Number(r.undo_ms_p50 || 0),
          undosMeasured: Number(r.undos_measured || 0),
          kvFragPct: Number(r.kv_fragmentation_avg_permille || 0) / 10,
        });
      } else if (r.mode === 'whole' || r.mode === 'pipeline') {
        slices.push({
          runId,
          label: scrubText(label),
          mode: scrubText(String(r.mode || '')),
          sessions: Number(r.sessions || 0),
          slices: Number(r.slices || 1),
          threads: Number(r.matvec_threads || 0),
          seconds: Number(r.seconds || 0),
          tokS: Number(r.tokens_per_second || 0),
          shaPrefix: scrubText(String(r.ids_sha256 || '')).slice(0, 12),
        });
      }
    }
    return { served, slices, autoTune };
  };

  const granite = parseServedAndSlices(`HistoryTest/runs/${cloudRunId}/logs/bench_granite.jsonl`, cloudRunId, 'Cloud 4 vCPU · Granite 3 MoE 1B');
  const qwen = parseServedAndSlices(`HistoryTest/runs/${cloudRunId}/logs/bench_qwen.jsonl`, cloudRunId, 'Cloud 4 vCPU · Qwen 2.5 0.5B q8');
  const pc = parseServedAndSlices(`HistoryTest/runs/${pcServedRunId}/logs/bench_pc.jsonl`, pcServedRunId, 'Desktop Ryzen 9 5900X · Llama 3.2 1B q8');

  // 33-run concurrency ladder in results.jsonl (4/8/16/32 sessions, Llama 3.2 1B q8 on 12-core PC)
  const rawMatrix = readJsonl(join(repo, 'HistoryTest', 'runs', pcMatrixRunId, 'results', 'results.jsonl'));
  const sessionBuckets = [...new Set(rawMatrix.map((r) => Number(r.sessions || 0)).filter((x) => x > 0))].sort((a, b) => a - b);
  const pcMatrix = sessionBuckets.map((sess) => {
    const grp = rawMatrix.filter((r) => Number(r.sessions) === sess);
    const serial = grp.find((r) => r.mode === 'serial');
    const wholes = grp.filter((r) => r.mode === 'whole').sort((a, b) => Number(b.tokens_per_second) - Number(a.tokens_per_second));
    const pipes = grp.filter((r) => r.mode === 'pipeline').sort((a, b) => Number(b.tokens_per_second) - Number(a.tokens_per_second));
    const hashes = new Set(grp.map((r) => String(r.ids_sha256 || '')).filter(Boolean));
    return {
      runId: pcMatrixRunId,
      sessions: sess,
      runs: grp.length,
      serialTokS: serial ? Number(serial.tokens_per_second) : null,
      bestWholeTokS: wholes[0] ? Number(wholes[0].tokens_per_second) : null,
      bestWholeThreads: wholes[0] ? Number(wholes[0].matvec_threads) : null,
      bestPipeTokS: pipes[0] ? Number(pipes[0].tokens_per_second) : null,
      bestPipeSpec: pipes[0] ? `${pipes[0].slices} slices × ${pipes[0].matvec_threads}t` : '—',
      identicalOutputs: hashes.size === 1,
      shaPrefix: scrubText([...hashes][0] || '').slice(0, 12),
    };
  });

  return {
    moeBench,
    served: [...granite.served, ...qwen.served, ...pc.served],
    slices: [...granite.slices, ...qwen.slices, ...pc.slices],
    autoTunes: [granite.autoTune, qwen.autoTune, pc.autoTune].filter(Boolean),
    pcMatrix,
    pcMatrixTotalRuns: rawMatrix.length,
  };
}

/** Parse Neuro-Synaptic Elastic precision runs, 36B/671B Fusion logs, and w5-cap-trace.csv. */
function loadElasticFusionAndTrace(repo) {
  const elasticRun1 = '2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910';
  const elasticRun2 = '2026-12-02_063600Z_runtime-nns-elastic-real_6895482';

  const normalizeElastic = (rows, runId, tag) => rows.map((r) => {
    const st = r.stats || null;
    const setting = scrubText(String(r.setting || 'unknown'));
    let modeLabel = setting;
    if (setting === 'off' || !st) {
      modeLabel = 'off (full Q8_0 resident)';
    } else if (Number(st.sidecar_runs || 0) > 0) {
      modeLabel = `${setting} + .q2a sidecar (2-bit on-disk)`;
    } else if (Number(st.bits || 4) === 2) {
      modeLabel = `${setting} (2-bit RAM copies)`;
    } else {
      modeLabel = `${setting} (4-bit RAM copies)`;
    }
    return {
      runId,
      tag,
      model: scrubText(String(r.model || 'granite4-tiny-q8.nexus')),
      setting,
      modeLabel,
      tokens: Number(r.tokens || 0),
      msPerToken: Number(r.ms_per_token || 0),
      ppl: Number(r.ppl || 0),
      rssEndMib: Number(r.rss_mib || 0),
      rssPeakMib: Number(r.peak_rss_mib || 0),
      hotRuns: st ? Number(st.hot_runs || 0) : 0,
      coldRuns: st ? Number(st.cold_runs || 0) : 0,
      sidecarRuns: st ? Number(st.sidecar_runs || 0) : 0,
      copiesBuilt: st ? Number(st.copies_built || 0) : 0,
      copiesEvicted: st ? Number(st.copies_evicted || 0) : 0,
      releasedBytes: st ? Number(st.released_bytes || 0) : 0,
    };
  });

  const elasticRows = [
    ...normalizeElastic(
      readJsonl(join(repo, 'HistoryTest', 'runs', elasticRun1, 'results', 'granite2.jsonl')),
      elasticRun1,
      'Policy sweep (c0c1910)',
    ),
    ...normalizeElastic(
      readJsonl(join(repo, 'HistoryTest', 'runs', elasticRun2, 'results', 'res', 'granite-elastic.jsonl')),
      elasticRun2,
      'Q2A sidecar sweep (6895482)',
    ),
  ];

  // 36B fused model served completions
  const fuse36RunId = '2026-11-29_053000Z_ollama_df7b3cf';
  const fuse36Rows = readJsonl(
    join(repo, 'HistoryTest', 'runs', fuse36RunId, 'logs', 'fuse', 'runs__fuse-36b__serve__chat-fused.jsonl'),
  ).map((r, idx) => {
    const content = scrubText(String(r.choices?.[0]?.message?.content || '')).replace(/\s+/g, ' ').trim();
    return {
      runId: fuse36RunId,
      turn: idx + 1,
      model: scrubText(String(r.model || 'fused.gguf')),
      promptTokens: Number(r.usage?.prompt_tokens || r.timings?.prompt_n || 0),
      completionTokens: Number(r.usage?.completion_tokens || r.timings?.predicted_n || 0),
      promptTokS: Number(r.timings?.prompt_per_second || 0),
      decodeTokS: Number(r.timings?.predicted_per_second || 0),
      msPerToken: Number(r.timings?.predicted_per_token_ms || 0),
      finishReason: scrubText(String(r.choices?.[0]?.finish_reason || 'unknown')),
      excerpt: content.slice(0, 110),
    };
  });

  // 671B DeepSeek-V3 + R1 fuse progress shard
  const fuse671RunId = '2026-11-30_033000Z_ollama_df7b3cf';
  const fuse671Rows = readJsonl(
    join(repo, 'HistoryTest', 'runs', fuse671RunId, 'logs', 'fuse-671b', 'runs__fuse-671b__out__fuse-progress.jsonl'),
  ).map((r) => ({
    runId: fuse671RunId,
    shard: scrubText(String(r.shard || '')),
    bytes: Number(r.bytes || 0),
    tensors: Number(r.tensors || 0),
    wallS: Number(r.wall_s || 0),
    meanCosA: Number(r.mean_cos_out_a || 0),
    meanCosB: Number(r.mean_cos_out_b || 0),
    minCosQuant: Number(r.min_cos_quant || 0),
    shaPrefix: scrubText(String(r.sha256 || '')).slice(0, 16),
  }));

  // Wave 5 capability trace CSV (`docs/qa/real-run/w5-cap-trace.csv`)
  const tracePath = join(repo, 'docs', 'qa', 'real-run', 'w5-cap-trace.csv');
  const capTrace = {
    rowCount: 0,
    uniqueCaps: 0,
    uniqueDomains: 0,
    verdicts: {},
    tiers: {},
    strata: {},
    passingTestCount: 0,
  };
  if (existsSync(tracePath)) {
    const lines = readFileSync(tracePath, 'utf8').replace(/\r\n/g, '\n').split('\n');
    const caps = new Set();
    const domains = new Set();
    for (let i = 1; i < lines.length; i += 1) {
      const line = lines[i];
      if (!line.trim()) continue;
      const f = parseCsvLine(line);
      if (f.length < 12) continue;
      capTrace.rowCount += 1;
      caps.add(scrubText(f[0].trim()));
      domains.add(scrubText(f[1].trim()));
      const tier = scrubText(f[2].trim()) || 'unknown';
      const stratum = scrubText(f[4].trim()) || 'unknown';
      const verdict = scrubText(f[11].trim()) || 'unknown';
      capTrace.tiers[tier] = (capTrace.tiers[tier] || 0) + 1;
      capTrace.strata[stratum] = (capTrace.strata[stratum] || 0) + 1;
      capTrace.verdicts[verdict] = (capTrace.verdicts[verdict] || 0) + 1;
      if ((f[9] || '').trim()) capTrace.passingTestCount += 1;
    }
    capTrace.uniqueCaps = caps.size;
    capTrace.uniqueDomains = domains.size;
  }

  return { elasticRows, fuse36Rows, fuse671Rows, capTrace };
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
      const isBenchDir = /bench|cube|size-ladder|elastic|w4-benchmarks|w8-600b|ollama|ogec-tts/.test(lower);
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
        category: /ogec-tts/.test(lower) ? 'Omnimodal TTS (OGEC)'
          : /cube/.test(lower) ? 'Rubik\'s Cube (RCR)'
            : /elastic|nns/.test(lower) ? 'Neuro-Synaptic (NNS)'
              : /w8-600b/.test(lower) ? '600B+ Big Model'
                : /ollama/.test(lower) ? 'Size-Ladder / Fusion'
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
                integrity: scrubText(String(m.integrity_status || 'recorded')),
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
                status: scrubText(String(ep.status || 'completed')),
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
              file: scrubText(fn.replace(/\.json(\.gz)?$/i, '')),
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

  const ogecTts = loadOgecTts(repo);
  const cubeJsonl = loadCubeJsonl(repo);
  const { elasticRows, fuse36Rows, fuse671Rows, capTrace } = loadElasticFusionAndTrace(repo);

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
    ogecTts,
    cubeJsonl,
    elasticRows,
    fuse36Rows,
    fuse671Rows,
    capTrace,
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
  const runLink = (runId, label) => `<a class="src-link" rel="noopener noreferrer" href="${escAttr(`${ctx.repoUrl}/tree/main/HistoryTest/runs/${runId}`)}"><code>${esc(label || runId)}</code></a>`;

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
        const rows = b.nativeModels.map((m) => `<tr><td><code>${esc(m.model)}</code></td><td>${esc(fmtBytes(m.sizeBytes))}</td><td class="num">${m.trials}</td><td class="num">${m.tokPerSec ? m.tokPerSec.toFixed(2) : 'see log'}</td><td class="num">${m.wallSec ? `${m.wallSec.toFixed(2)} s` : '—'}</td><td><code>${esc(m.integrity)}</code></td><td>${runLink(m.runId, m.runId.slice(0, 19))}</td></tr>`).join('');
        out += `<div class="table-wrap"><table class="fields"><thead><tr><th>Model File</th><th>Size</th><th>Trials</th><th>Mean tok/s</th><th>Mean Wall</th><th>SHA-256 Integrity</th><th>Archived Run</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
      }
      if (b.httpEndpoints.length) {
        const rows = b.httpEndpoints.map((ep) => `<tr><td><code>${esc(ep.name)}</code></td><td><code>${esc(ep.model)}</code></td><td class="num">${ep.trials}</td><td class="num">${ep.tokPerSec ? ep.tokPerSec.toFixed(2) : 'see log'}</td><td class="num">${ep.ttftMs ? `${ep.ttftMs.toFixed(0)} ms` : '—'}</td><td><code>${esc(ep.status)}</code></td></tr>`).join('');
        out += `<div class="table-wrap"><table class="fields"><thead><tr><th>HTTP Endpoint</th><th>Model</th><th>Trials</th><th>Output tok/s</th><th>Mean First Content</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table></div>\n`;
      }
      return out;
    },

    /** OGEC-6 real streaming TTS (NEXUS F32 vs NEXUS Q8 vs Piper 1.8.0 in-proc) + Whisper WER. */
    'bench-ogec-tts': () => {
      const tts = b.ogecTts;
      if (!tts || !tts.profiles.length) return '<p class="muted">No OGEC TTS JSONL benchmark records found.</p>\n';

      const chartProfiles = tts.profiles.filter((p) => !p.cancelled);
      const rtfChart = renderBarChart(
        'OGEC-6 CPU Speech Real-Time Factor (RTF = synthesis wall time / audio seconds — lower is faster; < 1.0 is real-time)',
        chartProfiles.map((p) => ({
          label: `${p.engine.replace('NEXUS Parler-tiny ', 'NEXUS ').replace('piper-1.8.0-ljspeech-medium-inproc', 'Piper 1.8.0')} · ${p.mode}`,
          value: p.rtf || 0,
          display: `RTF ${(p.rtf || 0).toFixed(2)} · first ${Math.round(p.firstAudioMs || 0)} ms`,
          cls: (p.rtf || 99) < 1 ? 'good' : p.id.startsWith('q8') ? 'cyan' : 'amber',
        })),
      );

      const firstAudioChart = renderBarChart(
        'OGEC-6 First-Audio Latency (ms) — Streaming 20:10:3 vs Whole-Clip vs Piper In-Process',
        chartProfiles.map((p) => ({
          label: `${p.engine.replace('NEXUS Parler-tiny ', 'NEXUS ').replace('piper-1.8.0-ljspeech-medium-inproc', 'Piper 1.8.0')} · ${p.mode}`,
          value: p.firstAudioMs || 0,
          display: `${Math.round(p.firstAudioMs || 0)} ms (load ${Math.round(p.loadMs || 0)} ms)`,
          cls: (p.firstAudioMs || 99999) < 250 ? 'good' : (p.firstAudioMs || 99999) < 1200 ? 'cyan' : 'violet',
        })),
      );

      const summaryRows = tts.profiles.map((p) =>
        `<tr><td><strong>${esc(p.engine)}</strong></td><td><code>${esc(p.mode)}</code></td>` +
        `<td class="num">${p.samples}</td><td class="num">${p.loadMs !== null ? `${Math.round(p.loadMs)} ms` : '—'}</td>` +
        `<td class="num"><strong>${p.firstAudioMs !== null ? `${Math.round(p.firstAudioMs)} ms` : '—'}</strong></td>` +
        `<td class="num">${p.totalMs !== null ? `${Math.round(p.totalMs)} ms` : '—'}</td>` +
        `<td class="num"><strong>${p.rtf !== null ? p.rtf.toFixed(3) : '—'}</strong></td>` +
        `<td class="num">${p.snrDb !== null ? `${p.snrDb.toFixed(1)} dB` : (p.runKey === 'whole' ? 'ref' : '—')}</td>` +
        `<td class="num">${p.wer !== null ? `${(p.wer * 100).toFixed(1)}%` : '—'}</td></tr>`).join('');

      let werHtml = '';
      if (tts.sentences.length) {
        const wRows = tts.sentences.map((s) =>
          `<tr><td><code>${esc(s.file)}</code></td><td>${esc(s.text)}</td>` +
          `<td class="num">${s.f32Wer !== null ? `${(s.f32Wer * 100).toFixed(1)}%` : '—'}</td>` +
          `<td class="num">${s.q8Wer !== null ? `${(s.q8Wer * 100).toFixed(1)}%` : '—'}</td>` +
          `<td class="num">${s.piperWer !== null ? `${(s.piperWer * 100).toFixed(1)}%` : '—'}</td>` +
          `<td>${esc(s.piperTranscript)}</td></tr>`).join('');
        werHtml = `<h4>Whisper-tiny Intelligibility Comparison (<code>piper_wer.jsonl</code> &amp; NEXUS whole-clip WER)</h4>` +
          `<div class="table-wrap"><table class="fields"><thead><tr><th>Clip</th><th>Reference Sentence</th><th>NEXUS F32 WER</th><th>NEXUS Q8 WER</th><th>Piper 1.8.0 WER</th><th>Whisper Transcript (Piper)</th></tr></thead><tbody>${wRows}</tbody></table></div>\n`;
      }

      return `${rtfChart}${firstAudioChart}` +
        `<div class="table-wrap"><table class="fields"><thead><tr><th>Engine</th><th>Plan / Mode</th><th>Runs</th><th>Load</th><th>First Audio</th><th>Mean Total</th><th>Mean RTF</th><th>Stream SNR</th><th>Mean WER</th></tr></thead><tbody>${summaryRows}</tbody></table></div>\n` +
        `${werHtml}<p class="src-note">Parsed directly from <code>nexus_f32.jsonl</code> (${tts.rawCounts.f32} rows), <code>nexus_q8.jsonl</code> (${tts.rawCounts.q8} rows), <code>piper_inproc.jsonl</code> (${tts.rawCounts.piperInproc} rows), and <code>piper_wer.jsonl</code> (${tts.rawCounts.piperWer} rows) in ${runLink(tts.runId)}.</p>\n`;
    },

    /** Real Rubik's Cube JSONL measurements: MoE batching, cloud/PC served + slices, and 33-run PC ladder. */
    'bench-cube-jsonl': () => {
      const c = b.cubeJsonl;
      if (!c || (!c.moeBench.length && !c.served.length && !c.pcMatrix.length)) {
        return '<p class="muted">No Rubik\'s Cube JSONL benchmark artifacts found.</p>\n';
      }

      // Highlight chart pulling directly from all 5 parsed JSONL files.
      const chartBars = [];
      for (const sess of [4, 8, 16]) {
        const ser = c.moeBench.find((r) => r.sessions === sess && r.mode === 'serial');
        const whl = c.moeBench.find((r) => r.sessions === sess && r.mode === 'whole');
        if (ser) chartBars.push({ label: `MoE Granite 1B serial (${sess} sess)`, value: ser.tokS, display: `${ser.tokS.toFixed(2)} tok/s`, cls: 'amber' });
        if (whl) chartBars.push({ label: `MoE Granite 1B whole (${sess} sess)`, value: whl.tokS, display: `${whl.tokS.toFixed(2)} tok/s (${ser ? `${(whl.tokS / ser.tokS).toFixed(1)}×` : ''})`, cls: 'cyan' });
      }
      for (const m of c.pcMatrix) {
        if (m.bestWholeTokS) {
          chartBars.push({
            label: `PC Llama 1B whole (${m.sessions} sess · ${m.bestWholeThreads}t)`,
            value: m.bestWholeTokS,
            display: `${m.bestWholeTokS.toFixed(2)} tok/s`,
            cls: 'good',
          });
        }
        if (m.bestPipeTokS) {
          chartBars.push({
            label: `PC Llama 1B pipeline (${m.sessions} sess · ${m.bestPipeSpec})`,
            value: m.bestPipeTokS,
            display: `${m.bestPipeTokS.toFixed(2)} tok/s`,
            cls: 'violet',
          });
        }
      }

      let out = renderBarChart('Parsed Rubik\'s Cube JSONL Throughput (moe_bench.jsonl + 33-run PC results.jsonl)', chartBars);

      if (c.moeBench.length) {
        const moeRows = c.moeBench.map((r) =>
          `<tr><td><code>${esc(r.mode)}</code></td><td class="num">${r.sessions}</td><td class="num">${r.tokensPerSession}</td>` +
          `<td class="num">${r.threads}</td><td class="num">${r.seconds.toFixed(3)} s</td><td class="num"><strong>${r.tokS.toFixed(2)}</strong></td>` +
          `<td><code>${esc(r.shaPrefix)}…</code></td></tr>`).join('');
        out += `<h4>1. Granite 3 MoE 1B Batched Pass vs Serial (<code>moe_bench.jsonl</code>)</h4>` +
          `<div class="table-wrap"><table class="fields"><thead><tr><th>Mode</th><th>Sessions</th><th>Tok/Sess</th><th>Threads</th><th>Wall</th><th>tok/s</th><th>Bit-Identical SHA-256</th></tr></thead><tbody>${moeRows}</tbody></table></div>\n`;
      }

      if (c.served.length) {
        const srvRows = c.served.map((r) =>
          `<tr><td>${esc(r.label)}</td><td class="num">${r.sessions}</td><td class="num">${r.modelGb.toFixed(3)} GB</td>` +
          `<td class="num"><strong>${r.tokS.toFixed(2)}</strong></td><td class="num">${r.tokPerGb.toFixed(2)}</td>` +
          `<td class="num">${Math.round(r.ttftMs)} ms</td><td class="num">${r.itlP50Ms.toFixed(1)} / ${r.itlP95Ms.toFixed(1)} ms</td>` +
          `<td class="num">${r.injectP50Ms.toFixed(1)} ms</td><td class="num">${r.undosMeasured ? `${r.undoP50Ms.toFixed(1)} ms` : '—'}</td>` +
          `<td class="num">${r.kvFragPct.toFixed(1)}%</td></tr>`).join('');
        out += `<h4>2. Served-Path JSONL Telemetry (<code>bench_granite.jsonl</code>, <code>bench_qwen.jsonl</code>, <code>bench_pc.jsonl</code>)</h4>` +
          `<div class="table-wrap"><table class="fields"><thead><tr><th>Workload</th><th>Sess</th><th>Model GB</th><th>tok/s</th><th>tok/s/GB</th><th>TTFT p50</th><th>ITL p50 / p95</th><th>Inject p50</th><th>Undo p50</th><th>KV Frag</th></tr></thead><tbody>${srvRows}</tbody></table></div>\n`;
      }

      if (c.autoTunes.length) {
        const tuneRows = c.autoTunes.map((a) =>
          `<tr><td>${esc(a.label)}</td><td class="num">${a.sessions}</td><td class="num">${a.bestSlices}</td>` +
          `<td class="num"><strong>${a.tokS.toFixed(2)} tok/s</strong></td><td><code>${esc(a.advice)}</code></td></tr>`).join('');
        out += `<h4>3. Slice Auto-Tuner Decisions Recorded in JSONL</h4>` +
          `<div class="table-wrap"><table class="fields"><thead><tr><th>Workload</th><th>Sessions</th><th>Best Slices</th><th>Measured tok/s</th><th>Auto-Tune Recommendation</th></tr></thead><tbody>${tuneRows}</tbody></table></div>\n`;
      }

      if (c.pcMatrix.length) {
        const matRows = c.pcMatrix.map((m) =>
          `<tr><td class="num"><strong>${m.sessions}</strong></td><td class="num">${m.runs}</td>` +
          `<td class="num">${m.serialTokS !== null ? `${m.serialTokS.toFixed(2)} tok/s` : '—'}</td>` +
          `<td class="num"><strong>${m.bestWholeTokS !== null ? `${m.bestWholeTokS.toFixed(2)} tok/s` : '—'}</strong> (${m.bestWholeThreads}t)</td>` +
          `<td class="num">${m.bestPipeTokS !== null ? `${m.bestPipeTokS.toFixed(2)} tok/s` : '—'}</td>` +
          `<td><code>${esc(m.bestPipeSpec)}</code></td>` +
          `<td>${m.identicalOutputs ? `<span class="status status-verified">exact</span> <code>${esc(m.shaPrefix)}…</code>` : '<span class="status status-blocked">mismatch</span>'}</td></tr>`).join('');
        out += `<h4>4. 12-Core PC Concurrency Matrix (${c.pcMatrixTotalRuns} runs in <code>results.jsonl</code>, Llama 3.2 1B q8)</h4>` +
          `<div class="table-wrap"><table class="fields"><thead><tr><th>Sessions</th><th>Configs</th><th>Serial</th><th>Best Whole Pass</th><th>Best Slice Pipeline</th><th>Best Pipeline Shape</th><th>Output Identity</th></tr></thead><tbody>${matRows}</tbody></table></div>\n`;
      }

      return out;
    },

    /** Neuro-Synaptic Elastic precision, 36B & 671B Model Fusion, and Wave 5 Capability Trace. */
    'bench-elastic-and-fusion': () => {
      let out = '';

      // 1. Neuro-Synaptic Elastic Precision (granite2.jsonl + granite-elastic.jsonl)
      if (b.elasticRows.length) {
        const baseOff = b.elasticRows.find((r) => r.setting === 'off');
        const basePpl = baseOff ? baseOff.ppl : null;
        out += renderBarChart(
          'Neuro-Synaptic Elastic Precision (Granite 4.0 H Tiny Q8_0 · 7.4 GB): Steady-State End RSS (MiB, lower saves RAM)',
          b.elasticRows.map((r) => ({
            label: `${r.modeLabel} [${r.tag.split(' ')[0]}]`,
            value: r.rssEndMib,
            display: `${Math.round(r.rssEndMib)} MiB · ${Math.round(r.msPerToken)} ms/tok · ppl ${r.ppl.toFixed(2)}`,
            cls: r.setting === 'off' ? 'amber' : r.sidecarRuns > 0 ? 'cyan' : 'good',
          })),
        );
        const eRows = b.elasticRows.map((r) => {
          const delta = basePpl && r.setting !== 'off' ? `${((r.ppl - basePpl) / basePpl * 100) >= 0 ? '+' : ''}${((r.ppl - basePpl) / basePpl * 100).toFixed(1)}%` : 'baseline';
          return `<tr><td><code>${esc(r.modeLabel)}</code></td><td>${runLink(r.runId, r.tag)}</td>` +
            `<td class="num"><strong>${r.ppl.toFixed(3)}</strong> <span class="muted">(${esc(delta)})</span></td>` +
            `<td class="num">${r.msPerToken.toFixed(1)} ms</td><td class="num"><strong>${Math.round(r.rssEndMib)} MiB</strong></td>` +
            `<td class="num">${Math.round(r.rssPeakMib)} MiB</td>` +
            `<td class="num">${r.hotRuns.toLocaleString('en-US')} / ${r.coldRuns.toLocaleString('en-US')}</td>` +
            `<td class="num">${r.sidecarRuns ? `${r.sidecarRuns.toLocaleString('en-US')} sidecar` : `${r.copiesBuilt.toLocaleString('en-US')} built`}</td>` +
            `<td class="num">${r.releasedBytes ? esc(fmtBytes(r.releasedBytes)) : '—'}</td></tr>`;
        }).join('');
        out += `<h4>1. Neuro-Synaptic Elastic Precision Runs (<code>granite2.jsonl</code> &amp; <code>granite-elastic.jsonl</code>)</h4>` +
          `<div class="table-wrap"><table class="fields"><thead><tr><th>Elastic Policy</th><th>Run</th><th>WikiText PPL (Δ vs off)</th><th>Latency</th><th>End RSS</th><th>Load Peak RSS</th><th>Hot / Cold Runs</th><th>Sidecar / RAM Copies</th><th>Pages Released</th></tr></thead><tbody>${eRows}</tbody></table></div>\n`;
      }

      // 2. Model Fusion: 36B SLERP & 671B DeepSeek-V3/R1 Linear Fuse
      if (b.fuse36Rows.length) {
        const f36 = b.fuse36Rows.map((r) =>
          `<tr><td class="num">#${r.turn}</td><td><code>${esc(r.model)}</code></td><td class="num">${r.promptTokens}</td>` +
          `<td class="num">${r.completionTokens}</td><td class="num">${r.promptTokS.toFixed(2)} tok/s</td>` +
          `<td class="num"><strong>${r.decodeTokS.toFixed(2)} tok/s</strong></td><td class="num">${r.msPerToken.toFixed(1)} ms</td>` +
          `<td>${esc(r.excerpt)}…</td></tr>`).join('');
        out += `<h4>2a. 36.6B Sliced SLERP Model Fusion Served Chat (<code>runs__fuse-36b__serve__chat-fused.jsonl</code>)</h4>` +
          `<div class="table-wrap"><table class="fields"><thead><tr><th>Prompt</th><th>Fused Artifact</th><th>Prompt Tok</th><th>Gen Tok</th><th>Prompt Speed</th><th>Decode Speed</th><th>ms/tok</th><th>Scrubbed Answer Excerpt</th></tr></thead><tbody>${f36}</tbody></table></div>\n`;
      }

      if (b.fuse671Rows.length) {
        const f671 = b.fuse671Rows.map((r) =>
          `<tr><td><code>${esc(r.shard)}</code></td><td>${esc(fmtBytes(r.bytes))}</td><td class="num">${r.tensors}</td>` +
          `<td class="num">${r.wallS.toFixed(2)} s</td><td class="num"><strong>${r.meanCosA.toFixed(6)}</strong></td>` +
          `<td class="num"><strong>${r.meanCosB.toFixed(6)}</strong></td><td class="num">${r.minCosQuant.toFixed(6)}</td>` +
          `<td><code>${esc(r.shaPrefix)}…</code></td></tr>`).join('');
        out += `<h4>2b. 671B DeepSeek-V3 + R1 Linear Fusion Final Shard Telemetry (<code>runs__fuse-671b__out__fuse-progress.jsonl</code>)</h4>` +
          `<div class="table-wrap"><table class="fields"><thead><tr><th>Output Shard</th><th>Shard Size</th><th>Tensors</th><th>Shard Wall</th><th>Mean Cos vs Parent A</th><th>Mean Cos vs Parent B</th><th>Min Quant Cos</th><th>SHA-256 Prefix</th></tr></thead><tbody>${f671}</tbody></table></div>\n`;
      }

      // 3. Wave 5 Capability Trace (docs/qa/real-run/w5-cap-trace.csv)
      const tr = b.capTrace;
      if (tr && tr.rowCount > 0) {
        const verdictOrder = Object.entries(tr.verdicts).sort((a, b2) => b2[1] - a[1]);
        out += `<h4>3. Wave 5 Capability Trace Audit (<code>docs/qa/real-run/w5-cap-trace.csv</code>)</h4>` +
          `<div class="stats">` +
          `<span class="stat"><b>${tr.rowCount.toLocaleString('en-US')}</b> sampled capability rows</span>` +
          `<span class="stat"><b>${tr.uniqueCaps.toLocaleString('en-US')}</b> unique capability IDs</span>` +
          `<span class="stat"><b>${tr.uniqueDomains}</b> capability domains</span>` +
          `<span class="stat"><b>${tr.passingTestCount.toLocaleString('en-US')}</b> rows linked to passing Rust tests</span>` +
          `</div>\n`;
        out += renderBarChart(
          `Wave 5 Capability Trace Verdict Breakdown (${tr.rowCount.toLocaleString('en-US')} sampled encyclopedia entries)`,
          verdictOrder.map(([k, v]) => ({
            label: k,
            value: v,
            display: `${v} (${((v / tr.rowCount) * 100).toFixed(1)}%)`,
            cls: k.includes('executed-test') ? 'good' : k.includes('code-only') ? 'amber' : 'violet',
          })),
        );
        const vRows = verdictOrder.map(([k, v]) =>
          `<tr><td><code>${esc(k)}</code></td><td class="num"><strong>${v.toLocaleString('en-US')}</strong></td><td class="num">${((v / tr.rowCount) * 100).toFixed(1)}%</td></tr>`).join('');
        const sRows = Object.entries(tr.strata).sort((a, b2) => a[0].localeCompare(b2[0])).map(([k, v]) =>
          `<tr><td><code>${esc(k)}</code></td><td class="num"><strong>${v.toLocaleString('en-US')}</strong></td><td class="num">${((v / tr.rowCount) * 100).toFixed(1)}%</td></tr>`).join('');
        const tRows = Object.entries(tr.tiers).map(([k, v]) =>
          `<tr><td><code>${esc(k)}</code></td><td class="num"><strong>${v.toLocaleString('en-US')}</strong></td><td class="num">${((v / tr.rowCount) * 100).toFixed(1)}%</td></tr>`).join('');
        out += `<div class="grid2">` +
          `<div class="table-wrap"><table class="fields"><thead><tr><th>Trace Verdict</th><th>Rows</th><th>Share</th></tr></thead><tbody>${vRows}</tbody></table></div>` +
          `<div class="table-wrap"><table class="fields"><thead><tr><th>Sampling Stratum / Tier</th><th>Rows</th><th>Share</th></tr></thead><tbody>${sRows}${tRows}</tbody></table></div>` +
          `</div>\n`;
      }

      return out || '<p class="muted">No elastic, fusion, or capability trace artifacts found.</p>\n';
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
