#!/usr/bin/env node
/**
 * File: site/tools/capture.mjs
 * Purpose: Record REAL request/response transcripts from a running NEXUS runtime
 *          (and proxy, when one is running) into site/content/transcripts/<id>.json.
 *          Tutorials, API pages and `live` panels show these recordings, labelled
 *          "recorded from a real run" with the date, the engine commit, the model,
 *          the HTTP status and the time taken. Nothing on the site is invented:
 *          a transcript exists only if this tool received it from an engine.
 *
 * Usage:   node capture.mjs [--only id1,id2] [--model <name>] [--embed-model <name>] [--commit <hash>] [--dry-run]
 *            --only         record just these plan entries (comma-separated ids)
 *            --model        chat model name the runtime serves (default: first model of GET /v1/models)
 *            --embed-model  model for /v1/embeddings (default: same as --model)
 *            --commit       commit that the runtime was built from (default: the commit of this working tree)
 *            --dry-run      print the plan and exit without sending anything
 * Exit codes: 0 all requested entries recorded; 1 at least one failed (the others are still written, and the earlier
 *             recording of the failed one stays); 2 bad argument or no engine reachable.
 *
 * Inputs / trust boundaries
 *   - Talks only to http://127.0.0.1:11436 (runtime) and http://127.0.0.1:11435 (proxy) — fixed loopback
 *     addresses, never a host from the command line (NIST SC-7, CWE-918).
 *   - Response bodies are untrusted text. They are stored as data (JSON strings) and the site escapes them
 *     when rendering (tools/lib/gen.mjs transcriptBlock, tools/lib/md.mjs renderLive).
 *
 * Security controls
 *   - CWE-200 / CWE-532: no management-token routes are in the plan and no Authorization header is ever sent,
 *     so no secret can be recorded; absolute file paths in bodies are replaced by "<models>/..." before saving.
 *   - CWE-400: every request has a timeout; stored bodies are capped (long streams keep their start and end).
 *   - CWE-20: unknown options and unknown entry ids are refused before anything is sent.
 *   - CWE-22: output file names come from the fixed plan ids (allow-listed pattern), written only under
 *     content/transcripts/.
 *   - CWE-755: an error reply never replaces a good recording.
 *   - Honesty: a body that was shortened for display says so in the transcript `note`, with what was cut.
 *
 * Dependencies: Node 20+ standard library only (global fetch, node:fs, node:child_process, node:util).
 */

import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const OUT = join(SITE, 'content', 'transcripts');
// SECURITY: fixed loopback bases only (CWE-918).
const BASES = { runtime: 'http://127.0.0.1:11436', proxy: 'http://127.0.0.1:11435' };
const MAX_BODY_CHARS = 7000; // what a page can show comfortably
const ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;

/**
 * Reads the command line.
 * @param {string[]} argv arguments after the script name
 * @param {string[]} ids  the ids of the plan
 * @returns {{only: Set<string>|null, model?: string, embedModel?: string, commit?: string, dryRun: boolean}}
 * @throws {Error} with a plain message for an unknown option, a missing value, a commit that is no hash or an id that is not in the plan
 * Security: strict parsing (CWE-20), so a mistyped option cannot start a full recording run.
 */
export function readArgs(argv, ids) {
  const { values: v } = parseArgs({
    args: argv,
    options: { only: { type: 'string' }, model: { type: 'string' }, 'embed-model': { type: 'string' }, commit: { type: 'string' }, 'dry-run': { type: 'boolean', default: false } },
  });
  const only = v.only === undefined ? null : new Set(v.only.split(',').map((s) => s.trim()));
  const unknown = [...(only || [])].filter((id) => !ids.includes(id));
  if (unknown.length) throw new Error(`no entry named ${unknown.map((s) => `"${s}"`).join(', ')}; --dry-run lists them`);
  // SECURITY: the hash is printed on public pages, so only a hash is taken (CWE-20).
  if (v.commit !== undefined && !/^[0-9a-f]{7,40}$/.test(v.commit)) throw new Error('--commit needs a commit hash of 7 to 40 characters');
  return { only, model: v.model, embedModel: v['embed-model'], commit: v.commit?.slice(0, 8), dryRun: v['dry-run'] };
}

/** The sample document used by the sweep transcript and the sweep example app (kept identical). */
const HANDBOOK = [
  'Welcome to the handbook. This guide explains how our offices work, who to contact, and what to expect in your first weeks.',
  'Equipment. Every new colleague receives a laptop, a headset and a security key on the first day. Lost equipment must be reported to the service desk within one working day.',
  'Travel. Book trips through the travel portal at least ten days ahead. Economy class is the default for flights under six hours. Keep receipts for every expense above twenty euros.',
  'Meetings. Meetings start five minutes after the hour and end five minutes before it, so people have time to move between rooms. Share an agenda in the invitation.',
  'The Lisbon office. Lisbon is open from 08:00 to 19:00 Monday to Friday. The roof terrace is closed during storms. Parking is limited to twelve spaces, booked through reception.',
  'The Oslo office. Oslo opens at 07:30 on weekdays. From Monday to Thursday it closes at 18:00, and on Fridays it closes at 16:30 so the cleaning team can work before the weekend.',
  'The Toronto office. Toronto is open from 08:30 to 18:30. In winter, use the side entrance on King Street; the main door is kept closed to save heat.',
  'Holidays. Each office follows the public holidays of its country. Ask your manager before booking more than two consecutive weeks of leave in the busy season.',
  'Security. Lock your screen when you leave your desk. Never share your security key. Report suspicious emails with the button in the mail client instead of forwarding them.',
  'Learning. Everyone has a yearly learning budget. Courses, books and conference tickets count. Share what you learned in the monthly show-and-tell.',
].join('\n\n');

/**
 * The capture plan. `body` may be a function of {model, embedModel}. `route` is the route pattern the API
 * reference uses (so the transcript is shown under that route); it defaults to `path`.
 * `inject` (stream only): `afterMs` milliseconds after the session id arrives, POST `content` to the session's inject route and record
 * that exchange as `<id>-inject`.
 */
const PLAN = [
  { id: 'runtime-models', method: 'GET', path: '/v1/models' },
  { id: 'runtime-tags', method: 'GET', path: '/api/tags' },
  { id: 'runtime-version', method: 'GET', path: '/api/version' },
  { id: 'runtime-health', method: 'GET', path: '/health' },
  {
    id: 'chat-basic', method: 'POST', path: '/v1/chat/completions',
    body: ({ model }) => ({ model, messages: [{ role: 'user', content: 'In one sentence, what is a context window?' }], max_tokens: 64, temperature: 0 }),
  },
  {
    id: 'chat-stream', method: 'POST', path: '/v1/chat/completions', stream: true,
    body: ({ model }) => ({ model, stream: true, messages: [{ role: 'user', content: 'Name three primary colours, comma separated.' }], max_tokens: 24, temperature: 0 }),
  },
  {
    id: 'ollama-chat', method: 'POST', path: '/api/chat',
    body: ({ model }) => ({ model, stream: false, messages: [{ role: 'user', content: 'Reply with one word: what colour is the sky on a clear day?' }], options: { num_predict: 8, temperature: 0 } }),
  },
  {
    id: 'ollama-generate', method: 'POST', path: '/api/generate',
    body: ({ model }) => ({ model, stream: false, prompt: 'The capital of France is', options: { num_predict: 8, temperature: 0 } }),
  },
  {
    id: 'embeddings', method: 'POST', path: '/v1/embeddings', shortenVectors: true,
    body: ({ embedModel }) => ({ model: embedModel, input: ['The invoice is overdue.', 'Water the tomato plants.'] }),
  },
  {
    id: 'inject-chat', method: 'POST', path: '/api/chat', stream: true,
    inject: { afterMs: 3000, content: 'Stop counting. Say DONE.' },
    body: ({ model }) => ({ model, stream: true, nexus_inject: true, messages: [{ role: 'user', content: 'Count slowly from 1 to 60, one number per line.' }], options: { num_predict: 160, temperature: 0 } }),
  },
  {
    id: 'sweep-until-answered', method: 'POST', path: '/v1/nexus/sweep/run', timeoutMs: 900000,
    body: ({ model }) => ({ model, question: 'What time does the Oslo office close on Fridays?', text: HANDBOOK, slice_chars: 400, options: { mode: 'until_answered', order: 'ranked', slices_per_cycle: 2, max_cycles: 6 } }),
  },
  { id: 'direct-load-settings', method: 'GET', path: '/v1/nexus/direct-load' },
  { id: 'retrieval-settings', method: 'GET', path: '/v1/nexus/retrieval/settings' },
  { id: 'swarm-status', method: 'GET', path: '/v1/nexus/swarm/status' },
];

/** Short commit of the working tree, so readers can match a recording to the code. Used when --commit is not given. */
function commit() {
  try { return execFileSync('git', ['rev-parse', '--short=8', 'HEAD'], { cwd: SITE, encoding: 'utf8' }).trim(); } catch { return 'unknown'; }
}

/**
 * Removes local details from recorded text before it is saved (CWE-200).
 * Absolute paths under a home or temp folder become "<models>/<file>".
 */
function redact(text) {
  return text
    .replace(/(?:\/home|\/root|\/Users|\/tmp|[A-Za-z]:\\\\Users)[^"\s,]*?([^/\\"\s,]+\.(?:gguf|nexus|nxm|safetensors|json))/g, '<models>/$1')
    .replace(/(?:\/home|\/root|\/Users)\/[^"\s,]+/g, '<local path>');
}

/** Pretty JSON when the body is JSON; replaces long float arrays when asked. Returns {text, notes[]}. */
function shape(raw, { shortenVectors }) {
  const notes = [];
  let text = raw;
  try {
    const v = JSON.parse(raw);
    if (shortenVectors) {
      const walk = (x) => {
        if (Array.isArray(x) && x.length > 8 && x.every((n) => typeof n === 'number')) {
          notes.push(`a vector of ${x.length} numbers is shown as its first 6`);
          return [...x.slice(0, 6), `… ${x.length - 6} more numbers`];
        }
        if (Array.isArray(x)) return x.map(walk);
        if (x && typeof x === 'object') return Object.fromEntries(Object.entries(x).map(([k, y]) => [k, walk(y)]));
        return x;
      };
      text = JSON.stringify(walk(v), null, 2);
    } else {
      text = JSON.stringify(v, null, 2);
    }
  } catch { /* not JSON: keep as received */ }
  if (text.length > MAX_BODY_CHARS) {
    const head = text.slice(0, Math.floor(MAX_BODY_CHARS * 0.7));
    const tail = text.slice(-Math.floor(MAX_BODY_CHARS * 0.25));
    notes.push(`${text.length - head.length - tail.length} characters in the middle are left out`);
    text = `${head}\n… (${text.length - head.length - tail.length} characters left out) …\n${tail}`;
  }
  return { text: redact(text), notes: [...new Set(notes)] };
}

/** Writes one transcript file. */
function save(t) {
  // SECURITY: ids come from the fixed plan and must match the allow-listed pattern (CWE-22).
  if (!ID_RE.test(t.id)) throw new Error(`bad transcript id ${t.id}`);
  writeFileSync(join(OUT, `${t.id}.json`), `${JSON.stringify(t, null, 1)}\n`);
  console.log(`recorded ${t.id}: ${t.method} ${t.path} -> ${t.status} in ${t.ms} ms`);
}

/**
 * Sends one plan entry and records it (and its injection, if any).
 * @returns {Promise<boolean>} true when recorded with a 2xx status
 */
async function record(entry, ctx) {
  const target = entry.target || 'runtime';
  const base = BASES[target];
  const bodyObj = typeof entry.body === 'function' ? entry.body(ctx) : entry.body;
  const requestBody = bodyObj ? JSON.stringify(bodyObj, null, 2) : null;
  const started = Date.now();
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), entry.timeoutMs || 300000); // SECURITY: bounded (CWE-400)
  const recordedAt = new Date().toISOString().replace(/\.\d+Z$/, 'Z');
  const common = { target, method: entry.method, path: entry.path, route: entry.route || entry.path, model: bodyObj?.model || null, recorded_at: recordedAt, commit: ctx.commit };
  try {
    const res = await fetch(base + entry.path, {
      method: entry.method,
      headers: requestBody ? { 'Content-Type': 'application/json' } : {},
      body: requestBody ? JSON.stringify(bodyObj) : undefined,
      signal: ctl.signal,
    });
    let raw = '';
    let injectRec = null;
    if (entry.stream && res.body) {
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let session = null;
      let injected = false;
      let injectDone = null;
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        const piece = dec.decode(value, { stream: true });
        raw += piece;
        if (entry.inject && !session) {
          const m = raw.match(/"nexus_session":"([0-9a-f]{32})"/);
          if (m) session = m[1];
        }
        if (entry.inject && session && !injected) {
          // Inject on a timer, not on a line count: the runtime releases streamed text in checked windows
          // (media_stream_gate.rs), so a short answer can arrive as one line at the very end.
          injected = true;
          const sid = session;
          injectDone = new Promise((r) => setTimeout(r, entry.inject.afterMs)).then(async () => {
            const t0 = Date.now();
            const ib = { content: entry.inject.content };
            const ir = await fetch(`${base}/v1/nexus/sessions/${sid}/inject`, {
              method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(ib), signal: AbortSignal.timeout(15000),
            });
            const itext = await ir.text();
            // The session id is a one-time capability of a stream that has ended; it no longer works.
            injectRec = {
              id: `${entry.id}-inject`, ...common, path: '/v1/nexus/sessions/<id>/inject', route: '/v1/nexus/sessions/:id/inject',
              request_body: JSON.stringify(ib, null, 2), status: ir.status, ms: Date.now() - t0, stream: false,
              body_text: shape(itext, {}).text, note: `Sent ${entry.inject.afterMs} ms after the stream opened (${Date.now() - started - (Date.now() - t0)} ms after the request).`,
            };
          });
        }
      }
      if (injectDone) await injectDone;
    } else {
      raw = await res.text();
    }
    const { text, notes } = shape(raw, entry);
    if (!res.ok) {
      // An error reply is no recording: the earlier good one stays in place (CWE-755).
      console.error(`failed ${entry.id}: HTTP ${res.status}, the earlier recording was kept: ${text.replace(/\s+/g, ' ').slice(0, 200)}`);
      return false;
    }
    save({ id: entry.id, ...common, request_body: requestBody, status: res.status, ms: Date.now() - started, stream: Boolean(entry.stream), body_text: text, ...(notes.length ? { note: `Shortened for display: ${notes.join('; ')}.` } : {}) });
    if (!injectRec) return true;
    if (injectRec.status < 200 || injectRec.status > 299) {
      console.error(`failed ${injectRec.id}: HTTP ${injectRec.status}, the earlier recording was kept`);
      return false;
    }
    save(injectRec);
    return true;
  } catch (e) {
    console.error(`failed ${entry.id}: ${e.name === 'AbortError' ? 'timed out' : e.message}`);
    return false;
  } finally {
    clearTimeout(timer);
  }
}

/** Runs the plan and returns the exit code. @param {string[]} argv arguments after the script name */
async function main(argv) {
  let args;
  try {
    args = readArgs(argv, PLAN.map((p) => p.id));
  } catch (e) {
    console.error(`capture.mjs: ${e.message}`);
    return 2;
  }
  const plan = PLAN.filter((p) => !args.only || args.only.has(p.id));
  if (args.dryRun) { for (const p of plan) console.log(`${p.id}\t${p.method} ${p.target || 'runtime'} ${p.path}`); return 0; }
  let models;
  try {
    const r = await fetch(`${BASES.runtime}/v1/models`, { signal: AbortSignal.timeout(10000) });
    models = ((await r.json()).data || []).map((m) => m.id);
  } catch {
    console.error(`capture.mjs: no runtime answers at ${BASES.runtime}. Start one: nexus-runtime serve --models-dir <folder>`);
    return 2;
  }
  const model = args.model || models[0];
  if (!model) { console.error('capture.mjs: the runtime lists no models'); return 2; }
  const ctx = { model, embedModel: args.embedModel || model, commit: args.commit || commit() };
  mkdirSync(OUT, { recursive: true });
  let failed = 0;
  // One at a time: the runtime is a single machine and timings should not overlap.
  for (const p of plan) if (!(await record(p, ctx))) failed += 1;
  console.log(`${plan.length - failed}/${plan.length} recorded with a 2xx status`);
  return failed ? 1 : 0;
}

// Only when started as a program, so that a test can import readArgs without sending anything.
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = await main(process.argv.slice(2));
