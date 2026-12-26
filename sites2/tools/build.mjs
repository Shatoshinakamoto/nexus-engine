#!/usr/bin/env node
/**
 * File: sites2/tools/build.mjs
 * Purpose: build the sites2 prototype: render the page templates in sites2/src/ into the
 *          committed HTML files (index.html, models/index.html, desktop/index.html,
 *          404.html). There is no build step on the host; what this writes is what is served.
 *
 * Usage:   node sites2/tools/build.mjs            write the pages
 *          node sites2/tools/build.mjs --check    write nothing; exit 1 if a page on disk
 *                                                 differs from what would be written
 * Exit codes: 0 done / up to date; 1 a page is stale (--check) or the build failed;
 *             2 unknown argument.
 *
 * Inputs (all inside this repository, read only):
 *   - sites2/src/*.mjs, sites2/src/pages/*.mjs     the templates (trusted source code)
 *   - sites2/assets/media/manifest.json            media records written by tools/media.py
 *   - HistoryTest/runs/<run>/RUN.md                the verdict of each cited test run
 *   - site/content/transcripts/inject-chat*.json   the recorded mid-prompt-injection run
 *   - site/tools/ecosystem.json                    the list of NEXUS sites that all four sites share
 *   - sites2/src/facts.mjs                         fixed lower bounds for the two counts the pages quote
 * Outputs: the HTML files above and sites2/.generated.json (file list with SHA-256 and the
 *          cited runs with their verdicts).
 *
 * Trust boundary: data files are untrusted for HTML purposes; every value taken from them
 *          is escaped by the helpers in src/lib.mjs before it reaches a page.
 *
 * Security controls:
 *   - CWE-79: output encoding in src/lib.mjs for every data value.
 *   - CWE-22: a run id must match a strict pattern before it is used in a path, and every
 *     path read or written is checked to stay inside the repository / the sites2 folder.
 *   - CWE-345 (evidence integrity): a claim can only cite a run that exists in HistoryTest,
 *     and the verdict shown is the one in that run's RUN.md, never one typed in a template.
 *   - CWE-601: the sister projects' names and addresses go through the shared list's own
 *     strict loader (https only, fixed hosts, public repositories only). tools/check.mjs has
 *     its own allow-list, so a new entry in the shared list still needs a person's yes.
 *   - CWE-494 / NIST SI-7: .generated.json records the SHA-256 of each page.
 *   - Deterministic output: no clock, no commit id, no random value and no count of another
 *     folder goes into a page, so `--check` can prove the committed pages match the sources
 *     (NIST CM-3). The counts the pages quote are fixed lower bounds from src/facts.mjs;
 *     tools/check.mjs proves they do not overstate (CWE-345).
 *   - No network access and no child process.
 *
 * Dependencies: Node.js 22 standard library, and site/tools/ecosystem.mjs of this repository
 *          (the loader of the shared list; standard library only).
 */

import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

import { FLOORS } from '../src/facts.mjs';
import { helpers, synapse } from '../src/lib.mjs';
import { LINKS, page } from '../src/layout.mjs';
import { home } from '../src/pages/home.mjs';
import { models } from '../src/pages/models.mjs';
import { desktop } from '../src/pages/desktop.mjs';
import { loadEcosystem } from '../../site/tools/ecosystem.mjs';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const REPO = resolve(SITE, '..');

/** HistoryTest run folder names: date, time, area, short commit, optional repeat number. Anything else is refused. */
const RUN_ID = /^\d{4}-\d{2}-\d{2}_\d{6}Z_[a-z0-9][a-z0-9-]{0,80}_[0-9a-f]{7,12}(-\d{1,3})?$/;
const VERDICTS = new Set(['pass', 'fail', 'partial', 'invalid']);

/**
 * Resolve a path below a base folder and refuse anything that leaves it.
 * @param {string} base absolute folder
 * @param {...string} parts path segments
 * @returns {string} absolute path inside base
 * Security: path traversal guard (CWE-22) for every file this tool reads or writes.
 */
function inside(base, ...parts) {
  const full = resolve(base, ...parts);
  if (full !== base && !full.startsWith(base + sep)) throw new Error(`path leaves ${base}: ${parts.join('/')}`);
  return full;
}

/** Read a UTF-8 text file inside the repository. */
const readRepo = (...parts) => readFileSync(inside(REPO, ...parts), 'utf8');

/**
 * The media manifest as a Map by id.
 * @returns {Map<string, object>}
 */
function loadMedia() {
  const manifest = JSON.parse(readFileSync(inside(SITE, 'assets', 'media', 'manifest.json'), 'utf8'));
  const map = new Map();
  for (const rec of manifest.items) {
    // SECURITY: a media file name is used in a URL; allow only plain names (CWE-22, CWE-79).
    if (!/^[a-z0-9][a-z0-9.-]{0,80}$/.test(rec.file)) throw new Error(`unexpected media file name: ${rec.file}`);
    map.set(rec.id, rec);
  }
  return map;
}

/**
 * A lazy, read-only view of HistoryTest: get(runId) returns { verdict, date } for a run
 * that exists, or undefined. Every run that a template asked for is remembered in `used`.
 * @returns {{get: (id: string) => ({verdict: string, date: string}|undefined), used: Map<string, object>}}
 */
function loadRuns() {
  const used = new Map();
  return {
    used,
    get(runId) {
      if (used.has(runId)) return used.get(runId);
      // SECURITY: the id becomes part of a path and of a URL; refuse anything but the recorder's pattern (CWE-22).
      if (!RUN_ID.test(runId)) return undefined;
      const file = inside(REPO, 'HistoryTest', 'runs', runId, 'RUN.md');
      if (!existsSync(file)) return undefined;
      const match = /^## Verdict:\s*([a-z]+)\b/m.exec(readFileSync(file, 'utf8'));
      // SECURITY: the verdict is shown as written by the recorder; an unknown word stops the build (CWE-345).
      if (!match || !VERDICTS.has(match[1])) throw new Error(`no readable verdict in ${runId}/RUN.md`);
      const rec = { verdict: match[1], date: runId.slice(0, 10) };
      used.set(runId, rec);
      return rec;
    },
  };
}

/**
 * Write a fixed lower bound from src/facts.mjs as "2,800+".
 * @param {number} n the lower bound; must be a whole number above zero
 * @returns {string} the label shown on the pages
 * @throws {Error} when the bound is not a whole number above zero
 * Security: the number is a claim shown to visitors. It is not counted here, because a live
 *   count of another folder made the committed pages go stale whenever other work added a
 *   test run. tools/check.mjs compares the bound with the real count (CWE-345).
 */
function floorLabel(n) {
  // SECURITY: refuse anything but a positive whole number, so a typo cannot print "NaN+" or a negative claim.
  if (!Number.isSafeInteger(n) || n <= 0) throw new Error('a lower bound in sites2/src/facts.mjs is not a whole number above zero');
  return `${n.toLocaleString('en-US')}+`;
}

/**
 * Read the recorded mid-prompt-injection run that the public docs site publishes, and work
 * out the figures the home page quotes. Fails if the recording no longer has the expected
 * shape, so a changed transcript is looked at by a person instead of being shown wrongly.
 * @returns {object} facts for the home page's featured piece
 */
function loadInjection() {
  const chat = JSON.parse(readRepo('site', 'content', 'transcripts', 'inject-chat.json'));
  const inject = JSON.parse(readRepo('site', 'content', 'transcripts', 'inject-chat-inject.json'));
  const lines = chat.body_text.trim().split('\n').map((line) => JSON.parse(line));
  const last = lines[lines.length - 1];
  const said = lines.map((line) => (line.message && line.message.content) || '').join('');
  const prompt = JSON.parse(chat.request_body).messages[0].content;
  const text = JSON.parse(inject.request_body).content;
  const queued = JSON.parse(inject.body_text).queued_tokens;
  const applied = last.nexus_injections_applied;
  const after = /Sent (\d+) ms after the stream opened/.exec(inject.note || '');
  const ok = last.done === true && Array.isArray(applied) && applied.length === 1 && Number.isInteger(queued)
    && Number.isInteger(last.prompt_eval_count) && Number.isInteger(last.eval_count) && after && said.endsWith('DONE');
  if (!ok) throw new Error('the recorded injection transcript changed shape; review sites2/src/pages/home.mjs');
  return {
    model: chat.model,
    date: chat.recorded_at.slice(0, 10),
    commit: chat.commit,
    prompt,
    text,
    before: said.slice(0, -'DONE'.length).replace(/\s+/g, ' ').trim(),
    after: 'DONE',
    afterSeconds: String(Number(after[1]) / 1000),
    atToken: applied[0],
    queued,
    promptTokens: last.prompt_eval_count,
    generated: last.eval_count,
    seconds: (last.total_duration / 1e9).toFixed(1),
    // A restart would read the prompt, what was already generated and the new message again.
    restart: last.prompt_eval_count + applied[0] + queued,
  };
}

/**
 * The sister projects' sites, from the list that all four NEXUS sites share.
 * @returns {Array<{name: string, docs: string}>} every site on the list except this engine's own
 * @throws {Error} when the list is not valid, or names another address or repository for the engine than LINKS does
 * Security: loadEcosystem is the single gate for that file: https only, fixed hosts, no private
 *   repository, no control characters (CWE-20, CWE-601, CWE-200). The path is fixed, never input.
 */
function loadSisters() {
  const { sites } = loadEcosystem(inside(REPO, 'site', 'tools', 'ecosystem.json'));
  const engine = sites.find((s) => s.id === 'engine');
  // A moved docs site or repository must be noticed here, not by a visitor who meets a dead link.
  if (!engine || engine.docs !== LINKS.docs || engine.repo !== LINKS.repo) throw new Error('site/tools/ecosystem.json and LINKS in sites2/src/layout.mjs name different places for NEXUS Engine');
  return sites.filter((s) => s !== engine).map(({ name, docs }) => ({ name, docs }));
}

/** The small "not found" page. Kept here because it has no content of its own. */
function notFound(h) {
  return `
<section class="hero hero-404" aria-labelledby="hero-title">
  <div class="wrap hero-in">
    ${h.kicker('Error 404')}
    <h1 id="hero-title">That page is <span class="grad">not here.</span></h1>
    <p class="lead">The address may be mistyped, or the page may have moved while this prototype was being built.</p>
    <div class="actions"><a class="btn btn-lg" href="/">Go to the home page</a><a class="btn btn-ghost btn-lg" href="/models/">See what it runs</a></div>
  </div>
  ${synapse({ w: 1600, h: 520, count: 90, seed: 404, inner: 0.55, outer: 1.0, cls: 'closing-synapse' })}
</section>
`;
}

/** Render every page. @returns {Array<{file: string, html: string}>} */
function render() {
  const media = loadMedia();
  const runs = loadRuns();
  // The two counts are fixed lower bounds, not live counts: see src/facts.mjs for why.
  const facts = { runsLabel: floorLabel(FLOORS.testRuns), featureDocsLabel: floorLabel(FLOORS.featurePages), inject: loadInjection() };
  const sisters = loadSisters();
  const ctx = (root) => helpers({ root, media, runs, links: LINKS });
  const pages = [
    { file: 'index.html', root: '', active: 'home', title: 'Every kind of model, on your own computer',
      description: 'NEXUS is a local-first AI engine with its own native runtime for text, vision, speech and image models, and an archived test run behind every claim.',
      body: home(ctx(''), facts) },
    { file: 'models/index.html', root: '../', active: 'models', title: 'Models',
      description: 'What the NEXUS native runtime runs: text, vision, speech, listening, image and video models, shown with pictures and sound it really made.',
      body: models(ctx('../')) },
    { file: 'desktop/index.html', root: '../', active: 'desktop', title: 'NEXUS Desktop',
      description: 'NEXUS Desktop: one window to chat, manage models, connect tools and see everything the engine did. It stays on your computer and asks before it acts.',
      body: desktop(ctx('../')) },
    // The 404 page can be served at any depth, so its links are absolute to the site root.
    { file: '404.html', root: '/', active: 'none', title: 'Page not found',
      description: 'This page does not exist on the NEXUS Engine prototype site.',
      body: notFound(ctx('/')) },
  ];
  return {
    runs: runs.used,
    files: pages.map((p) => ({ file: p.file, html: page({ ...p, facts, sisters }) })),
  };
}

const args = process.argv.slice(2);
// SECURITY: allow-list of arguments (CWE-20); nothing from the command line reaches a path.
if (args.some((a) => a !== '--check')) { console.error('build.mjs: the only option is --check'); process.exit(2); }
const check = args.includes('--check');

let built;
try {
  built = render();
} catch (err) {
  console.error(`build.mjs: ${err.message}`);
  process.exit(1);
}

const sha = (text) => createHash('sha256').update(text).digest('hex');
const generated = {
  note: 'Written by sites2/tools/build.mjs. Do not edit by hand.',
  files: built.files.map((f) => ({ file: f.file, sha256: sha(f.html), bytes: Buffer.byteLength(f.html) })),
  runs: [...built.runs.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([id, r]) => ({ run: id, verdict: r.verdict })),
};
const outputs = [...built.files.map((f) => ({ file: f.file, text: f.html })), { file: '.generated.json', text: `${JSON.stringify(generated, null, 2)}\n` }];

let stale = 0;
for (const out of outputs) {
  const target = inside(SITE, out.file);
  if (check) {
    const now = existsSync(target) ? readFileSync(target, 'utf8') : null;
    if (now !== out.text) { stale += 1; console.error(`stale: sites2/${out.file}`); }
  } else {
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, out.text);
    console.log(`wrote ${relative(REPO, target)} (${Buffer.byteLength(out.text).toLocaleString('en-US')} bytes)`);
  }
}
if (check) {
  if (stale) { console.error(`build.mjs: ${stale} file(s) differ from the sources. Run: node sites2/tools/build.mjs`); process.exit(1); }
  console.log(`build.mjs: ${outputs.length} files up to date; ${generated.runs.length} test runs cited`);
} else {
  console.log(`build.mjs: ${built.files.length} pages; ${generated.runs.length} test runs cited`);
}
