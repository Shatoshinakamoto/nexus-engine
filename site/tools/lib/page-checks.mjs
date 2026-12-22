/**
 * File: site/tools/lib/page-checks.mjs
 * Purpose: The rules for the hand-written pages of the documentation site (`site/content/{learn,tutorials,examples}`
 *          and the section start pages). The rules exist because earlier pages named commands, options, routes and
 *          figures that the code does not have. Used by check-pages.mjs, check.mjs and page-checks.test.mjs.
 *          Lab pages are generated from their specs and have their own check (labs.mjs).
 * Inputs:  the page files and the repository files they name. All read only.
 * Outputs: lists of problems. This file writes nothing and starts nothing.
 * Security controls:
 *   - CWE-1104 / NIST SP 800-53 SA-11 (honest claims): a page needs a status and an "honest" box; a program, an option,
 *     a script, a route and an environment variable must exist in the source; words that promise too much are refused.
 *   - CWE-200: a private repository may not be named, and only loopback or example addresses may appear.
 *   - CWE-798: a long random-looking value after "token", "key" or "Bearer" is refused; examples use placeholders.
 *   - CWE-1333: the patterns have no nested repeats; a page may have at most 128 KiB (CWE-400).
 * Dependencies: Node.js built-in modules, ecosystem.mjs, api.mjs, envscan.mjs, gen.mjs, rustflags.mjs.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, posix } from 'node:path';
import { hidePrivate } from '../ecosystem.mjs';
import { extractApi, loadSources } from './api.mjs';
import { scanEnv } from './envscan.mjs';
import { makeGenerators } from './gen.mjs';
import { readTree, rustOptions } from './rustflags.mjs';

const MAX_PAGE = 128 * 1024;
const SECTIONS = ['learn', 'tutorials', 'examples'];
/** Lists and credits: no plain-words box, no honest box, no status. */
const NO_BOXES = /^(index\.page|[a-z-]+\/index\.page|learn\/(credits|glossary)\.page)$/;
const KEYS = ['title', 'description', 'group', 'order', 'status', 'status_note', 'ref', 'lab', 'tutorial', 'api', 'nav', 'layout'];
const STATUS = ['tested', 'untested', 'partial', 'planned'];
const BOXES = ['plain', 'note', 'tip', 'warn', 'honest', 'math', 'code', 'secure', 'tabs', 'step', 'cards', 'grid2', 'grid3', 'figure', 'details', 'wide'];
const GENS = ['struct', 'enum', 'consts', 'routes', 'source', 'env', 'transcript'];
/** Most words of one page. The four long ones are reference pages that are read in parts. */
const MAX_WORDS = { 'learn/mathematical-foundations.page': 3000, 'learn/configuration-master-guide.page': 2600, 'learn/full-stack-architecture.page': 2200, 'learn/glossary.page': 2600, 'learn/credits.page': 4000 };

/**
 * Pages written before these rules, still to be rewritten. The site check leaves them alone; a page that is rewritten
 * comes off the list, and a new page never goes on it. When the list is empty, remove it.
 */
export const PENDING = new Set(Object.entries({
  examples: `capture-tool chat-stream dbrt-and-composite-inspector fullstack-console hello inject-shell mid-prompt-inject
    router-and-tuner runtime-inspector semantic-search stream-chat-python sweep`,
  learn: `big-models configuration-master-guide desktop-cogentic-and-safeguards direct-loading engine
    file-formats full-stack-architecture generative-cortex mathematical-foundations mid-prompt-injection
    model-detection-and-unx model-production-growth-and-dp native-backends-and-backports network-training
    neuro-synaptic peer-swarm rubiks-cube-runtime sandbox-and-mcp-security serving-engine-kv-batching-speculative
    sweep-modes`,
  tutorials: `dbrt-and-embodied-databases direct-native-formats fact-vault-and-blind-form-filling first-chat
    fullstack-web-dashboard mcp-airlock-and-sandbox mid-prompt-extensions-and-omnimodal mid-prompt-injection
    model-workshop-lora-and-fusion peer-swarm-and-network-training quorums-cogentic-and-provenance
    rubiks-and-sliced-runtime run-the-runtime sandboxed-conversion-and-desktop-parity semantic-search
    speculative-decoding-and-batching streaming-chat sweep-long-documents web-page-hello`,
}).flatMap(([section, ids]) => ids.split(/\s+/).map((id) => `${section}/${id}.page`)));

/** Words that promise more than a test can show, and other wording the pages avoid. */
const WORDING = [
  [/[—–]/, 'a long dash (use a comma, a full stop or brackets)'],
  [/\b(guarantee[sd]?|unbreakable|military-grade|bulletproof|state-of-the-art|cutting-edge|revolutionary|seamless(?:ly)?|blazing|world-class|game-?chang\w*|tamper-proof|under the hood|deep dive)\b/i, 'wording that promises too much or says nothing'],
  [/\b(certified|compliant)\b/i, 'a compliance claim (needs a formal assessment)'],
  [/\b(?!AGPL)(?:UNX|NRT|RCR|OGEC|MPX|MPI|NNS|SWM|NTI|LAT|RTM|EMB|NFL|PKV|CB|AG|PRC|MOD|CAP|LTX|FQK|SHP|BSL|NBS|CSH|NX-P)-?[A-Z]*-?\d+\b/, 'a plan row id in the text (put it in code marks or leave it out)'],
];

/** The prose of a page: code blocks, formulas, code words and link targets removed. */
export const prose = (body) => body.replace(/^```[\s\S]*?^```/gm, '').replace(/\$\$[\s\S]*?\$\$/g, '').replace(/\$[^$\n]*\$/g, '').replace(/`[^`\n]*`/g, '').replace(/\]\([^)\s]*\)/g, ']');

/** Key words and options of a generator or live line: `struct ChatRequest lang="x"`. */
function infoOf(text) {
  const out = { _: [] };
  for (const m of text.matchAll(/([a-z_]+)="([^"]*)"|([a-z_]+)=(\S+)|(\S+)/g)) { if (m[1]) out[m[1]] = m[2]; else if (m[3]) out[m[3]] = m[4]; else out._.push(m[5]); }
  return out;
}

/** npm script names of every package of the repository that a page may send a reader to. */
function npmScripts(repo) {
  const out = new Set(); const files = ['package.json', 'site/tools/package.json'];
  for (const root of ['packages', 'tests']) if (existsSync(join(repo, root))) for (const n of readdirSync(join(repo, root))) files.push(`${root}/${n}/package.json`);
  for (const d of ['claude-ui', 'claude-rust', 'claude-electron']) files.push(`${d}/package.json`);
  for (const f of files) if (existsSync(join(repo, f))) for (const n of Object.keys(JSON.parse(readFileSync(join(repo, f), 'utf8')).scripts || {})) out.add(n);
  return out;
}

/** Programs that are not made with Cargo: `bin` entries of the Node packages. */
function nodePrograms(repo) {
  const out = new Set();
  if (existsSync(join(repo, 'packages'))) for (const n of readdirSync(join(repo, 'packages'))) {
    const p = join(repo, 'packages', n, 'package.json');
    if (!existsSync(p)) continue;
    const { name, bin } = JSON.parse(readFileSync(p, 'utf8'));
    for (const b of typeof bin === 'string' ? [String(name).split('/').pop()] : Object.keys(bin || {})) out.add(b);
  }
  return out;
}

/**
 * Everything the rules compare with, read once.
 * @param {string} repo repository root
 */
export function readKnown(repo) {
  const sources = loadSources(repo);
  const descriptions = join(repo, 'site/content/api-descriptions.json');
  const api = extractApi(repo, existsSync(descriptions) ? JSON.parse(readFileSync(descriptions, 'utf8')) : {}, sources);
  const transcripts = new Map(); const dir = join(repo, 'site/content/transcripts');
  if (existsSync(dir)) for (const f of readdirSync(dir)) if (f.endsWith('.json')) { const t = JSON.parse(readFileSync(join(dir, f), 'utf8')); transcripts.set(t.id, t); }
  const gen = makeGenerators({ repo, repoUrl: 'https://github.com/x/y', sources, api, transcripts, published: new Map(), pages: [], docs: [], env: new Map(), gallery: [], denied: [], roadmap: {} });
  // Servers and clients outside the workspace crates: the MCP gateway (TypeScript) and the desktop core.
  const more = new Map(); readTree(repo, 'packages', /\.(ts|mjs|js)$/, more); readTree(repo, 'claude-rust/core/src', /\.rs$/, more);
  // SECURITY: a route is escaped before it becomes a pattern; a placeholder stands for one part of the path (CWE-1333).
  const route = (p) => new RegExp(`^${p.split('/').map((x) => (/^[:{]/.test(x) ? '[^/]+' : /^\*/.test(x) ? '.+' : x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))).join('/')}/?$`);
  const services = new Map(api.services.map((s) => [s.id, s.routes.map((r) => ({ method: r.method, re: route(r.path), management: r.management }))]));
  return { repo, scripts: npmScripts(repo), programs: rustOptions(repo, sources), nodePrograms: nodePrograms(repo), env: new Set(scanEnv(repo).keys()), services, transcripts, gen, text: [...sources.values(), ...more.values()].join('\n') };
}

/** Problems of the header. */
function headerProblems({ file, meta }, repo) {
  const bad = []; const list = (s) => (s || '').split(',').map((x) => x.trim()).filter(Boolean);
  for (const k of Object.keys(meta)) if (!KEYS.includes(k)) bad.push(`unknown header line: ${k}`);
  for (const k of ['title', 'description', ...(NO_BOXES.test(file) ? [] : ['group', 'order', 'status', 'status_note'])]) if (!meta[k]) bad.push(`the header has no ${k}`);
  if ((meta.title || '').length > 80) bad.push('the title is longer than 80 signs');
  if ((meta.description || '').length > 260) bad.push('the description is longer than 260 signs');
  if (meta.status && !STATUS.includes(meta.status)) bad.push(`status must be one of ${STATUS.join(', ')}`);
  // SECURITY: names of the header are matched before they become a path (CWE-22).
  for (const r of list(meta.ref)) if (r.includes('..') || !existsSync(join(repo, r))) bad.push(`ref does not exist: ${r}`);
  for (const [key, folder] of [['lab', 'lab'], ['tutorial', 'tutorials']]) for (const id of list(meta[key])) if (!/^[a-z0-9-]+$/.test(id) || !existsSync(join(repo, `site/content/${folder}/${id}.page`))) bad.push(`${key} does not exist: ${id}`);
  return bad;
}

/** Problems of the links, relative to the page. */
function linkProblems({ file, body }, repo) {
  const bad = []; const text = body.replace(/^```[\s\S]*?^```/gm, '').replace(/`[^`\n]*`/g, '');
  for (const m of text.matchAll(/\]\(([^)\s]+)\)/g)) {
    const h = m[1].split('#')[0];
    if (!h || h.startsWith('https:') || h.startsWith('mailto:')) continue;
    if (h.startsWith('repo:') || h.startsWith('doc:')) { const p = h.slice(h.indexOf(':') + 1); if (p.includes('..') || !existsSync(join(repo, p))) bad.push(`link to a missing path: ${h}`); continue; }
    if (/^[a-z]+:/i.test(h) || h.startsWith('/')) { bad.push(`this kind of link is not allowed: ${h}`); continue; }
    const target = posix.normalize(posix.join(posix.dirname(file), h));
    // SECURITY: a target outside the site folder is never looked up (CWE-22).
    if (target.startsWith('..')) { bad.push(`link leaves the site: ${h}`); continue; }
    if (!existsSync(join(repo, 'site', target)) && !existsSync(join(repo, 'site/content', target.replace(/\.html$/, '.page')))) bad.push(`link to a missing page: ${h}`);
  }
  return bad;
}

/** Boxes and steps: known names, each closed. */
function boxProblems(body) {
  const bad = []; let open = 0; let steps = 0;
  for (const l of body.replace(/^```[\s\S]*?^```/gm, '').split('\n')) {
    const box = /^:::([a-z0-9]+)/.exec(l);
    if (/^::::step/.test(l)) steps += 1; else if (/^::::\s*$/.test(l)) steps -= 1;
    else if (box) { open += 1; if (!BOXES.includes(box[1])) bad.push(`unknown box :::${box[1]}`); } else if (/^:::\s*$/.test(l)) open -= 1;
  }
  if (open) bad.push('a ::: box is not closed'); if (steps) bad.push('a ::::step is not closed');
  return bad;
}

/** Commands, scripts, routes and options in the code of a page. */
function commandProblems(body, known) {
  const bad = [];
  const code = `${[...body.matchAll(/^```(?!gen|mermaid|live)[^\n]*\n([\s\S]*?)^```/gm)].map((m) => m[1]).join('\n')}\n${[...body.replace(/^```[\s\S]*?^```/gm, '').matchAll(/`([^`\n]+)`/g)].map((m) => m[1]).join('\n')}`;
  // A command can go on over several lines that end with a backslash (sh) or a backtick (PowerShell).
  for (const line of code.replace(/[\\`]\n\s*/g, ' ').split('\n')) {
    if (/^\s*#/.test(line)) continue;
    for (const m of line.matchAll(/\bnpm(?: --prefix \S+)? run ([a-z][A-Za-z0-9:_-]*)/g)) if (!known.scripts.has(m[1])) bad.push(`npm script does not exist: ${m[1]}`);
    for (const m of line.matchAll(/\b(?:node|python3|python|bash|sh)(?: -I)? ((?:\.\.?\/)*[A-Za-z0-9_][A-Za-z0-9_/.-]*\.(?:mjs|cjs|js|py|sh|ts|ps1))\b/g)) {
      const p = m[1].replace(/^(\.\.?\/)+/, '');
      if (!/^packages\/[a-z-]+\/dist\//.test(p) && !['', 'site/', 'site/examples/files/', 'site/examples/', 'scripts/', 'crates/'].some((d) => existsSync(join(known.repo, d + p)))) bad.push(`script does not exist: ${m[1]}`);
    }
    // One command ends at a pipe, a semicolon or an ampersand.
    for (const part of line.split(/[|;&]+/)) {
      const words = part.trim().split(/\s+/); let name = ''; let rest = [];
      const cargo = words.indexOf('cargo');
      if (cargo >= 0) {
        // `cargo run -p nexus-runtime -- serve --port 1`: options before the lone dashes belong to Cargo.
        const pick = words.findIndex((w) => w === '-p' || w === '--package' || w === '--bin'); const dash = words.indexOf('--');
        const bin = words.indexOf('--bin'); name = pick > 0 && words[cargo + 1] === 'run' ? words[(bin > 0 ? bin : pick) + 1] || '' : ''; rest = dash > 0 ? words.slice(dash + 1) : [];
        if (words.includes('-p')) { const crate = words[words.indexOf('-p') + 1] || ''; if (/^nexus-[a-z0-9-]+$/.test(crate) && !existsSync(join(known.repo, 'crates', crate))) bad.push(`there is no crate "${crate}"`); }
      } else {
        const at = words.findIndex((w) => /^(?:[^\s"']*\/|\.\\|[^\s"']*\\)?nexus-[a-z0-9-]+(?:\.exe)?$/.test(w));
        // The name has to stand where a command stands, not as an argument of another program (cp, rm, ls, git ...).
        if (at < 0 || (at > 0 && !words.slice(0, at).every((w) => /^(?:sudo|env|time|exec|\$|>|&|[A-Z_][A-Z0-9_]*=.*|\$env:.*)$/.test(w)))) continue;
        name = words[at].replace(/^.*[\\/]/, '').replace(/\.exe$/, ''); rest = words.slice(at + 1);
        if (!rest.length) continue;
      }
      if (!name) continue;
      const options = known.programs.get(name);
      if (!options) { if (/^nexus-/.test(name) && !known.nodePrograms.has(name) && rest.some((w) => w.startsWith('--'))) bad.push(`there is no program "${name}"`); continue; }
      for (const w of rest) { const f = /^\[?--([a-z][a-z0-9-]*)/.exec(w); if (f && !options.has(f[1])) bad.push(`${name} has no option --${f[1]}`); }
    }
    for (const m of line.matchAll(/\b(GET|POST|PUT|PATCH|DELETE) (\/[A-Za-z0-9_{}:/.*-]+)/g)) {
      const path = m[2].replace(/[.*]+$/, '');
      if ([...known.services.values()].some((rs) => rs.some((r) => r.re.test(path))) || known.text.includes(`"${path.split(/[:{]/)[0].replace(/(.)\/$/, '$1')}`)) continue;
      bad.push(`no server answers ${m[1]} ${path}`);
    }
  }
  return bad;
}

/** Generator blocks run with the real generator; live panels must name a real route. */
function blockProblems({ file, body }, known) {
  const bad = [];
  for (const m of body.matchAll(/^```gen (.*)$/gm)) {
    const info = infoOf(m[1]); const name = info._[0];
    if (!GENS.includes(name)) { if (!NO_BOXES.test(file)) bad.push(`this generator is not for a guide: ${m[1]}`); continue; }
    if (name === 'env') { if (!/^NEXUS_/.test(info.prefix || '')) bad.push(`gen env needs prefix=NEXUS_...: ${m[1]}`); continue; }
    try { known.gen(name, info, '', { pageUrl: file.replace('.page', '.html') }); } catch (e) { bad.push(`gen ${m[1]}: ${String(e.message).slice(0, 200)}`); }
  }
  for (const m of body.matchAll(/^```live (.*)\n([\s\S]*?)^```/gm)) {
    const info = infoOf(m[1]); const [method, target, path] = info._; const routes = known.services.get(target);
    if (!routes) { bad.push(`a live panel talks to runtime or proxy: ${m[1]}`); continue; }
    const p = (path || '').split('?')[0]; const hit = routes.find((r) => r.method === method && r.re.test(p));
    if (!hit) bad.push(`live panel: the ${target} has no route ${method} ${p}`);
    else if (hit.management && !info._.includes('token')) bad.push(`live panel: ${method} ${p} needs a management token, add the word token`);
    if (info.id && !known.transcripts.has(info.id)) bad.push(`live panel: no recording with id ${info.id}`);
    if (m[2].trim()) { try { JSON.parse(m[2]); } catch { bad.push(`live panel: the request body of ${p} is not JSON`); } }
  }
  return bad;
}

/**
 * Problems in one page.
 * @param {{file: string, body: string, meta: object}} page file relative to site/content
 * @param {ReturnType<typeof readKnown>} known
 * @returns {string[]}
 */
export function textProblems(page, known) {
  const { body, meta, file } = page;
  if (body.length > MAX_PAGE) return ['the page is larger than 128 KiB'];
  const bad = [...headerProblems(page, known.repo), ...linkProblems(page, known.repo), ...boxProblems(body), ...commandProblems(body, known), ...blockProblems(page, known)];
  const plain = prose(body); const text = `${meta.title}\n${meta.description}\n${meta.status_note || ''}\n${plain}`;
  for (const [re, why] of WORDING) { const m = re.exec(text); if (m) bad.push(`${why}: "${m[0]}"`); }
  if (hidePrivate(body) !== body) bad.push('names a private repository');
  if (!/^# .+/m.test(body)) bad.push('has no heading of level 1');
  if (!NO_BOXES.test(file)) {
    if (!/^:::plain/m.test(body)) bad.push('has no ":::plain" box (the subject in plain words)');
    if (!/^:::honest/m.test(body)) bad.push('has no ":::honest" box (what does not work or was not tried)');
    if (file.startsWith('learn/') && !body.includes('](repo:')) bad.push('links to no source file');
  }
  for (const m of body.matchAll(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g)) {
    // Loopback, "any address", the reserved example ranges, the cloud metadata address that several parts refuse, and
    // group addresses that stand in the source (computers in one local network find each other through them).
    if (/^2(2[4-9]|3\d)\./.test(m[0]) && (known.text.includes(m[0]) || known.text.includes(m[0].split('.').join(', ')))) continue;
    if (!/^(127\.\d+\.\d+\.\d+|0\.0\.0\.0|169\.254\.169\.254|192\.0\.2\.\d+|198\.51\.100\.\d+|203\.0\.113\.\d+)$/.test(m[0])) bad.push(`network address ${m[0]} (use 127.0.0.1 or an example address)`);
  }
  // SECURITY: a value that looks like a real secret must not be published (CWE-798).
  const sec = /\b(?:token|secret|password|bearer|api[_-]?key)\b["']?\s*[:= ]\s*["']?([A-Za-z0-9+/_-]{32,})/i.exec(body);
  if (sec && !/PLACEHOLDER|EXAMPLE|PUT-A|YOUR|NEXUS_/i.test(sec[1])) bad.push('holds a value that looks like a real token or key');
  // A name that ends with an underscore stands for a group ("NEXUS_PAGED_...").
  for (const m of body.matchAll(/\b(NEXUS_[A-Z0-9_]*[A-Z0-9])\b(?!_)/g)) if (!known.env.has(m[1]) && !known.text.includes(m[1])) bad.push(`environment variable is not read anywhere: ${m[1]}`);
  const words = plain.split(/\s+/).filter((w) => /[a-z]/i.test(w)).length; const max = MAX_WORDS[file] || 1800;
  if (words > max) bad.push(`${words} words, at most ${max}: split or shorten the page`);
  return [...new Set(bad)];
}

/**
 * The hand-written pages.
 * @param {string} siteDir site folder
 * @returns {{file: string, meta: object, body: string}[]}
 */
export function handWritten(siteDir) {
  const out = [];
  for (const section of SECTIONS) {
    const dir = join(siteDir, 'content', section);
    if (!existsSync(dir)) continue;
    for (const name of readdirSync(dir).sort()) {
      if (!/^[a-z0-9-]+\.page$/.test(name)) continue;
      const raw = readFileSync(join(dir, name), 'utf8').replace(/\r\n/g, '\n'); const end = raw.startsWith('---\n') ? raw.indexOf('\n---\n', 4) : -1;
      const meta = {};
      for (const line of end > 0 ? raw.slice(4, end).split('\n') : []) { const i = line.indexOf(':'); if (i > 0) meta[line.slice(0, i).trim()] = line.slice(i + 1).trim(); }
      out.push({ file: `${section}/${name}`, meta, body: end > 0 ? raw.slice(end + 5) : raw });
    }
  }
  return out;
}

/**
 * Checks all hand-written pages, or one.
 * @param {{siteDir: string, only?: string}} opts `only` is a page such as "learn/glossary"
 * @returns {{checked: string[], problems: {file: string, msg: string}[]}}
 */
export function checkPages({ siteDir, only = '' }) {
  const all = handWritten(siteDir); const list = all.filter((p) => !only || p.file === `${only}.page`); const problems = [];
  if (only && !list.length) problems.push({ file: only, msg: 'no such page' });
  // Without a page there is nothing to compare, and the repository's sources need not be there (a stand-in site in a test).
  if (!list.length) return { checked: [], problems };
  const known = readKnown(dirname(siteDir));
  for (const p of list) {
    for (const msg of textProblems(p, known)) problems.push({ file: p.file, msg });
    const twin = all.find((o) => o !== p && dirname(o.file) === dirname(p.file) && o.meta.group && o.meta.group === p.meta.group && o.meta.order === p.meta.order);
    if (twin) problems.push({ file: p.file, msg: `order ${p.meta.order} in group "${p.meta.group}" is also used by ${twin.file}` });
  }
  return { checked: list.map((p) => p.file), problems };
}
