/**
 * File: site/tools/lib/api.mjs
 * Purpose: Build the HTTP API reference of the documentation site straight from
 *          the Rust source, so the reference cannot drift from the code:
 *            - every `.route("/path", get(handler))` of the runtime and the proxy,
 *            - the handler's `///` documentation comment,
 *            - the request type named in the handler signature (`Json<T>`,
 *              `Query<T>`) with every field, its Rust type and its doc comment,
 *            - whether the runtime treats the route as a management route,
 *            - the declared body limit and modality from `api_surface.rs`.
 *
 * Inputs:  Rust source files under `crates/` (read only) and the optional
 *          one-line descriptions in `site/content/api-descriptions.json`, used
 *          only where a handler has no doc comment.
 * Outputs: a plain data structure consumed by `build.mjs`; nothing is written.
 *
 * Trust boundary: the input is this repository's own source. It is parsed as
 *          text; no Rust is compiled or executed here.
 *
 * Security controls:
 *   - CWE-1333 (ReDoS): the scanners walk the text with indexOf and a bracket
 *     counter; regular expressions are applied to short, already-cut slices.
 *   - CWE-22: only fixed paths below the repository root are read.
 *   - The management flag is derived from the same prefix tables the server
 *     enforces, so the site never tells a reader that a protected route is open.
 *
 * Dependencies: Node standard library only.
 */

import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

/** Read every `.rs` file below `dir` into a Map(path relative to repo -> text). */
function readRustTree(repo, dir, into) {
  const abs = join(repo, dir);
  if (!existsSync(abs)) return;
  for (const name of readdirSync(abs)) {
    const p = join(abs, name);
    const st = statSync(p);
    if (st.isDirectory()) readRustTree(repo, join(dir, name), into);
    else if (name.endsWith('.rs')) {
      // SECURITY/portability: normalise POSIX relative keys and LF newlines across OSes (CWE-22).
      const relPath = relative(repo, p).split(sep).join('/');
      into.set(relPath, readFileSync(p, 'utf8').replace(/\r\n/g, '\n'));
    }
  }
}

/** Index of the bracket that closes the one opened just before `start`. Skips string literals. */
export function closeOf(text, start, open, close) {
  let depth = 1; let i = start;
  while (i < text.length && depth > 0) {
    const c = text[i];
    if (c === '"') {                                  // skip a string literal
      i += 1;
      while (i < text.length && text[i] !== '"') i += text[i] === '\\' ? 2 : 1;
    } else if (c === open) depth += 1;
    else if (c === close) depth -= 1;
    i += 1;
  }
  return i - 1;
}

/** 1-based line number of a character offset. */
export function lineOf(text, offset) {
  let n = 1;
  for (let i = text.indexOf('\n'); i !== -1 && i < offset; i = text.indexOf('\n', i + 1)) n += 1;
  return n;
}

/**
 * Every route registered in one server file.
 * @returns {Array<{method:string,path:string,handler:string,line:number,comment:string}>}
 */
function parseRoutes(text) {
  // Stop at the unit tests: test routers register throw-away routes.
  const cut = text.search(/\n#\[cfg\(test\)\]\s*\n\s*mod /);
  const body = cut === -1 ? text : text.slice(0, cut);
  const out = [];
  let i = 0;
  for (;;) {
    i = body.indexOf('.route(', i);
    if (i === -1) break;
    const end = closeOf(body, i + 7, '(', ')');
    const arg = body.slice(i + 7, end);
    const m = /^\s*"([^"]+)"\s*,([\s\S]*)$/.exec(arg);
    if (m) {
      const path = m[1]; const rest = m[2];
      // A `//` comment block directly above the route explains it in the router.
      const before = body.slice(Math.max(0, i - 600), i);
      const cm = /((?:[ \t]*\/\/[^\n]*\n)+)[ \t]*$/.exec(before);
      const comment = cm ? cm[1].split('\n').map((l) => l.trim().replace(/^\/\/\s?/, '')).join(' ').trim() : '';
      const re = /\b(get|post|put|delete|patch)\(\s*(?:\|[^|]*\|\s*\{?\s*)?([A-Za-z0-9_:]+)/g;
      let h;
      while ((h = re.exec(rest)) !== null) {
        out.push({ method: h[1].toUpperCase(), path, handler: h[2], line: lineOf(body, i), comment });
      }
    }
    i = end;
  }
  return out;
}

/** The string literals of a `const NAME: &[&str] = &[ ... ];` table. */
function stringTable(text, name) {
  const at = text.indexOf(`const ${name}:`);
  if (at === -1) return [];
  const open = text.indexOf('&[', text.indexOf('=', at));
  const end = closeOf(text, open + 2, '[', ']');
  const out = [];
  const re = /^\s*"([^"]+)"/gm;
  let m;
  const slice = text.slice(open + 2, end);
  while ((m = re.exec(slice)) !== null) out.push(m[1]);
  return out;
}

/** Locate `fn name(` in the sources; returns the doc comment and the parameter list. */
function findFn(sources, handler, preferDirs) {
  const name = handler.split('::').pop();
  const needle = `fn ${name}`;
  const re = new RegExp(`((?:[ \\t]*///[^\\n]*\\n)*)((?:[ \\t]*#\\[[^\\n]*\\]\\n)*)[ \\t]*(?:pub(?:\\([a-z]+\\))? )?(?:async )?fn ${name}\\s*(?:<[^>]*>)?\\(`, 'g');
  let best = null;
  for (const [file, text] of sources) {
    if (!preferDirs.some((d) => file.startsWith(d))) continue;
    if (!text.includes(needle)) continue;
    re.lastIndex = 0;
    const m = re.exec(text);
    if (!m) continue;
    const open = m.index + m[0].length;
    const end = closeOf(text, open, '(', ')');
    const doc = m[1].split('\n').map((l) => l.trim().replace(/^\/\/\/\s?/, '')).join('\n').trim();
    const found = { file, line: lineOf(text, open), doc, params: text.slice(open, end) };
    // Prefer the definition whose module matches the path written in the router.
    if (!best || (handler.includes('::') && file.includes(handler.split('::').slice(-2, -1)[0]))) best = found;
  }
  return best;
}

/** Extractor types in a handler signature: [{kind:'Json'|'Query'|'Path', type}] */
function extractors(params) {
  const out = [];
  const re = /\b(Json|Query|Path)\s*<\s*/g;
  let m;
  while ((m = re.exec(params)) !== null) {
    const start = m.index + m[0].length;
    const end = closeOf(params, start, '<', '>');
    out.push({ kind: m[1], type: params.slice(start, end).replace(/\s+/g, ' ').trim() });
  }
  return out;
}

/**
 * Fields of `struct Name { ... }`.
 * @returns {{file:string,line:number,doc:string,fields:Array<{name:string,type:string,doc:string,optional:boolean}>}|null}
 */
export function findStruct(sources, typeName, preferDirs = []) {
  const name = typeName.split('::').pop().replace(/<.*$/, '');
  if (!/^[A-Z][A-Za-z0-9_]*$/.test(name)) return null;
  const needle = `struct ${name}`;
  const re = new RegExp(`((?:[ \\t]*///[^\\n]*\\n)*)((?:[ \\t]*#\\[[^\\n]*\\]\\n)*)[ \\t]*(?:pub(?:\\([a-z]+\\))? )?struct ${name}\\s*\\{`);
  const order = [...sources].sort((a, b) => Number(preferDirs.some((d) => b[0].startsWith(d))) - Number(preferDirs.some((d) => a[0].startsWith(d))));
  for (const [file, text] of order) {
    if (!text.includes(needle)) continue;
    const m = re.exec(text);
    if (!m) continue;
    const open = m.index + m[0].length;
    const end = closeOf(text, open, '{', '}');
    const fields = [];
    let doc = []; let attrs = [];
    for (const raw of text.slice(open, end).split('\n')) {
      const l = raw.trim();
      if (l.startsWith('///')) { doc.push(l.replace(/^\/\/\/\s?/, '')); continue; }
      if (l.startsWith('#[')) { attrs.push(l); continue; }
      if (l.startsWith('//') || !l) continue;
      const f = /^(?:pub(?:\([a-z]+\))? )?(r#)?([a-z_][a-z0-9_]*)\s*:\s*(.+?),?$/.exec(l);
      if (f) {
        const attr = attrs.join(' ');
        const rename = /rename\s*=\s*"([^"]+)"/.exec(attr);
        const alias = /alias\s*=\s*"([^"]+)"/.exec(attr);
        const type = f[3].replace(/\s+/g, ' ');
        fields.push({
          name: rename ? rename[1] : f[2],
          alias: alias ? alias[1] : '',
          type,
          doc: doc.join(' ').trim(),
          // Optional when the type is Option<..> or serde supplies a default.
          optional: /^Option</.test(type) || /\bdefault\b/.test(attr),
          skipped: /\bskip\b(?!_serializing_if)/.test(attr) || /skip_deserializing/.test(attr),
        });
      }
      doc = []; attrs = [];
    }
    const structAttr = m[2];
    const renameAll = /rename_all\s*=\s*"([^"]+)"/.exec(structAttr);
    const visible = fields.filter((f) => !f.skipped);
    if (renameAll) for (const f of visible) f.name = recase(f.name, renameAll[1]);
    return {
      name, file, line: lineOf(text, open),
      doc: m[1].split('\n').map((l) => l.trim().replace(/^\/\/\/\s?/, '')).join(' ').trim(),
      // `deny_unknown_fields` means the server refuses a body with a field it does not know.
      strict: /deny_unknown_fields/.test(structAttr),
      fields: visible,
    };
  }
  return null;
}

/** Apply a serde `rename_all` rule to a snake_case Rust identifier or a PascalCase variant. */
function recase(name, rule) {
  const words = name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split('_').filter(Boolean);
  switch (rule) {
    case 'camelCase': return words.map((w, i) => (i ? w[0].toUpperCase() + w.slice(1) : w)).join('');
    case 'PascalCase': return words.map((w) => w[0].toUpperCase() + w.slice(1)).join('');
    case 'kebab-case': return words.join('-');
    case 'SCREAMING_SNAKE_CASE': return words.join('_').toUpperCase();
    case 'lowercase': return words.join('');
    case 'UPPERCASE': return words.join('').toUpperCase();
    default: return words.join('_');                 // snake_case
  }
}

/**
 * Variants of `enum Name { ... }` as they appear in JSON (serde renames applied).
 * Only enums whose variants carry no data are listed as "allowed values".
 * @returns {{name:string,file:string,line:number,doc:string,values:Array<{name:string,doc:string}>}|null}
 */
export function findEnum(sources, typeName, preferDirs = []) {
  const name = typeName.split('::').pop().replace(/<.*$/, '');
  if (!/^[A-Z][A-Za-z0-9_]*$/.test(name)) return null;
  const needle = `enum ${name}`;
  const re = new RegExp(`((?:[ \\t]*///[^\\n]*\\n)*)((?:[ \\t]*#\\[[^\\n]*\\]\\n)*)[ \\t]*(?:pub(?:\\([a-z]+\\))? )?enum ${name}\\s*\\{`);
  const order = [...sources].sort((a, b) => Number(preferDirs.some((d) => b[0].startsWith(d))) - Number(preferDirs.some((d) => a[0].startsWith(d))));
  for (const [file, text] of order) {
    if (!text.includes(needle)) continue;
    const m = re.exec(text);
    if (!m) continue;
    const open = m.index + m[0].length;
    const end = closeOf(text, open, '{', '}');
    const renameAll = /rename_all\s*=\s*"([^"]+)"/.exec(m[2]);
    const values = []; let doc = []; let attrs = []; let plain = true;
    for (const raw of text.slice(open, end).split('\n')) {
      const l = raw.trim();
      if (l.startsWith('///')) { doc.push(l.replace(/^\/\/\/\s?/, '')); continue; }
      if (l.startsWith('#[')) { attrs.push(l); continue; }
      if (l.startsWith('//') || !l) continue;
      const v = /^([A-Z][A-Za-z0-9_]*)\s*(,|$|\(|\{|=)/.exec(l);
      if (v) {
        if (v[2] === '(' || v[2] === '{') plain = false;
        const rename = /rename\s*=\s*"([^"]+)"/.exec(attrs.join(' '));
        values.push({ name: rename ? rename[1] : (renameAll ? recase(v[1], renameAll[1]) : v[1]), doc: doc.join(' ').trim() });
      }
      doc = []; attrs = [];
    }
    if (!plain || !values.length) return null;
    return { name, file, line: lineOf(text, open), doc: m[1].split('\n').map((l) => l.trim().replace(/^\/\/\/\s?/, '')).join(' ').trim(), values };
  }
  return null;
}

/** Type names (PascalCase identifiers) mentioned inside a Rust type, minus the std containers. */
function namedTypes(type) {
  const STD = new Set(['Option', 'Vec', 'String', 'HashMap', 'BTreeMap', 'HashSet', 'BTreeSet', 'Value', 'Box', 'Arc', 'PathBuf', 'Map', 'Number', 'Duration']);
  const out = [];
  const re = /\b([A-Z][A-Za-z0-9_]*)\b/g;
  let m;
  while ((m = re.exec(type)) !== null) if (!STD.has(m[1]) && !out.includes(m[1])) out.push(m[1]);
  return out;
}

/**
 * Structs and enums reachable from a request type, to a small depth, so the
 * reference can show nested objects and the allowed values of option fields.
 */
export function relatedTypes(sources, root, preferDirs = []) {
  const seen = new Set(root ? [root.name] : []);
  const out = [];
  let frontier = root ? root.fields.flatMap((f) => namedTypes(f.type)) : [];
  for (let depth = 0; depth < 3 && frontier.length; depth += 1) {
    const next = [];
    for (const t of frontier) {
      if (seen.has(t)) continue;
      seen.add(t);
      const st = findStruct(sources, t, preferDirs);
      if (st) { out.push({ kind: 'struct', ...st }); next.push(...st.fields.flatMap((f) => namedTypes(f.type))); continue; }
      const en = findEnum(sources, t, preferDirs);
      if (en) out.push({ kind: 'enum', ...en });
    }
    frontier = next;
  }
  return out.slice(0, 12);
}

/** Route policy rows of `api_surface.rs` keyed by "METHOD path". */
function parsePolicies(text) {
  const out = new Map();
  if (!text) return out;
  const re = /RoutePolicy\s*\{([^}]*)\}/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const body = m[1];
    const get = (k) => { const x = new RegExp(`${k}\\s*:\\s*([^,\\n]+)`).exec(body); return x ? x[1].trim() : ''; };
    const method = get('method').replace(/"/g, '');
    const path = get('path').replace(/"/g, '');
    if (!method || !path) continue;
    const limit = get('body_limit_bytes');
    out.set(`${method} ${path}`, {
      placement: get('placement').replace('RoutePlacement::', ''),
      modality: get('modality').replace('RouteModality::', ''),
      limit: limit.includes('LIMIT_MEDIA') ? '64 MiB' : limit.includes('LIMIT_TEXT') ? '4 MiB' : limit.includes('LIMIT_CONTROL') ? '1 MiB' : limit.startsWith('None') ? 'no body' : limit,
      streamed: get('streamed_upload') === 'true',
      output: get('output').replace('RouteOutput::', ''),
    });
  }
  return out;
}

/** Friendly titles for route families (first path segments). Unlisted families get a title made from their name. */
const FAMILY_TITLES = {
  '/v1': 'OpenAI-compatible',
  '/api': 'Ollama-compatible',
  '/health': 'Health',
  '/sdapi': 'Stable Diffusion WebUI-compatible',
  '/nexus/models': 'Model files: list, inspect, convert, fit',
  '/nexus/generation': 'Generation options schema',
  '/nexus/hardware': 'Hardware profile',
  '/nexus/p2p': 'P2P-AI profile',
  '/nexus/state': 'Session state',
  '/nexus/memories': 'Memories',
  '/nexus/failures': 'Failure memory',
  '/nexus/graph': 'Code graph',
  '/nexus/packer': 'Context packer',
  '/nexus/config': 'Proxy configuration',
  '/nexus/offline': 'Offline mode',
  '/nexus/events': 'Event stream',
  '/nexus/metrics': 'Token metrics',
  '/nexus/sessions': 'Session file roots',
  '/nexus/airlock': 'Airlock (large tool output)',
  '/nexus/artifacts': 'Artifacts',
  '/nexus/tools': 'Tool routing and execution',
  '/nexus/workflows': 'Workflows',
  '/nexus/shutdown': 'Shutdown',
  '/v1/nexus/sessions': 'Mid-prompt injection',
  '/v1/nexus/adapters': 'Adapters (LoRA and chat adapters)',
  '/v1/nexus/backends': 'Backends',
  '/v1/nexus/documents': 'Documents and retrieval',
  '/v1/nexus/audio': 'Audio',
  '/v1/nexus/voice': 'Voice cascade',
  '/v1/nexus/vision': 'Vision',
  '/v1/nexus/speech': 'Speech',
  '/v1/nexus/av': 'Audio-video',
  '/v1/nexus/media': 'Media safeguards, consent and files',
  '/v1/nexus/production': 'Model production',
  '/v1/nexus/tools': 'Tool review',
  '/v1/nexus/memory': 'Memory planner',
  '/v1/nexus/router': 'Capability router',
  '/v1/nexus/graphs': 'Graphs',
  '/v1/nexus/datasets': 'Datasets',
  '/v1/nexus/jobs': 'Jobs',
  '/v1/nexus/image': 'Image generation',
  '/v1/nexus/video': 'Video generation',
  '/v1/nexus/realtime': 'Realtime channel',
  '/v1/nexus/updates': 'Model updates (.nxu)',
  '/v1/nexus/grow': 'Model growth scan',
  '/v1/nexus/growth': 'Growth limits and unlearning',
  '/v1/nexus/composites': 'Composite models',
  '/v1/nexus/supervisor': 'Supervisor (helper processes)',
  '/v1/nexus/p2p': 'P2P flows',
  '/v1/nexus/slices': 'Slice configuration',
  '/v1/nexus/sweep': 'Sweep modes: run',
  '/v1/nexus/sweeps': 'Sweep sessions and certificates',
  '/v1/nexus/retrieval': 'Retrieval settings',
  '/v1/nexus/direct-load': 'Direct model loading',
  '/v1/nexus/state': 'State commits (fork, revert, diff, merge)',
  '/v1/nexus/training': 'Passive training',
  '/v1/nexus/swarm': 'Peer swarm',
  '/v1/nexus/distributed': 'Distributed inference',
  '/v1/nexus/neuro': 'Neuro-Synaptic gates',
  '/v1/nexus/safeguards': 'Safeguards',
  '/v1/nexus/capabilities': 'Capabilities',
  '/v1/nexus/runtime': 'Runtime configuration',
  '/v1/nexus/quorums': 'Quorums',
  '/v1/nexus/governor': 'Governor',
  '/v1/nexus/format': 'Format verification',
  '/v1/nexus/conversions': 'Conversion lineage',
  '/v1/nexus/api': 'API surface',
};

/** Family key of a path: the prefix routes are grouped by. */
function familyOf(path) {
  const seg = path.split('/').filter(Boolean);
  if (seg[0] === 'v1' && seg[1] === 'nexus') return `/v1/nexus/${seg[2] || ''}`;
  if (seg[0] === 'v1') return '/v1';
  if (seg[0] === 'api') return '/api';
  if (seg[0] === 'nexus') return `/nexus/${seg[1] || ''}`;
  return `/${seg[0] || ''}`;
}

/** Title for a family key. */
function familyTitle(key) {
  if (FAMILY_TITLES[key]) return FAMILY_TITLES[key];
  const last = key.split('/').pop() || key;
  return last.charAt(0).toUpperCase() + last.slice(1).replace(/-/g, ' ');
}

/** Every Rust source file of the workspace crates: Map(repo-relative path -> text). */
export function loadSources(repo) {
  const sources = new Map();
  for (const crate of readdirSync(join(repo, 'crates'))) readRustTree(repo, join('crates', crate, 'src'), sources);
  return sources;
}

/**
 * A `const` or `static` item: its type, its value as written, and its doc comment.
 * Used to print limits (for example `MAX_INJECT_TOKENS`) from the code instead of copying numbers by hand.
 * @param {Map<string,string>} sources
 * @param {string} name   the constant's identifier
 * @param {string} [file] restrict the search to one file (repo-relative), when the name is not unique
 * @returns {{name:string,type:string,value:string,doc:string,file:string,line:number}|null}
 */
export function findConst(sources, name, file) {
  if (!/^[A-Z][A-Z0-9_]*$/.test(name)) return null;
  const re = new RegExp(`((?:[ \\t]*///[^\\n]*\\n)*)[ \\t]*(?:pub(?:\\([a-z]+\\))? )?(?:const|static) ${name}\\s*:\\s*([^=;]+?)\\s*=\\s*([^;]+);`);
  for (const [f, text] of sources) {
    if (file && f !== file) continue;
    const m = re.exec(text);
    if (!m) continue;
    return {
      name, type: m[2].replace(/\s+/g, ' ').trim(), value: m[3].replace(/\s+/g, ' ').trim(),
      doc: m[1].split('\n').map((l) => l.trim().replace(/^\/\/\/\s?/, '')).join(' ').trim(),
      file: f, line: lineOf(text, m.index + m[1].length),
    };
  }
  return null;
}

/**
 * Build the API description.
 * @param {string} repo  absolute repository root
 * @param {object} fallback  { proxy: {"GET /x": "text"}, runtime: {...} } one-line descriptions
 * @returns {{services: Array<object>, counts: object}}
 */
export function extractApi(repo, fallback, preloaded) {
  const sources = preloaded || loadSources(repo);

  const runtimeServer = sources.get('crates/nexus-runtime/src/server.rs') || '';
  const mgmtPost = stringTable(runtimeServer, 'MANAGEMENT_PREFIXES');
  const mgmtGetPrefix = stringTable(runtimeServer, 'MANAGEMENT_READ_PREFIXES');
  const mgmtGetExact = stringTable(runtimeServer, 'MANAGEMENT_READ_EXACT');
  // SECURITY: fail the build rather than publish "no token needed" for every route (CWE-306 documentation drift).
  if (!mgmtPost.length || !mgmtGetExact.length) throw new Error('api.mjs: management route tables not found in runtime server.rs');
  const isManagement = (method, path) => {
    const concrete = path.replace(/:[a-z_]+/g, 'x').replace(/\*[a-z_]+/g, 'x');
    if (method === 'POST') return mgmtPost.some((p) => concrete.startsWith(p));
    if (method === 'GET') return mgmtGetPrefix.some((p) => concrete.startsWith(p)) || mgmtGetExact.includes(concrete);
    return false;
  };
  const policies = parsePolicies(sources.get('crates/nexus-runtime/src/api_surface.rs'));

  const defs = [
    { id: 'runtime', title: 'Runtime', port: 11436, file: 'crates/nexus-runtime/src/server.rs',
      dirs: ['crates/nexus-runtime/', 'crates/nexus-p2p-profile/'],
      blurb: 'The native model runtime. It loads model files, runs them, and serves the OpenAI-compatible, Ollama-compatible and NEXUS routes.' },
    { id: 'proxy', title: 'Proxy', port: 11435, file: 'crates/nexus-proxy/src/server.rs',
      dirs: ['crates/nexus-proxy/', 'crates/nexus-p2p-profile/'],
      blurb: 'The agent middleware. It sits between a coding agent and a model server, packs the context, routes tools and records token savings.' },
  ];
  const services = [];
  for (const def of defs) {
    const text = sources.get(def.file);
    if (!text) throw new Error(`api.mjs: ${def.file} not found`);
    const routes = parseRoutes(text).map((r) => {
      const fn = findFn(sources, r.handler, def.dirs);
      const ex = fn ? extractors(fn.params) : [];
      const pick = (kind) => {
        const e = ex.find((x) => x.kind === kind);
        if (!e) return null;
        const st = findStruct(sources, e.type, def.dirs);
        return { type: e.type, struct: st, related: relatedTypes(sources, st, def.dirs) };
      };
      const key = `${r.method} ${r.path}`;
      const doc = (fn && fn.doc) || '';
      return {
        ...r,
        key,
        family: familyOf(r.path),
        doc,
        fallback: (fallback && fallback[def.id] && fallback[def.id][key]) || '',
        file: fn ? fn.file : def.file,
        fnLine: fn ? fn.line : r.line,
        body: pick('Json'),
        query: pick('Query'),
        management: def.id === 'runtime' ? isManagement(r.method, r.path) : false,
        policy: policies.get(key) || null,
      };
    });
    if (routes.length < 20) throw new Error(`api.mjs: only ${routes.length} routes parsed from ${def.file}`);
    const families = [];
    for (const r of routes) {
      let f = families.find((x) => x.key === r.family);
      if (!f) { f = { key: r.family, title: familyTitle(r.family), routes: [] }; families.push(f); }
      f.routes.push(r);
    }
    services.push({ ...def, routes, families });
  }
  return {
    services,
    management: { post: mgmtPost, getPrefix: mgmtGetPrefix, getExact: mgmtGetExact },
    counts: Object.fromEntries(services.map((s) => [s.id, s.routes.length])),
  };
}
