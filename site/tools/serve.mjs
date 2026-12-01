#!/usr/bin/env node
/**
 * File: site/tools/serve.mjs
 * Purpose: Serve the built site from your own computer with the SAME response
 *          headers production uses (read from site/vercel.json), so that what
 *          works here works on Vercel: the content security policy, the frame
 *          rules and the trailing-slash redirect behave identically.
 *          It is also the easiest way to use the live API panels: the engine
 *          only answers web pages served from localhost.
 *
 * Usage:   node serve.mjs [--port 8080] [--host 127.0.0.1]
 *            --port  TCP port, 1024..65535, default 8080
 *            --host  127.0.0.1 (default) or localhost. Other values are refused.
 * Exit codes: 0 stopped by Ctrl-C; 2 bad argument; 1 the port is in use.
 *
 * Trust boundary: requests come from programs on this computer only.
 *
 * Security controls:
 *   - Loopback bind only; a non-loopback --host is refused (NIST SC-7).
 *   - CWE-22: the request path is decoded once, normalised and must stay inside
 *     the site folder; dot-files and the tools/ and content/ folders are never served.
 *   - Read-only: only GET and HEAD are answered.
 *   - Every response carries the security headers of vercel.json (CSP, nosniff,
 *     frame rules), plus Cache-Control: no-store so edits show at once.
 *
 * Dependencies: Node standard library only.
 */

import { createServer } from 'node:http';
import { existsSync, readFileSync, statSync, createReadStream } from 'node:fs';
import { dirname, extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const argv = process.argv.slice(2);
const arg = (name, dflt) => { const i = argv.indexOf(name); return i === -1 ? dflt : argv[i + 1]; };
const port = Number(arg('--port', '8080'));
const host = arg('--host', '127.0.0.1');
// SECURITY: validate the arguments against an allow-list before binding (CWE-20).
if (!Number.isInteger(port) || port < 1024 || port > 65535) { console.error('serve.mjs: --port must be 1024..65535'); process.exit(2); }
if (host !== '127.0.0.1' && host !== 'localhost') { console.error('serve.mjs: --host must be 127.0.0.1 or localhost (this server is for your own computer only)'); process.exit(2); }

const TYPES = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.ico': 'image/x-icon', '.xml': 'application/xml; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8', '.wasm': 'application/wasm', '.woff2': 'font/woff2', '.zip': 'application/zip' };

const config = JSON.parse(readFileSync(join(SITE, 'vercel.json'), 'utf8'));
const headerRules = (config.headers || []).map((r) => ({ re: new RegExp(`^${r.source}$`), headers: r.headers }));
const redirects = (config.redirects || []).map((r) => ({ re: new RegExp(`^${r.source}$`), to: r.destination }));
/** Folders that exist next to the site but are not part of it (same list as .vercelignore). */
const PRIVATE = ['tools', 'content'];

function headersFor(path) {
  const out = {};
  for (const rule of headerRules) if (rule.re.test(path)) for (const h of rule.headers) out[h.key] = h.value;   // later rules win, as on Vercel
  delete out['Strict-Transport-Security'];        // meaningless over plain HTTP on loopback
  out['Cache-Control'] = 'no-store';
  return out;
}

const server = createServer((req, res) => {
  const send = (status, headers, body) => { res.writeHead(status, headers); res.end(body); };
  if (req.method !== 'GET' && req.method !== 'HEAD') { send(405, { Allow: 'GET, HEAD' }, 'method not allowed\n'); return; }
  let path;
  try { path = decodeURIComponent(new URL(req.url, 'http://x').pathname); } catch { send(400, {}, 'bad request\n'); return; }
  for (const r of redirects) {
    const m = r.re.exec(path);
    if (m) { send(307, { Location: r.to.replace(/\$(\d)/g, (_x, n) => m[Number(n)] || '') }, ''); return; }
  }
  // SECURITY: normalise and confine to the site folder (CWE-22); hide dot-files and build inputs.
  const rel = normalize(path).replace(/^([/\\])+/, '');
  const abs = resolve(SITE, rel);
  const first = rel.split(/[/\\]/)[0];
  if ((abs !== SITE && !abs.startsWith(SITE + sep)) || rel.split(/[/\\]/).some((s) => s.startsWith('.')) || PRIVATE.includes(first)) { send(404, headersFor(path), 'not found\n'); return; }
  let file = abs;
  if (existsSync(file) && statSync(file).isDirectory()) {
    if (!path.endsWith('/')) { send(308, { Location: `${path}/` }, ''); return; }     // same as "trailingSlash": true
    file = join(file, 'index.html');
  }
  if (!existsSync(file) || !statSync(file).isFile()) { send(404, { ...headersFor(path), 'Content-Type': 'text/plain; charset=utf-8' }, 'not found\n'); return; }
  const headers = { ...headersFor(path), 'Content-Type': TYPES[extname(file).toLowerCase()] || 'application/octet-stream', 'Content-Length': statSync(file).size };
  res.writeHead(200, headers);
  if (req.method === 'HEAD') { res.end(); return; }
  createReadStream(file).pipe(res);
});
server.on('error', (err) => { console.error(`serve.mjs: ${err.code === 'EADDRINUSE' ? `port ${port} is in use` : err.message}`); process.exit(1); });
server.listen(port, host, () => console.log(`NEXUS site at http://${host === '127.0.0.1' ? 'localhost' : host}:${port}/  (headers from vercel.json; Ctrl-C to stop)`));
