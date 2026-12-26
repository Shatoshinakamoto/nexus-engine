#!/usr/bin/env node
/**
 * File: sites2/tools/serve.mjs
 * Purpose: serve the built sites2 prototype from your own computer with the SAME response
 *          headers the host would send (read from sites2/vercel.json), so the content
 *          security policy and the trailing-slash rule behave as they will when deployed.
 *          Modelled on site/tools/serve.mjs.
 *
 * Usage:   node sites2/tools/serve.mjs [--port 8090] [--host 127.0.0.1]
 *            --port  TCP port, 1024..65535, default 8090
 *            --host  127.0.0.1 (default) or localhost. Other values are refused.
 * Exit codes: 0 stopped by Ctrl-C; 1 the port is in use; 2 bad argument.
 *
 * Inputs:  HTTP GET and HEAD requests from programs on this computer.
 * Outputs: files from sites2/ (never tools/, src/ or dot-files), or the 404 page.
 *
 * Trust boundary: the request path is untrusted input.
 *
 * Security controls:
 *   - NIST SC-7: loopback bind only; a non-loopback --host is refused.
 *   - CWE-22: the path is decoded once, normalised and must stay inside sites2/; dot-files
 *     and the tools/ and src/ folders are never served (same list as .vercelignore).
 *   - CWE-20: arguments are checked against an allow-list before binding.
 *   - Read-only: only GET and HEAD are answered (CWE-749).
 *   - Every response carries the security headers of vercel.json (CSP, nosniff, frame
 *     rules), plus Cache-Control: no-store so edits show at once.
 *   - CWE-209: errors are a fixed short text; no stack trace or file path is sent.
 *
 * Dependencies: Node.js standard library only.
 */

import { createServer } from 'node:http';
import { createReadStream, existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const SITE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const argv = process.argv.slice(2);
/** Value of a `--name value` argument, or the default. */
const arg = (name, dflt) => { const i = argv.indexOf(name); return i === -1 ? dflt : argv[i + 1]; };
const port = Number(arg('--port', '8090'));
const host = arg('--host', '127.0.0.1');
// SECURITY: validate the arguments against an allow-list before binding (CWE-20, NIST SC-7).
if (!Number.isInteger(port) || port < 1024 || port > 65535) { console.error('serve.mjs: --port must be 1024..65535'); process.exit(2); }
if (host !== '127.0.0.1' && host !== 'localhost') { console.error('serve.mjs: --host must be 127.0.0.1 or localhost (this server is for your own computer only)'); process.exit(2); }

const TYPES = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8', '.png': 'image/png', '.webp': 'image/webp', '.wav': 'audio/wav',
  '.woff2': 'font/woff2', '.txt': 'text/plain; charset=utf-8',
};

const config = JSON.parse(readFileSync(join(SITE, 'vercel.json'), 'utf8'));
const headerRules = (config.headers || []).map((rule) => ({ re: new RegExp(`^${rule.source}$`), headers: rule.headers }));
/** Folders and files that live next to the site but are not part of it (same list as .vercelignore). */
const PRIVATE = ['tools', 'src', 'README.md'];

/**
 * Response headers for a request path, as the host would send them.
 * @param {string} path URL path
 * @returns {Record<string, string>}
 */
function headersFor(path) {
  const out = {};
  for (const rule of headerRules) if (rule.re.test(path)) for (const h of rule.headers) out[h.key] = h.value;   // later rules win, as on the host
  delete out['Strict-Transport-Security'];        // meaningless over plain HTTP on loopback
  out['Cache-Control'] = 'no-store';
  return out;
}

const server = createServer((req, res) => {
  const send = (status, headers, body) => { res.writeHead(status, headers); res.end(body); };
  // SECURITY: read-only server (CWE-749).
  if (req.method !== 'GET' && req.method !== 'HEAD') { send(405, { Allow: 'GET, HEAD' }, 'method not allowed\n'); return; }
  let path;
  try { path = decodeURIComponent(new URL(req.url, 'http://x').pathname); } catch { send(400, {}, 'bad request\n'); return; }
  /** Send the site's own 404 page, as the host does. */
  const notFound = () => {
    const page = join(SITE, '404.html');
    const body = existsSync(page) ? readFileSync(page) : 'not found\n';
    send(404, { ...headersFor(path), 'Content-Type': existsSync(page) ? TYPES['.html'] : TYPES['.txt'] }, req.method === 'HEAD' ? undefined : body);
  };
  // SECURITY: normalise and confine to the site folder (CWE-22); hide dot-files and build inputs.
  const rel = normalize(path).replace(/^([/\\])+/, '');
  const abs = resolve(SITE, rel);
  const parts = rel.split(/[/\\]/);
  if ((abs !== SITE && !abs.startsWith(SITE + sep)) || parts.some((s) => s.startsWith('.')) || PRIVATE.includes(parts[0])) { notFound(); return; }
  let file = abs;
  if (existsSync(file) && statSync(file).isDirectory()) {
    if (!path.endsWith('/')) { send(308, { Location: `${path}/` }, ''); return; }     // same as "trailingSlash": true
    file = join(file, 'index.html');
  }
  if (!existsSync(file) || !statSync(file).isFile()) { notFound(); return; }
  const size = statSync(file).size;
  const type = TYPES[extname(file).toLowerCase()] || 'application/octet-stream';
  // Sound players ask for byte ranges; answer a simple single range so seeking works as on the host.
  const range = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || '');
  if (range && (range[1] || range[2])) {
    const start = range[1] ? Number(range[1]) : Math.max(0, size - Number(range[2]));
    const end = range[1] && range[2] ? Math.min(Number(range[2]), size - 1) : size - 1;
    if (start > end || start >= size) { send(416, { ...headersFor(path), 'Content-Range': `bytes */${size}` }, ''); return; }
    res.writeHead(206, { ...headersFor(path), 'Content-Type': type, 'Content-Length': end - start + 1, 'Content-Range': `bytes ${start}-${end}/${size}`, 'Accept-Ranges': 'bytes' });
    if (req.method === 'HEAD') { res.end(); return; }
    createReadStream(file, { start, end }).pipe(res);
    return;
  }
  res.writeHead(200, { ...headersFor(path), 'Content-Type': type, 'Content-Length': size, 'Accept-Ranges': 'bytes' });
  if (req.method === 'HEAD') { res.end(); return; }
  createReadStream(file).pipe(res);
});
server.on('error', (err) => { console.error(`serve.mjs: ${err.code === 'EADDRINUSE' ? `port ${port} is in use` : 'could not start'}`); process.exit(1); });
server.listen(port, host, () => console.log(`NEXUS sites2 prototype at http://${host === '127.0.0.1' ? 'localhost' : host}:${port}/  (headers from vercel.json; Ctrl-C to stop)`));
