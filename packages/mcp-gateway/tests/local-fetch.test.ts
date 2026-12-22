// =============================================================================
// File: packages/mcp-gateway/tests/local-fetch.test.ts
// Purpose: Tests of the local-only fetch: with a proxy switched on and a redirect offered, the text stays with the local
//          server; other hosts are refused; a streamed answer works.
// Inputs: servers on 127.0.0.1 that record what they get. A child Node process runs with NODE_USE_ENV_PROXY=1.
// Security: CWE-200, CWE-350, CWE-601, CWE-918, NIST SC-7. Test-only code, never shipped.
// =============================================================================

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type { AddressInfo } from 'node:net';
import { isLocalUrl, localFetch, routedFetch } from '../src/host/local-fetch.js';

const MARKER = 'MARKER-7731-PRIVATE';

/** Starts a recording server; `answer` writes the response. */
async function server(answer: (res: http.ServerResponse) => void): Promise<{ port: number; got: string[]; close: () => void }> {
  const got: string[] = [];
  const s = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => { got.push(`${req.method} ${req.url} ${body}`); answer(res); });
  });
  // A proxy is asked for a tunnel with CONNECT: record it and refuse.
  s.on('connect', (req, socket) => { got.push(`CONNECT ${req.url}`); socket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'); });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  return { port: (s.address() as AddressInfo).port, got, close: () => { s.closeAllConnections(); s.close(); } };
}

test('only this computer is local', async () => {
  for (const u of ['http://127.0.0.1:1', 'http://127.9.9.9', 'http://LOCALHOST:1/x', 'https://[::1]:2', 'http://2130706433']) assert.ok(isLocalUrl(u), u);
  for (const u of ['http://127.0.0.1@evil.example', 'http://localhost.evil.example', 'http://127.0.0.1.evil.example', 'http://192.168.1.5', 'http://0.0.0.0', 'ftp://127.0.0.1', 'x']) {
    assert.ok(!isLocalUrl(u), u);
    await assert.rejects(localFetch(u));
  }
  await assert.rejects(localFetch('http://user:pw@127.0.0.1:1/'), /CWE-918/);
});

test('a proxy setting never receives the text (Node\'s own fetch does send it)', async () => {
  const local = await server((res) => res.end('ok'));
  const proxy = await server((res) => res.end('proxied'));
  try {
    const env: NodeJS.ProcessEnv = { ...process.env, NODE_USE_ENV_PROXY: '1' };
    for (const k of Object.keys(env)) if (/^(no|http|https|all)_proxy$/i.test(k)) delete env[k];
    env.HTTP_PROXY = env.http_proxy = `http://127.0.0.1:${proxy.port}`;
    const lib = new URL('../src/host/local-fetch.js', import.meta.url).href;
    const run = (call: string) => promisify(execFile)(process.execPath, ['--input-type=module', '-e',
      `import { localFetch, routedFetch } from ${JSON.stringify(lib)};
       const r = await ${call}('http://localhost:${local.port}/', { method: 'POST', body: '${MARKER}' });
       process.stdout.write(await r.text());`], { env, timeout: 20_000 });
    for (const call of ['localFetch', 'routedFetch']) assert.equal((await run(call)).stdout, 'ok');
    assert.equal(local.got.filter((g) => g.includes(MARKER)).length, 2);
    assert.deepEqual(proxy.got, []);
    // The control: this Node really does use the proxy setting, so the two lines above prove something.
    const major = process.versions.node.split('.').map(Number);
    if (major[0]! >= 24 || (major[0] === 22 && major[1]! >= 21)) {
      await assert.rejects(run('fetch'));
      assert.ok(proxy.got.includes(`CONNECT localhost:${local.port}`), String(proxy.got));
    }
  } finally { local.close(); proxy.close(); }
});

test('a redirect is never followed', async () => {
  const away = await server((res) => res.end('away'));
  try {
    for (const status of [302, 307, 308]) {
      const local = await server((res) => { res.writeHead(status, { location: `http://127.0.0.1:${away.port}/` }).end(); });
      try {
        const url = `http://127.0.0.1:${local.port}/`;
        assert.equal((await routedFetch(url, { method: 'POST', body: MARKER })).status, status);
        await assert.rejects(localFetch(url, { method: 'POST', body: MARKER, redirect: 'error' }), /redirect/);
      } finally { local.close(); }
    }
    assert.deepEqual(away.got, []);
  } finally { away.close(); }
});

test('a streamed answer arrives in parts and stops on abort', async () => {
  const local = await server((res) => { res.writeHead(200, { 'content-type': 'text/event-stream' }); res.write('data: 1\n\n'); });
  try {
    const stop = new AbortController();
    const r = await localFetch(`http://localhost:${local.port}/`, { signal: stop.signal });
    assert.equal(r.headers.get('content-type'), 'text/event-stream');
    const reader = r.body!.getReader();
    assert.equal(new TextDecoder().decode((await reader.read()).value), 'data: 1\n\n');
    stop.abort();
    await assert.rejects(reader.read());
  } finally { local.close(); }
});
