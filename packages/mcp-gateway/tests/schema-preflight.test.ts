// @security NIST SP 800-53 SI-10, OWASP ASVS L2 V5.1, CWE-20 / CWE-400.
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import { McpHostPool } from '../src/host/mcp-host-pool.js';
import { createGatewayHttpHandler } from '../src/host/gateway-http.js';

const fixture = resolve(dirname(fileURLToPath(import.meta.url)), 'fixtures/mock-mcp-bridge-stdio.mjs');
const token = '0123456789abcdef0123456789abcdef';
const policies = { 'fixture:echo_read': 'readonly', 'fixture:write_large': 'write' } as const;

async function setup(initial: Record<string, unknown> = {}) {
  const dir = await mkdtemp(resolve(tmpdir(), 'nexus-schema-preflight-'));
  const control = resolve(dir, 'control.json');
  const marker = resolve(dir, 'writes.txt');
  const listMarker = resolve(dir, 'lists.txt');
  await writeFile(control, JSON.stringify(initial));
  const pool = new McpHostPool(undefined, { allowedServers: ['fixture'], allowedTools: Object.keys(policies),
    verifyRegistryBeforeCall: true, rateLimitPerMinute: 100 });
  pool.registerServer('fixture', { type: 'stdio', command: process.execPath, args: [fixture], env: {
    NEXUS_BRIDGE_WRITE_MARKER: marker, NEXUS_BRIDGE_LIST_MARKER: listMarker, NEXUS_BRIDGE_DRIFT_CONTROL: control,
  } });
  await pool.connectServer('fixture');
  const handler = createGatewayHttpHandler(pool, token, policies);
  const server = createServer((req, res) => { void handler(req, res); });
  await new Promise<void>((ok, fail) => { server.once('error', fail); server.listen(0, '127.0.0.1', ok); });
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('missing address');
  const url = `http://127.0.0.1:${address.port}`;
  return { dir, control, marker, listMarker, pool, url,
    async close() {
      await new Promise<void>((ok, fail) => server.close(error => error ? fail(error) : ok()));
      await pool.close();
      await rm(dir, { recursive: true, force: true });
    },
  };
}

function call(url: string, id: string) {
  return fetch(`${url}/v1/tools/call`, { method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify({ server: 'fixture', tool: 'write_large', arguments: { id } }),
  });
}

describe('pre-dispatch live registry checks', () => {
  for (const [mode, control, state] of [
    ['input schema', { max: 41 }, 'schema_drift'],
    ['output schema', { output: true }, 'schema_drift'],
    ['task support', { task: 'required' }, 'schema_drift'],
    ['removed tool', { hide: true }, 'schema_drift'],
    ['case-changed tool', { caseChange: true }, 'schema_drift'],
    ['duplicate tool', { duplicate: true }, 'schema_drift'],
    ['list failure', { fail: true }, 'schema_check_failed'],
    ['list notification', { notify: true }, 'tool_list_changed'],
  ] as const) {
    it(`withdraws registry before dispatch on ${mode}`, async () => {
      const test = await setup();
      try {
        await writeFile(test.control, JSON.stringify(control));
        const denied = await call(test.url, 'must-not-run');
        assert.equal(denied.status, 503);
        assert.deepEqual(await denied.json(), { error: 'MCP server is not available' });
        await assert.rejects(readFile(test.marker), /ENOENT/);
        assert.equal((await fetch(`${test.url}/ready`)).status, 503);
        assert.equal((await fetch(`${test.url}/v1/tools`, { headers: { authorization: `Bearer ${token}` } })).status, 503);
        const status = await fetch(`${test.url}/v1/status`, { headers: { authorization: `Bearer ${token}` } });
        assert.deepEqual(await status.json(), { ready: false, servers: [{ name: 'fixture', state }] });
        await assert.rejects(test.pool.connectServer('fixture'), /stale/);
      } finally { await test.close(); }
    });
  }

  it('does not replace the SDK output validator during preflight', async () => {
    const test = await setup({ output: true });
    try {
      // The fixture's write runs but omits structuredContent required by its output schema.
      await assert.rejects(test.pool.callTool('fixture', 'write_large', { id: 'output-check' }), /structured content/i);
      assert.equal(await readFile(test.marker, 'utf8'), 'output-check\n');
      assert.equal(test.pool.isReady(), true);
    } finally { await test.close(); }
  });

  it('checks every page without mutating the SDK metadata cache', async () => {
    const dir = await mkdtemp(resolve(tmpdir(), 'nexus-paged-preflight-'));
    const pages = resolve(dir, 'pages');
    const marker = resolve(dir, 'writes');
    const paged = resolve(dirname(fileURLToPath(import.meta.url)), 'fixtures/paginated-mcp-stdio.mjs');
    const pool = new McpHostPool(undefined, { allowedServers: ['paged'],
      allowedTools: ['paged:echo_read', 'paged:write_large'], verifyRegistryBeforeCall: true });
    pool.registerServer('paged', { type: 'stdio', command: process.execPath, args: [paged], env: {
      NEXUS_PAGED_MODE: 'valid', NEXUS_PAGED_MARKER: marker, NEXUS_PAGED_PAGES: pages,
    } });
    try {
      await pool.connectServer('paged');
      await pool.callTool('paged', 'echo_read', { value: 'hello' });
      await pool.callTool('paged', 'write_large', { id: 'paged-write' });
      assert.equal(await readFile(marker, 'utf8'), 'paged-write\n');
      assert.equal((await readFile(pages, 'utf8')).trim().split('\n').length, 6);
    } finally { await pool.close(); await rm(dir, { recursive: true, force: true }); }
  });

  it('fails closed on a repeated pagination cursor during a runtime check', async () => {
    const dir = await mkdtemp(resolve(tmpdir(), 'nexus-paged-drift-'));
    const control = resolve(dir, 'mode');
    const marker = resolve(dir, 'writes');
    const paged = resolve(dirname(fileURLToPath(import.meta.url)), 'fixtures/paginated-mcp-stdio.mjs');
    await writeFile(control, 'valid');
    const pool = new McpHostPool(undefined, { allowedServers: ['paged'],
      allowedTools: ['paged:echo_read', 'paged:write_large'], verifyRegistryBeforeCall: true });
    pool.registerServer('paged', { type: 'stdio', command: process.execPath, args: [paged], env: {
      NEXUS_PAGED_CONTROL: control, NEXUS_PAGED_MARKER: marker,
    } });
    try {
      await pool.connectServer('paged');
      await writeFile(control, 'loop');
      await assert.rejects(pool.callTool('paged', 'write_large', { id: 'blocked' }), /not connected/);
      await assert.rejects(readFile(marker), { code: 'ENOENT' });
      assert.deepEqual(pool.serverStatuses(), [{ name: 'paged', state: 'schema_check_failed' }]);
    } finally { await pool.close(); await rm(dir, { recursive: true, force: true }); }
  });

  it('shares an overlapping preflight and still validates and executes each accepted call', async () => {
    const test = await setup();
    try {
      await writeFile(test.control, JSON.stringify({ delay: 180 }));
      const responses = await Promise.all(Array.from({ length: 8 }, (_, i) => call(test.url, `write-${i}`)));
      assert.ok(responses.every(response => response.status === 200));
      const lines = (await readFile(test.listMarker, 'utf8')).trim().split('\n');
      assert.equal(lines.length, 2); // startup + one overlapping check
      const writes = (await readFile(test.marker, 'utf8')).trim().split('\n').sort();
      assert.deepEqual(writes, Array.from({ length: 8 }, (_, i) => `write-${i}`).sort());
    } finally { await test.close(); }
  });

  it('honors a caller timeout during a shared check without cancelling other callers', async () => {
    const test = await setup();
    try {
      await writeFile(test.control, JSON.stringify({ delay: 200 }));
      const timedOut = test.pool.callTool('fixture', 'write_large', { id: 'timed-out' }, { timeoutMs: 50 });
      const good = test.pool.callTool('fixture', 'write_large', { id: 'permitted' }, { timeoutMs: 1500 });
      await assert.rejects(timedOut, /timed out before dispatch/);
      await good;
      assert.equal(await readFile(test.marker, 'utf8'), 'permitted\n');
      assert.equal((await readFile(test.listMarker, 'utf8')).trim().split('\n').length, 2);
      assert.equal(test.pool.isReady(), true);
    } finally { await test.close(); }
  });

  it('does not dispatch a cancelled caller while a shared check is in flight', async () => {
    const test = await setup();
    try {
      await writeFile(test.control, JSON.stringify({ delay: 200 }));
      const controller = new AbortController();
      const cancelled = test.pool.callTool('fixture', 'write_large', { id: 'cancelled' }, { signal: controller.signal });
      const good = test.pool.callTool('fixture', 'write_large', { id: 'permitted' });
      controller.abort();
      await assert.rejects(cancelled, /cancelled/);
      await good;
      assert.equal(await readFile(test.marker, 'utf8'), 'permitted\n');
      assert.equal((await readFile(test.listMarker, 'utf8')).trim().split('\n').length, 2);
      assert.equal(test.pool.isReady(), true);
    } finally { await test.close(); }
  });
});
