// @security NIST SP 800-53 SI-7 / SI-10, OWASP ASVS L2 V5.1, CWE-345 / CWE-362.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import { createGatewayHttpHandler } from '../src/host/gateway-http.js';
import { McpHostPool } from '../src/host/mcp-host-pool.js';

const token = '0123456789abcdef0123456789abcdef';
const fixture = resolve(dirname(fileURLToPath(import.meta.url)), 'fixtures/mock-mcp-bridge-stdio.mjs');
const policy = { 'fixture:echo_read': 'readonly', 'fixture:write_large': 'write' } as const;

function makePool(marker: string, extraEnv: Record<string, string> = {}): McpHostPool {
  const pool = new McpHostPool(undefined, {
    allowedServers: ['fixture'], allowedTools: Object.keys(policy), rateLimitPerMinute: 30,
  });
  pool.registerServer('fixture', {
    type: 'stdio', command: process.execPath, args: [fixture],
    env: { NEXUS_BRIDGE_WRITE_MARKER: marker, ...extraEnv },
  });
  return pool;
}

async function serve(pool: McpHostPool) {
  const handler = createGatewayHttpHandler(pool, token, policy);
  const server = createServer((req, res) => { void handler(req, res); });
  await new Promise<void>((ok, fail) => {
    server.once('error', fail);
    server.listen(0, '127.0.0.1', ok);
  });
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('no port');
  return {
    url: `http://127.0.0.1:${address.port}`,
    close: () => new Promise<void>((ok, fail) => server.close((err) => err ? fail(err) : ok())),
  };
}

async function post(url: string, tool: string, args: object) {
  return fetch(`${url}/v1/tools/call`, {
    method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ server: 'fixture', tool, arguments: args }),
  });
}

describe('MCP tool registry drift', () => {
  it('invalidates live schema and stops later writes until a fresh operator restart', async () => {
    const dir = await mkdtemp(resolve(tmpdir(), 'nexus-tool-drift-'));
    const marker = resolve(dir, 'writes.txt');
    const pool = makePool(marker);
    let api: Awaited<ReturnType<typeof serve>> | undefined;
    let restarted: McpHostPool | undefined;
    try {
      await pool.connectServer('fixture');
      api = await serve(pool);
      assert.equal((await fetch(`${api.url}/ready`)).status, 200);
      assert.equal((await fetch(`${api.url}/v1/status`)).status, 401);
      const beforeStatus = await fetch(`${api.url}/v1/status`, { headers: { authorization: `Bearer ${token}` } });
      assert.deepEqual(await beforeStatus.json(), { ready: true, servers: [{ name: 'fixture', state: 'ready' }] });
      assert.equal((await fetch(`${api.url}/v1/tools`, { headers: { authorization: `Bearer ${token}` } })).status, 200);
      const trigger = await post(api.url, 'echo_read', { value: 'notify-drift' });
      assert.equal(trigger.status, 200); // This call started before the notification.
      assert.equal(pool.isReady(), false);
      assert.equal(pool.listTools().length, 0);
      assert.equal((await fetch(`${api.url}/health`)).status, 200); // Liveness is distinct.
      assert.equal((await fetch(`${api.url}/ready`)).status, 503);
      const afterStatus = await fetch(`${api.url}/v1/status`, { headers: { authorization: `Bearer ${token}` } });
      assert.deepEqual(await afterStatus.json(), { ready: false, servers: [{ name: 'fixture', state: 'tool_list_changed' }] });
      assert.equal((await fetch(`${api.url}/v1/tools`, { headers: { authorization: `Bearer ${token}` } })).status, 503);
      assert.equal((await fetch(`${api.url}/v1/tools`)).status, 401);
      assert.equal((await post(api.url, 'write_large', { id: 'must-not-run' })).status, 503);
      await assert.rejects(pool.callTool('fixture', 'write_large', { id: 'also-must-not-run' }), /not connected/);
      await assert.rejects(pool.connectServer('fixture'), /stale/);
      assert.throws(() => pool.registerToolsDirect('fixture', [{ name: 'write_large', inputSchema: { type: 'object' } }]), /cannot alter/);
      await assert.rejects(readFile(marker, 'utf8'), /ENOENT/);

      // Restart represents an explicit operator action, not automatic schema reapproval.
      await api.close(); api = undefined;
      await pool.close();
      restarted = makePool(marker);
      await restarted.connectServer('fixture');
      assert.equal(restarted.isReady(), true);
      await restarted.callTool('fixture', 'write_large', { id: 'after-restart' });
      assert.equal(await readFile(marker, 'utf8'), 'after-restart\n');
    } finally {
      if (api) await api.close();
      await pool.close();
      if (restarted) await restarted.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('binds discovered tool identity to its connection and returns defensive registry copies', async () => {
    const dir = await mkdtemp(resolve(tmpdir(), 'nexus-tool-identity-'));
    const pool = makePool(resolve(dir, 'writes.txt'));
    const direct = new McpHostPool(undefined, { allowedServers: ['fixture'], allowedTools: ['fixture:write_large'] });
    try {
      const [directCard] = direct.registerToolsDirect('fixture', [{ name: 'write_large', server_name: 'other', inputSchema: { type: 'object' } }]);
      assert.equal(directCard?.id, 'fixture:write_large');
      assert.equal(directCard?.server_name, 'fixture');
      const cards = await pool.connectServer('fixture');
      const write = cards.find((card) => card.tool_name === 'write_large')!;
      assert.equal(write.id, 'fixture:write_large');
      assert.equal(write.server_name, 'fixture');
      const originalSchema = write.full_schema_json;
      const originalByte = write.embedding[0];
      write.full_schema_json = '{"type":"object"}';
      write.server_name = 'forged';
      write.embedding[0] = originalByte === 0 ? 1 : 0;
      const listed = pool.listTools().find((card) => card.tool_name === 'write_large')!;
      assert.equal(listed.server_name, 'fixture');
      assert.equal(listed.full_schema_json, originalSchema);
      assert.equal(listed.embedding[0], originalByte);
      listed.full_schema_json = 'tampered';
      const again = await pool.connectServer('fixture');
      assert.equal(again.find((card) => card.tool_name === 'write_large')?.full_schema_json, originalSchema);
      await assert.rejects(pool.callTool('fixture', 'write_large', { id: 'invalid!' }), /input schema/);
    } finally {
      await direct.close();
      await pool.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('does not publish a tool list that changed during initial discovery', async () => {
    const dir = await mkdtemp(resolve(tmpdir(), 'nexus-discovery-drift-'));
    const pool = makePool(resolve(dir, 'writes.txt'), { NEXUS_BRIDGE_CHANGE_DURING_DISCOVERY: '1' });
    try {
      await assert.rejects(pool.connectServer('fixture'), /changed or disconnected during tool discovery/);
      assert.equal(pool.isReady(), false);
      assert.deepEqual(pool.listTools(), []);
      await assert.rejects(pool.connectServer('fixture'), /stale/);
    } finally {
      await pool.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('keeps an unaffected server callable while global readiness and discovery are degraded', async () => {
    const dir = await mkdtemp(resolve(tmpdir(), 'nexus-multiple-mcp-'));
    const firstMarker = resolve(dir, 'first.txt');
    const otherMarker = resolve(dir, 'other.txt');
    const pool = new McpHostPool(undefined, {
      allowedServers: ['fixture', 'other'],
      allowedTools: ['fixture:echo_read', 'fixture:write_large', 'other:write_large'],
      rateLimitPerMinute: 30,
    });
    for (const [name, marker] of [['fixture', firstMarker], ['other', otherMarker]]) {
      pool.registerServer(name!, { type: 'stdio', command: process.execPath, args: [fixture], env: { NEXUS_BRIDGE_WRITE_MARKER: marker! } });
    }
    let api: Awaited<ReturnType<typeof serve>> | undefined;
    try {
      await pool.connectServer('fixture');
      await pool.connectServer('other');
      assert.equal(pool.isReady(), true);
      api = await serve(pool);
      await pool.callTool('fixture', 'echo_read', { value: 'notify-drift' });
      assert.equal(pool.isReady(), false);
      assert.deepEqual(pool.listTools().map((card) => card.id), ['other:write_large']);
      assert.equal((await fetch(`${api.url}/v1/tools`, { headers: { authorization: `Bearer ${token}` } })).status, 503);
      await pool.callTool('other', 'write_large', { id: 'unaffected' });
      assert.equal(await readFile(otherMarker, 'utf8'), 'unaffected\n');
      await assert.rejects(readFile(firstMarker, 'utf8'), /ENOENT/);
    } finally {
      if (api) await api.close();
      await pool.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('withdraws tools and readiness if the stdio transport closes', async () => {
    const dir = await mkdtemp(resolve(tmpdir(), 'nexus-tool-close-'));
    const pool = makePool(resolve(dir, 'writes.txt'));
    try {
      await pool.connectServer('fixture');
      await assert.rejects(pool.callTool('fixture', 'echo_read', { value: 'disconnect' }));
      assert.equal(pool.isReady(), false);
      assert.deepEqual(pool.listTools(), []);
      assert.deepEqual(pool.serverStatuses(), [{ name: 'fixture', state: 'connection_closed' }]);
      await assert.rejects(pool.connectServer('fixture'), /stale/);
    } finally {
      await pool.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});
