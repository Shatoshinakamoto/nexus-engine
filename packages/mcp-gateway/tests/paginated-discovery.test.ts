// @security NIST SP 800-53 SC-5 / SI-10, OWASP ASVS L2 V5.1, CWE-400 / CWE-770.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { describe, it } from 'node:test';
import { assertCompleteGatewayRegistry, createGatewayHttpHandler } from '../src/host/gateway-http.js';
import { McpHostPool } from '../src/host/mcp-host-pool.js';

const fixture = resolve(dirname(fileURLToPath(import.meta.url)), 'fixtures/paginated-mcp-stdio.mjs');
const allowed = ['paged:echo_read', 'paged:write_large'];

function createPool(mode: string, marker: string, pages: string, extraEnv: Record<string, string> = {}) {
  const pool = new McpHostPool(undefined, { allowedServers: ['paged'], allowedTools: allowed, rateLimitPerMinute: 30 });
  pool.registerServer('paged', { type: 'stdio', command: process.execPath, args: [fixture], env: {
    NEXUS_PAGED_MODE: mode, NEXUS_PAGED_MARKER: marker, NEXUS_PAGED_PAGES: pages, ...extraEnv,
  } });
  return pool;
}

describe('bounded paginated MCP discovery', () => {
  it('publishes all pages only after discovery, validates arguments and dispatches both tools', async () => {
    const dir = await mkdtemp(resolve(tmpdir(), 'nexus-paged-'));
    const marker = resolve(dir, 'writes');
    const pages = resolve(dir, 'pages');
    const pool = createPool('valid', marker, pages);
    try {
      const cards = await pool.connectServer('paged');
      assert.deepEqual(cards.map(card => card.id), allowed);
      assert.deepEqual(pool.listTools().map(card => card.id), allowed);
      assertCompleteGatewayRegistry(pool, allowed);
      assert.throws(() => assertCompleteGatewayRegistry(pool, [allowed[0]!]), /incomplete or mismatched/);
      assert.throws(() => assertCompleteGatewayRegistry(pool, [...allowed, 'paged:missing']), /incomplete or mismatched/);
      assert.throws(() => assertCompleteGatewayRegistry(pool, ['PAGED:echo_read', allowed[1]!]), /incomplete or mismatched/);
      assert.equal(await readFile(pages, 'utf8'), 'start\npage-2\n');
      const token = '0123456789abcdef0123456789abcdef';
      const handler = createGatewayHttpHandler(pool, token, { 'paged:echo_read': 'readonly', 'paged:write_large': 'write' });
      const server = createServer((req, res) => { void handler(req, res); });
      await new Promise<void>((ok, fail) => { server.once('error', fail); server.listen(0, '127.0.0.1', ok); });
      try {
        const address = server.address();
        assert.ok(address && typeof address !== 'string');
        const registry = await fetch(`http://127.0.0.1:${address.port}/v1/tools`, { headers: { authorization: `Bearer ${token}` } });
        assert.equal(registry.status, 200);
        const body = await registry.json() as { tools: Array<{ id: string }> };
        assert.deepEqual(body.tools.map(card => card.id), allowed);
      } finally {
        await new Promise<void>((ok, fail) => server.close(err => err ? fail(err) : ok()));
      }
      const result = await pool.callTool('paged', 'echo_read', { value: 'first-page' }) as { content: Array<{ text: string }> };
      assert.equal(result.content[0]?.text, 'first-page');
      await assert.rejects(pool.callTool('paged', 'write_large', { id: 'invalid!' }), /input schema/);
      await assert.rejects(readFile(marker), /ENOENT/);
      await pool.callTool('paged', 'write_large', { id: 'second-page' });
      assert.equal(await readFile(marker, 'utf8'), 'second-page\n');
    } finally {
      await pool.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('limits the actual child environment despite the SDK default inheritance', async () => {
    const dir = await mkdtemp(resolve(tmpdir(), 'nexus-stdio-env-'));
    const inheritedKey = process.platform === 'win32' ? 'APPDATA' : 'LOGNAME';
    const originalDefault = process.env[inheritedKey];
    const originalPrivate = process.env.NEXUS_PARENT_PRIVATE;
    process.env[inheritedKey] = 'should-not-inherit';
    process.env.NEXUS_PARENT_PRIVATE = 'private-value';
    const common = { NEXUS_ENV_KEY: inheritedKey, NEXUS_EXPLICIT_MARKER: 'explicit-value' };
    const pool = createPool('valid', resolve(dir, 'writes'), resolve(dir, 'pages'), common);
    const explicit = createPool('valid', resolve(dir, 'writes2'), resolve(dir, 'pages2'), { ...common, [inheritedKey]: 'operator-approved' });
    try {
      const readEnv = async (active: McpHostPool) => {
        await active.connectServer('paged');
        const result = await active.callTool('paged', 'echo_read', { value: 'environment' }) as { content: Array<{ text: string }> };
        return JSON.parse(result.content[0]!.text) as Record<string, string>;
      };
      const actual = await readEnv(pool);
      assert.equal(actual.sdkDefault, undefined);
      assert.equal(actual.ordinary, undefined);
      assert.equal(actual.explicit, 'explicit-value');
      const approved = await readEnv(explicit);
      assert.equal(approved.sdkDefault, 'operator-approved');
      assert.equal(approved.ordinary, undefined);
    } finally {
      await pool.close();
      await explicit.close();
      if (originalDefault === undefined) delete process.env[inheritedKey]; else process.env[inheritedKey] = originalDefault;
      if (originalPrivate === undefined) delete process.env.NEXUS_PARENT_PRIVATE; else process.env.NEXUS_PARENT_PRIVATE = originalPrivate;
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('does not forward child stderr to Gateway logs', async () => {
    const modulePath = resolve(dirname(fileURLToPath(import.meta.url)), '../dist/host/mcp-host-pool.js');
    const code = `
      import { McpHostPool } from ${JSON.stringify(pathToFileURL(modulePath).href)};
      const pool = new McpHostPool(undefined, { allowedServers: ['paged'], allowedTools: ${JSON.stringify(allowed)} });
      pool.registerServer('paged', { type: 'stdio', command: process.execPath, args: [${JSON.stringify(fixture)}],
        env: { NEXUS_PAGED_STDERR_MARKER: 'do-not-log-this-fixture-marker' } });
      try { await pool.connectServer('paged'); } finally { await pool.close(); }
    `;
    const result = await new Promise<{ code: number | null; stderr: string }>((ok, fail) => {
      const child = spawn(process.execPath, ['--input-type=module', '-e', code], { stdio: ['ignore', 'ignore', 'pipe'] });
      let stderr = '';
      child.stderr.on('data', chunk => { stderr += chunk; });
      child.once('error', fail);
      child.once('close', code => ok({ code, stderr }));
    });
    assert.equal(result.code, 0, result.stderr);
    assert.doesNotMatch(result.stderr, /do-not-log-this-fixture-marker/);
  });

  it('closes the stdio connection when a tool emits an oversized response', async () => {
    const dir = await mkdtemp(resolve(tmpdir(), 'nexus-stdio-limit-'));
    const marker = resolve(dir, 'writes');
    const pool = createPool('valid', marker, resolve(dir, 'pages'));
    try {
      await pool.connectServer('paged');
      await assert.rejects(pool.callTool('paged', 'echo_read', { value: 'large-response' }, { timeoutMs: 8000 }));
      assert.equal(pool.isReady(), false);
      assert.deepEqual(pool.listTools(), []);
      assert.deepEqual(pool.serverStatuses(), [{ name: 'paged', state: 'connection_closed' }]);
      await assert.rejects(pool.callTool('paged', 'write_large', { id: 'must-not-run' }), /not connected/);
      await assert.rejects(readFile(marker), /ENOENT/);
    } finally {
      await pool.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('retains SDK output-schema checks for a single-page registry', async () => {
    const dir = await mkdtemp(resolve(tmpdir(), 'nexus-single-output-'));
    const pool = createPool('single-output', resolve(dir, 'writes'), resolve(dir, 'pages'));
    try {
      await pool.connectServer('paged');
      // Fixture omits structuredContent, which must fail the SDK's output check.
      await assert.rejects(pool.callTool('paged', 'echo_read', { value: 'hello' }), /structured content/i);
    } finally {
      await pool.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  for (const mode of ['loop', 'duplicate', 'large-cursor', 'limit', 'too-many', 'too-large', 'drift', 'output-first', 'output-last', 'task-first', 'task-last']) {
    it(`fails closed for ${mode} without publishing or dispatching`, async () => {
      const dir = await mkdtemp(resolve(tmpdir(), 'nexus-paged-fail-'));
      const marker = resolve(dir, 'writes');
      const pages = resolve(dir, 'pages');
      const pool = createPool(mode, marker, pages);
      try {
        await assert.rejects(pool.connectServer('paged'));
        assert.equal(pool.isReady(), false);
        assert.deepEqual(pool.listTools(), []);
        await assert.rejects(pool.callTool('paged', 'write_large', { id: 'must-not-run' }));
        await assert.rejects(readFile(marker), /ENOENT/);
        if (mode === 'limit') assert.equal((await readFile(pages, 'utf8')).trim().split('\n').length, 32);
      } finally {
        await pool.close();
        await rm(dir, { recursive: true, force: true });
      }
    });
  }

  it('production service refuses an incomplete configured allow-list before listening', async () => {
    const service = resolve(dirname(fileURLToPath(import.meta.url)), '../dist/host/service.js');
    const env = { ...process.env,
      NEXUS_MCP_GATEWAY_TOKEN: '0123456789abcdef0123456789abcdef',
      NEXUS_MCP_SERVERS: JSON.stringify([{ name: 'paged', options: { type: 'stdio', command: process.execPath, args: [fixture] } }]),
      NEXUS_MCP_ALLOWED_TOOLS: 'paged:echo_read,paged:write_large,paged:missing',
      NEXUS_MCP_TOOL_POLICIES: JSON.stringify({ 'paged:echo_read': 'readonly', 'paged:write_large': 'write', 'paged:missing': 'readonly' }),
      NEXUS_MCP_GATEWAY_HOST: '127.0.0.1', NEXUS_MCP_GATEWAY_PORT: '1',
    };
    const result = await new Promise<{ code: number | null; stderr: string }>((resolveResult, reject) => {
      const child = spawn(process.execPath, [service], { env, stdio: ['ignore', 'ignore', 'pipe'] });
      let stderr = '';
      child.stderr.on('data', chunk => { stderr += chunk; });
      child.once('error', reject);
      child.once('close', code => resolveResult({ code, stderr }));
    });
    assert.equal(result.code, 1);
    assert.match(result.stderr, /startup failed/);
    assert.doesNotMatch(result.stderr, /paged:missing/);
  });
});
