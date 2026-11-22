// @security FIPS 140-3 (SHA-256), NIST SP 800-53 SI-7 / SI-10, OWASP ASVS L2 V5.1, CWE-345.
import assert from 'node:assert/strict';
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { createServer } from 'node:net';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import { candidateSchemaPins, fingerprintInputSchema } from '../src/security/schema-fingerprint.js';
import { assertApprovedGatewaySchemas, parseGatewayConfig } from '../src/host/gateway-http.js';
import { McpHostPool } from '../src/host/mcp-host-pool.js';

const root = dirname(fileURLToPath(import.meta.url));
const fixture = resolve(root, 'fixtures/mock-mcp-bridge-stdio.mjs');
const service = resolve(root, '../dist/host/service.js');
const cli = resolve(root, '../dist/host/schema-pins-cli.js');
const tool = 'fixture:write_large';
const token = '0123456789abcdef0123456789abcdef';
const env = {
  NEXUS_MCP_GATEWAY_TOKEN: token,
  NEXUS_MCP_SERVERS: JSON.stringify([{ name: 'fixture', options: { type: 'stdio', command: process.execPath, args: [fixture] } }]),
  NEXUS_MCP_ALLOWED_TOOLS: tool,
  NEXUS_MCP_TOOL_POLICIES: JSON.stringify({ [tool]: 'write' }),
};

function poolFor(max: string) {
  const pool = new McpHostPool(undefined, { allowedServers: ['fixture'], allowedTools: [tool] });
  pool.registerServer('fixture', { type: 'stdio', command: process.execPath, args: [fixture], env: { NEXUS_BRIDGE_SCHEMA_MAX: max } });
  return pool;
}

async function runCli(input: string): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((ok, fail) => {
    const child = spawn(process.execPath, [cli], { stdio: 'pipe' });
    let stdout = '', stderr = '';
    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });
    child.once('error', fail);
    child.once('close', code => ok({ code, stdout, stderr }));
    child.stdin.on('error', () => {}); // Oversized inputs may be rejected before stdin finishes.
    child.stdin.end(input);
  });
}

async function freePort(): Promise<number> {
  const listener = createServer();
  await new Promise<void>((ok, fail) => { listener.once('error', fail); listener.listen(0, '127.0.0.1', ok); });
  const address = listener.address();
  if (!address || typeof address === 'string') throw new Error('missing port');
  await new Promise<void>((ok, fail) => listener.close(error => error ? fail(error) : ok()));
  return address.port;
}

function waitForExit(child: ChildProcessWithoutNullStreams): Promise<number | null> {
  return new Promise((ok, fail) => { child.once('error', fail); child.once('close', code => ok(code)); });
}

describe('operator input-schema pins', () => {
  it('uses stable sorted-object JSON while preserving arrays and meaningful changes', () => {
    const one = '{"type":"object","properties":{"x":{"type":"string"}}}';
    const two = '{"properties":{"x":{"type":"string"}},"type":"object"}';
    assert.equal(fingerprintInputSchema(one), 'df0cd751860cebb7dbf04cb311a379d2ffcef96035486aafc13f2b6d5c610077');
    assert.equal(fingerprintInputSchema(one), fingerprintInputSchema(two));
    assert.notEqual(fingerprintInputSchema(one), fingerprintInputSchema('{"type":"object","properties":{"x":{"type":"number"}}}'));
    assert.notEqual(fingerprintInputSchema('{"enum":[1,2]}'), fingerprintInputSchema('{"enum":[2,1]}'));
    assert.notEqual(fingerprintInputSchema('{"__proto__":{"a":1}}'), fingerprintInputSchema('{}'));
    assert.throws(() => fingerprintInputSchema('{"x":1e999}'), /finite JSON/);
    assert.throws(() => fingerprintInputSchema(JSON.stringify({ x: 'x'.repeat(65_536) })), /size limit/);
    let nested: unknown = 1;
    for (let i = 0; i < 66; i++) nested = { x: nested };
    assert.throws(() => fingerprintInputSchema(JSON.stringify(nested)), /depth limit/);
  });

  it('requires a complete, exact, lowercase SHA-256 pin map if enabled', () => {
    assert.equal(parseGatewayConfig(env).schemaPins, undefined);
    const valid = { [tool]: 'a'.repeat(64) };
    assert.deepEqual(parseGatewayConfig({ ...env, NEXUS_MCP_TOOL_SCHEMA_SHA256: JSON.stringify(valid) }).schemaPins, valid);
    for (const input of ['', '{}', '[]', '{"fixture:write_large":"invalid"}',
      JSON.stringify({ [tool]: 'A'.repeat(64) }), JSON.stringify({ 'fixture:other': 'a'.repeat(64) })]) {
      assert.throws(() => parseGatewayConfig({ ...env, NEXUS_MCP_TOOL_SCHEMA_SHA256: input }), /SHA256|Schema pins/);
    }
  });

  it('generates candidates without executing tools and blocks a changed valid schema until reapproved', async () => {
    const original = poolFor('40');
    const changed = poolFor('41');
    try {
      const cards = await original.connectServer('fixture');
      const registry = JSON.stringify({ tools: cards });
      const generated = await runCli(registry);
      assert.equal(generated.code, 0, generated.stderr);
      const pins = JSON.parse(generated.stdout) as Record<string, string>;
      assert.deepEqual({ ...candidateSchemaPins(cards) }, pins);
      assertApprovedGatewaySchemas(original, pins);
      const changedCards = await changed.connectServer('fixture');
      assert.throws(() => assertApprovedGatewaySchemas(changed, pins), /does not match/);
      assertApprovedGatewaySchemas(changed, candidateSchemaPins(changedCards));
      assert.throws(() => assertApprovedGatewaySchemas(changed, {}), /does not match/);
      const bad = await runCli(JSON.stringify({ tools: [cards[0], cards[0]] }));
      assert.notEqual(bad.code, 0);
      assert.doesNotMatch(bad.stderr, /write_large/);
      assert.notEqual((await runCli('x'.repeat(2 * 1024 * 1024 + 1))).code, 0);
    } finally {
      await original.close();
      await changed.close();
    }
  });

  it('enforces pins in the actual service before accepting requests', { timeout: 15000 }, async () => {
    const source = poolFor('40');
    const pins = candidateSchemaPins(await source.connectServer('fixture'));
    await source.close();
    const port = await freePort();
    const dir = await mkdtemp(resolve(tmpdir(), 'nexus-service-pins-'));
    const control = resolve(dir, 'control.json');
    const marker = resolve(dir, 'writes.txt');
    await writeFile(control, '{}');
    const serviceEnv = { ...process.env, ...env, NEXUS_MCP_TOOL_SCHEMA_SHA256: JSON.stringify(pins),
      NEXUS_MCP_SERVERS: JSON.stringify([{ name: 'fixture', options: { type: 'stdio', command: process.execPath,
        args: [fixture], env: { NEXUS_BRIDGE_DRIFT_CONTROL: control, NEXUS_BRIDGE_WRITE_MARKER: marker } } }]),
      NEXUS_MCP_GATEWAY_HOST: '127.0.0.1', NEXUS_MCP_GATEWAY_PORT: String(port) };
    const child = spawn(process.execPath, [service], { env: serviceEnv, stdio: 'pipe' });
    const exited = waitForExit(child);
    let stdout = '', stderr = '';
    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });
    try {
      await new Promise<void>((ok, fail) => {
        const timer = setTimeout(() => fail(new Error(`startup timeout: ${stderr}`)), 6000);
        const data = () => { if (stdout.includes('listening on')) { clearTimeout(timer); ok(); } };
        child.stdout.on('data', data);
        exited.then(code => { clearTimeout(timer); fail(new Error(`unexpected exit ${code}: ${stderr}`)); }, fail);
      });
      const response = await fetch(`http://127.0.0.1:${port}/v1/tools`, { headers: { authorization: `Bearer ${token}` } });
      assert.equal(response.status, 200);
      await writeFile(control, JSON.stringify({ max: 41 })); // silent drift
      const blocked = await fetch(`http://127.0.0.1:${port}/v1/tools/call`, { method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: JSON.stringify({ server: 'fixture', tool: 'write_large', arguments: { id: 'blocked' } }) });
      assert.equal(blocked.status, 503);
      await assert.rejects(readFile(marker, 'utf8'), { code: 'ENOENT' });
      const status = await fetch(`http://127.0.0.1:${port}/v1/status`, { headers: { authorization: `Bearer ${token}` } });
      assert.deepEqual(await status.json(), { ready: false, servers: [{ name: 'fixture', state: 'schema_drift' }] });
    } finally {
      child.kill('SIGTERM');
      await exited;
    }
    const wrong = { ...serviceEnv, NEXUS_MCP_TOOL_SCHEMA_SHA256: JSON.stringify({ [tool]: '0'.repeat(64) }) };
    const rejected = spawn(process.execPath, [service], { env: wrong, stdio: 'pipe' });
    let rejectedErr = '';
    rejected.stderr.on('data', chunk => { rejectedErr += chunk; });
    assert.equal(await waitForExit(rejected), 1);
    assert.match(rejectedErr, /startup failed/);
    assert.doesNotMatch(rejectedErr, /fixture:write_large|000000/);
    await assert.rejects(fetch(`http://127.0.0.1:${port}/health`));
    await rm(dir, { recursive: true, force: true });
  });
});
