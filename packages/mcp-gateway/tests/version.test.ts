// =============================================================================
// File: packages/mcp-gateway/tests/version.test.ts
// Purpose: Tests for backend ideas 12, 14 and 60 (docs/architecture/claude-desktop-redesign-plan.md section 8): the
//          gateway reports its version the same way as the Rust services (`--version`, `GET /health`), and its
//          default port is 11437 so it never clashes with nexus-runtime on 11436.
// Security: `--version` must print nothing but the version line and must not need a token or start any MCP server;
//           `/health` must not reveal configuration (CWE-200).
// =============================================================================

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { DEFAULT_GATEWAY_PORT, createGatewayHttpHandler, parseGatewayConfig } from '../src/host/gateway-http.js';
import { McpHostPool } from '../src/host/mcp-host-pool.js';
import { GATEWAY_API_VERSION, GATEWAY_SERVICE, GATEWAY_VERSION, versionLine } from '../src/version.js';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
const env = {
  // A fresh random test token for each run (CSPRNG), so no key-like literal is in the source.
  NEXUS_MCP_GATEWAY_TOKEN: randomBytes(16).toString('hex'),
  NEXUS_MCP_SERVERS: JSON.stringify([{ name: 'filesystem', options: { type: 'stdio', command: 'node' } }]),
  NEXUS_MCP_ALLOWED_TOOLS: 'filesystem:read_file',
  NEXUS_MCP_TOOL_POLICIES: JSON.stringify({ 'filesystem:read_file': 'readonly' }),
};

describe('gateway version and default port', () => {
  it('keeps the version constant equal to package.json', () => {
    assert.equal(GATEWAY_VERSION, pkg.version);
    assert.equal(versionLine(), `nexus-mcp-gateway ${pkg.version}`);
  });

  it('defaults to port 11437, not the runtime port 11436', () => {
    assert.equal(DEFAULT_GATEWAY_PORT, 11437);
    assert.equal(parseGatewayConfig(env).port, 11437);
    assert.equal(parseGatewayConfig({ ...env, NEXUS_MCP_GATEWAY_PORT: '12000' }).port, 12000);
  });

  it('answers --version with one line, without a token or any MCP server', () => {
    const service = fileURLToPath(new URL('../src/host/service.ts', import.meta.url));
    const tsxCli = fileURLToPath(new URL('../../../node_modules/tsx/dist/cli.mjs', import.meta.url));
    // SECURITY: an empty environment proves --version reads no configuration (no token, no servers);
    // invoking Node with tsx's JS entrypoint directly avoids shell invocation (CWE-78) on Windows.
    const r = spawnSync(process.execPath, [tsxCli, service, '--version'], { encoding: 'utf8', env: { PATH: process.env.PATH ?? '' }, timeout: 30_000 });
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout, `${versionLine()}\n`);
  });

  it('reports version and API level on /health and nothing about the setup', async () => {
    const pool = new McpHostPool(undefined, { allowedServers: ['filesystem'], allowedTools: ['filesystem:read_file'] });
    const handler = createGatewayHttpHandler(pool, env.NEXUS_MCP_GATEWAY_TOKEN, { 'filesystem:read_file': 'readonly' });
    const server = createServer((req, res) => { void handler(req, res); });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const address = server.address();
      assert.ok(address && typeof address !== 'string');
      const body = await (await fetch(`http://127.0.0.1:${address.port}/health`)).json();
      assert.deepEqual(body, { status: 'ok', service: GATEWAY_SERVICE, version: GATEWAY_VERSION, api_version: GATEWAY_API_VERSION });
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await pool.close();
    }
  });
});
