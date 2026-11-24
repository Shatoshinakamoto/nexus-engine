// =============================================================================
// File: packages/mcp-gateway/src/host/service.ts
// Purpose: Standalone, operator-configured MCP Gateway service lifecycle.
// Security: Uses configured allow-lists and authenticated loopback API (CWE-306).
// =============================================================================

import { createServer } from 'node:http';
import { versionLine } from '../version.js';
import { McpHostPool } from './mcp-host-pool.js';
import { SqliteStore } from '../store/sqlite-store.js';
import { assertApprovedGatewaySchemas, assertCompleteGatewayRegistry, createGatewayHttpHandler, parseGatewayConfig } from './gateway-http.js';

async function main(): Promise<void> {
  // `--version` (backend idea 60): answered before any configuration is read, so it never needs a token, starts no
  // MCP server and prints nothing about the setup. Any other argument is ignored, as before.
  if (process.argv.slice(2).includes('--version')) {
    console.log(versionLine());
    return;
  }
  const config = parseGatewayConfig();
  const dbPath = process.env.NEXUS_DB_PATH?.trim();
  const store = dbPath ? new SqliteStore(dbPath) : undefined;
  const pool = new McpHostPool(store, {
    allowedServers: config.servers.map((entry) => entry.name),
    allowedTools: config.allowedTools,
    rateLimitPerMinute: 120,
    redactSecrets: true,
    verifyRegistryBeforeCall: Boolean(config.schemaPins),
    allowRemoteSse: process.env.NEXUS_MCP_ALLOW_REMOTE_SSE === 'true',
  });
  const handler = createGatewayHttpHandler(pool, config.token, config.toolPolicies);
  const server = createServer((req, res) => {
    void handler(req, res).catch(() => {
      if (res.destroyed || res.headersSent) {
        res.destroy();
      } else {
        res.writeHead(500, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        res.end('{"error":"Internal gateway error"}');
      }
    });
  });
  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 64;

  try {
    for (const entry of config.servers) pool.registerServer(entry.name, entry.options);
    for (const entry of config.servers) await pool.connectServer(entry.name);
    assertCompleteGatewayRegistry(pool, config.allowedTools);
    if (config.schemaPins) assertApprovedGatewaySchemas(pool, config.schemaPins);
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(config.port, config.host, resolve);
    });
    console.log(`NEXUS MCP Gateway listening on ${config.host}:${config.port}; ${config.servers.length} configured server(s)`);
  } catch (error) {
    await pool.close();
    store?.close();
    throw error;
  }

  let closing = false;
  const close = (): void => {
    if (closing) return;
    closing = true;
    server.close(() => {
      void pool.close().finally(() => {
        try { store?.close(); } catch { /* ignore */ }
        process.exit(0);
      });
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on('SIGINT', close);
  process.on('SIGTERM', close);
}

void main().catch(() => {
  // Avoid leaking configured server URLs, commands, or credentials in startup logs.
  console.error('NEXUS MCP Gateway startup failed; check static config and upstream availability');
  process.exitCode = 1;
});
