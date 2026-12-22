// =============================================================================
// File: packages/nexus-cli/src/commands/status.ts
// Purpose: Implements the `nexus-cli status` command (`F-16`).
//          Inspects local SQLite database state counts and checks proxy health.
// Inputs: Optional SQLite database path (`--db <path>`).
// Outputs: Formatted summary table of persistent tables and proxy reachability.
// Security Controls:
//   - Parameterized SQLite access via SqliteStore (CWE-89).
//   - Safe URL parsing and loopback validation for proxy health check (CWE-918).
// =============================================================================

import fs from 'node:fs';
import { localFetch, SqliteStore } from '@nexus-engine/mcp-gateway';

export interface StatusOptions {
  db?: string;
  proxyUrl?: string;
}

/**
 * Executes the `status` command.
 */
export async function executeStatus(options: StatusOptions): Promise<void> {
  const dbPath = options.db || process.env.NEXUS_DB_PATH || './nexus_state.db';
  const proxyUrl = options.proxyUrl || process.env.NEXUS_PROXY_URL || 'http://127.0.0.1:11435';

  console.log(`\n=== NEXUS Engine Runtime Status ===`);
  console.log(`Database Path: ${dbPath}`);

  let store: SqliteStore | null = null;
  try {
    if (!fs.existsSync(dbPath)) {
      console.log(`\n--- Persistent Store Summary (SQLite) ---`);
      console.log(`Database file does not exist yet (not created by read-only status check).`);
    } else {
      store = new SqliteStore(dbPath);
      const summary = store.getStateSummary();

      console.log(`\n--- Persistent Store Summary (SQLite) ---`);
      console.table([
        { Table: 'artifacts (Data Airlock)', Count: summary.artifacts },
        { Table: 'episodic_memories', Count: summary.episodicMemories },
        { Table: 'task_nodes', Count: summary.taskNodes },
        { Table: 'task_edges', Count: summary.taskEdges },
        { Table: 'tool_cards (MCP Engrams)', Count: summary.toolCards },
      ]);
    }
  } catch (err) {
    console.error(`Error opening database at ${dbPath}:`, err instanceof Error ? err.message : String(err));
  } finally {
    if (store) {
      store.close();
    }
  }

  // Check HTTP Proxy Health
  console.log(`\n--- Proxy Health Check ---`);
  let validatedProxyOrigin: string;
  try {
    const parsed = new URL(proxyUrl);
    const hostLower = parsed.hostname.toLowerCase();
    const isLoopback = hostLower === '127.0.0.1' || hostLower === 'localhost' || hostLower === '::1' || hostLower === '[::1]';
    if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || !isLoopback || parsed.username || parsed.password) {
      throw new Error(`Security policy (CWE-918): --proxy-url must use loopback http(s), got '${proxyUrl}'`);
    }
    validatedProxyOrigin = parsed.origin;
  } catch (err) {
    console.error(err instanceof Error ? err.message : `Invalid --proxy-url '${proxyUrl}'`);
    return;
  }

  console.log(`Connecting to: ${validatedProxyOrigin}/health`);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 2000);
  try {
    // SECURITY: Validated loopback URL, no proxy, no redirect and a bounded timeout (CWE-200, CWE-400, CWE-601, CWE-918)
    const res = await localFetch(`${validatedProxyOrigin}/health`, { signal: controller.signal });

    if (res.ok) {
      const data = await res.json();
      console.log(`Status: ONLINE (HTTP 200)`);
      console.log(`Response:`, JSON.stringify(data));
    } else {
      console.log(`Status: DEGRADED (HTTP ${res.status})`);
    }
  } catch {
    console.log(`Status: OFFLINE (Proxy not running on ${validatedProxyOrigin})`);
  } finally {
    clearTimeout(timeout);
  }
  console.log(``);
}
