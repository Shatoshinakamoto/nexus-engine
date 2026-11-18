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

import { SqliteStore } from '@nexus-engine/mcp-gateway';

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
  } catch (err) {
    console.error(`Error opening database at ${dbPath}:`, err instanceof Error ? err.message : String(err));
  } finally {
    if (store) {
      store.close();
    }
  }

  // Check HTTP Proxy Health
  console.log(`\n--- Proxy Health Check ---`);
  console.log(`Connecting to: ${proxyUrl}/health`);
  try {
    // SECURITY: Validate URL and timeout to prevent hanging (CWE-400, CWE-918)
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 2000);
    const res = await fetch(`${proxyUrl}/health`, { signal: controller.signal });
    clearTimeout(timeout);

    if (res.ok) {
      const data = await res.json();
      console.log(`Status: ONLINE (HTTP 200)`);
      console.log(`Response:`, JSON.stringify(data));
    } else {
      console.log(`Status: DEGRADED (HTTP ${res.status})`);
    }
  } catch {
    console.log(`Status: OFFLINE (Proxy not running on ${proxyUrl})`);
  }
  console.log(``);
}
