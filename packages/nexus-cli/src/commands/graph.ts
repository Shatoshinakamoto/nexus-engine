// =============================================================================
// File: packages/nexus-cli/src/commands/graph.ts
// Purpose: Implements `nexus-cli graph inspect` command (`F-16`).
//          Inspects task state graph nodes and edges stored in SQLite.
// Inputs: Optional session ID (`--session <id>`) and DB path (`--db <path>`).
// Outputs: Formatted Task State Graph showing goals, facts, and relational edges.
// Security Controls:
//   - Parameterized queries via SqliteStore (CWE-89).
// =============================================================================

import fs from 'node:fs';
import { SqliteStore, SecretRedactor } from '@nexus-engine/mcp-gateway';

export interface GraphInspectOptions {
  session?: string;
  db?: string;
}

/**
 * Inspects task state graph nodes and edges in SQLite.
 */
export async function executeGraphInspect(options: GraphInspectOptions): Promise<void> {
  const dbPath = options.db || process.env.NEXUS_DB_PATH || './nexus_state.db';
  if (!fs.existsSync(dbPath)) {
    throw new Error(`Database not found at ${dbPath}`);
  }
  const store = new SqliteStore(dbPath);

  try {
    const { nodes, edges } = store.getTaskGraph(options.session);

    console.log(`\n=== Task State Graph (Session: ${options.session || 'ALL'}) ===`);
    console.log(`Nodes Count: ${nodes.length} | Edges Count: ${edges.length}`);

    if (nodes.length === 0) {
      console.log(`No task nodes found.`);
    } else {
      console.log(`\n--- Task Nodes ---`);
      console.table(
        nodes.map((n) => {
          const cleanSummary = SecretRedactor.redactString(n.summary);
          return {
            ID: n.id,
            Type: n.node_type,
            Status: n.status,
            Summary: cleanSummary.length > 50 ? `${cleanSummary.slice(0, 47)}...` : cleanSummary,
            Provenance: n.provenance_id || 'none',
          };
        })
      );
    }

    if (edges.length > 0) {
      console.log(`\n--- Directed Graph Edges ---`);
      console.table(
        edges.map((e) => ({
          Source: e.source_id,
          Relation: `---[ ${e.relation} ]--->`,
          Target: e.target_id,
        }))
      );
    }
    console.log(``);
  } finally {
    store.close();
  }
}
