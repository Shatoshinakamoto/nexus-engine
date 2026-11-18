// =============================================================================
// File: packages/nexus-cli/src/commands/tools.ts
// Purpose: Implements `nexus-cli tools register` and `nexus-cli tools route` (`F-16`).
// Inputs: JSON tool definition files, natural language routing queries.
// Outputs: Registered ToolCards, ranked routing candidates with similarity scores.
// Security Controls:
//   - CWE-20 (Improper Input Validation): Zod schema validation via compileToolCard.
//   - CWE-89 (SQL Injection): 100% Parameterized queries via SqliteStore.
//   - CWE-22 (Path Traversal): Safe file resolution.
// =============================================================================

import fs from 'node:fs';
import path from 'node:path';
import { compileToolCard, McpToolDefinition, SqliteStore, ToolCard } from '@nexus-engine/mcp-gateway';

export interface ToolsRegisterOptions {
  file: string;
  server?: string;
  db?: string;
}

export interface ToolsRouteOptions {
  query: string;
  topK?: string;
  db?: string;
}

/**
 * Registers MCP tool definitions from a JSON file into SQLite tool_cards.
 */
export async function executeToolsRegister(options: ToolsRegisterOptions): Promise<void> {
  const filePath = path.resolve(process.cwd(), options.file);
  const serverName = options.server || 'custom-server';
  const dbPath = options.db || process.env.NEXUS_DB_PATH || './nexus_state.db';

  if (!fs.existsSync(filePath)) {
    console.error(`Error: File not found at '${filePath}'`);
    process.exit(1);
  }

  const content = fs.readFileSync(filePath, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch (err) {
    console.error(`Error: Invalid JSON file at '${filePath}':`, err instanceof Error ? err.message : String(err));
    process.exit(1);
  }

  // Support array of tools or object with tools array
  let rawTools: McpToolDefinition[] = [];
  if (Array.isArray(parsed)) {
    rawTools = parsed as McpToolDefinition[];
  } else if (parsed && typeof parsed === 'object' && 'tools' in parsed && Array.isArray((parsed as { tools: unknown[] }).tools)) {
    rawTools = (parsed as { tools: McpToolDefinition[] }).tools;
  } else if (parsed && typeof parsed === 'object' && 'name' in parsed) {
    rawTools = [parsed as McpToolDefinition];
  } else {
    console.error(`Error: Unrecognized tool definition structure in '${filePath}'`);
    process.exit(1);
  }

  const store = new SqliteStore(dbPath);
  const registered: ToolCard[] = [];

  try {
    for (const tool of rawTools) {
      const card = compileToolCard(serverName, tool);
      store.upsertToolCard(card);
      registered.push(card);
    }

    console.log(`\nSuccessfully registered ${registered.length} tool(s) under server '${serverName}':`);
    console.table(
      registered.map((c) => ({
        ID: c.id,
        Name: c.tool_name,
        Signature: c.compact_signature,
        Level: c.side_effect_level,
        Purpose: c.one_line_purpose,
      }))
    );
  } finally {
    store.close();
  }
}

/**
 * Routes tools for a given natural language query.
 */
export async function executeToolsRoute(options: ToolsRouteOptions): Promise<void> {
  const query = options.query;
  const topK = parseInt(options.topK || '5', 10);
  const dbPath = options.db || process.env.NEXUS_DB_PATH || './nexus_state.db';

  if (!query || query.trim().length === 0) {
    console.error(`Error: --query must not be empty`);
    process.exit(1);
  }

  const store = new SqliteStore(dbPath);
  try {
    const scored = store.routeTools(query, topK);
    console.log(`\n=== Hybrid Tool Routing Results for query: "${query}" ===`);
    console.log(`Top ${scored.length} tool(s) selected:\n`);

    if (scored.length === 0) {
      console.log(`No tools found matching query in SQLite store.`);
      return;
    }

    console.table(
      scored.map((s, idx) => ({
        Rank: idx + 1,
        ID: s.card.id,
        Score: s.score.toFixed(4),
        BM25: s.bm25_score.toFixed(4),
        Vector: s.vector_score.toFixed(4),
        Signature: s.card.compact_signature,
        Level: s.card.side_effect_level,
        Purpose: s.card.one_line_purpose,
      }))
    );
  } finally {
    store.close();
  }
}
