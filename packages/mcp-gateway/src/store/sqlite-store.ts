// =============================================================================
// File: packages/mcp-gateway/src/store/sqlite-store.ts
// Purpose: Embedded SQLite storage client and hybrid ToolCard router (`F-03`, `F-11`, `F-12`).
// Inputs: ToolCards, task graph elements, search queries, and artifact IDs.
// Outputs: Persisted records, hybrid-ranked ToolCards, state summaries.
// Trust Boundaries:
//   - Untrusted query strings and MCP tool cards crossing into SQLite tables.
// Security Controls:
//   - CWE-89 (SQL Injection) & OWASP ASVS L2 V5.3.4: 100% parameterized queries.
//   - CWE-20 (Improper Input Validation): FTS5 token sanitization and allow-lists.
//   - NIST SP 800-53 SC-28: Enforces WAL journal mode and foreign keys.
// Dependencies: `node:sqlite` (native DatabaseSync), `decodeEmbeddingBlob`, `computeDeterministicEmbedding`.
// =============================================================================

import { DatabaseSync } from 'node:sqlite';
import { decodeEmbeddingBlob, computeDeterministicEmbedding } from '../compiler/tool-card-compiler.js';
import { ScoredToolCard, ToolCard } from '../types.js';

export interface StateSummary {
  artifacts: number;
  episodicMemories: number;
  taskNodes: number;
  taskEdges: number;
  toolCards: number;
}

export interface TaskNodeRow {
  id: string;
  session_id: string;
  node_type: string;
  status: string;
  summary: string;
  provenance_id: string | null;
}

export interface TaskEdgeRow {
  source_id: string;
  target_id: string;
  relation: string;
}

export interface ArtifactRow {
  id: string;
  tool_name: string;
  args_hash: string;
  raw_payload: Buffer;
  byte_size: number;
  structure_map: string;
  created_at: number;
  ttl: number | null;
}

/**
 * Sanitizes an untrusted search string for safe FTS5 MATCH queries (CWE-89).
 */
export function sanitizeFts5Query(rawQuery: string): string | null {
  const tokens = rawQuery
    .split(/[^a-zA-Z0-9_]+/)
    .map((t) => t.replace(/^_+|_+$/g, '').toLowerCase())
    .filter((t) => t.length > 0 && !['and', 'or', 'not', 'near'].includes(t));

  const unique = Array.from(new Set(tokens)).slice(0, 32);
  if (unique.length === 0) {
    return null;
  }

  // SECURITY: Parameterized or safely quoted alphanumeric tokens only (CWE-89)
  return unique.map((t) => `"${t}"`).join(' OR ');
}

/**
 * Cosine similarity between two L2-normalized float32 vectors.
 */
export function cosineSimilarity(a: Float32Array, b: Float32Array): number {
  if (a.length !== b.length) return 0;
  let dot = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i]! * b[i]!;
  }
  return Math.max(0, Math.min(1, dot));
}

/**
 * SQLite store wrapper for NEXUS Engine runtime state.
 */
export class SqliteStore {
  private readonly db: DatabaseSync;

  /**
   * Constructs or opens SQLite database.
   *
   * @param dbPath Path to database file or ':memory:'.
   */
  constructor(dbPath: string = './nexus_state.db') {
    this.db = new DatabaseSync(dbPath);
    this.initializeSchema();
  }

  /**
   * Initializes SQLite tables, triggers, and PRAGMA settings.
   */
  public initializeSchema(): void {
    // SECURITY: Enforce foreign keys and WAL mode (NIST SC-28)
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA busy_timeout = 5000;');

    // 1. Artifacts
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS artifacts (
        id TEXT PRIMARY KEY,
        tool_name TEXT NOT NULL,
        args_hash TEXT NOT NULL,
        raw_payload BLOB NOT NULL,
        byte_size INTEGER NOT NULL CHECK(byte_size >= 0),
        structure_map TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        ttl INTEGER
      );
      CREATE INDEX IF NOT EXISTS idx_artifacts_tool_args ON artifacts(tool_name, args_hash);
    `);

    // 2. Episodic Memories
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS episodic_memories (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        entry_type TEXT NOT NULL CHECK(entry_type IN ('fact','observation','summary','decision','artifact')),
        content TEXT NOT NULL,
        source_artifact_id TEXT REFERENCES artifacts(id),
        confidence REAL NOT NULL CHECK(confidence >= 0.0 AND confidence <= 1.0),
        embedding BLOB,
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_episodic_memories_session ON episodic_memories(session_id, created_at DESC);
      CREATE VIRTUAL TABLE IF NOT EXISTS episodic_memories_fts USING fts5(
        id UNINDEXED,
        session_id UNINDEXED,
        content
      );
      CREATE TRIGGER IF NOT EXISTS trg_episodic_memories_ai AFTER INSERT ON episodic_memories BEGIN
        DELETE FROM episodic_memories_fts WHERE id = new.id;
        INSERT INTO episodic_memories_fts(id, session_id, content)
        VALUES (new.id, new.session_id, new.content);
      END;
      CREATE TRIGGER IF NOT EXISTS trg_episodic_memories_ad AFTER DELETE ON episodic_memories BEGIN
        DELETE FROM episodic_memories_fts WHERE id = old.id;
      END;
      CREATE TRIGGER IF NOT EXISTS trg_episodic_memories_au AFTER UPDATE ON episodic_memories BEGIN
        DELETE FROM episodic_memories_fts WHERE id = old.id;
        INSERT INTO episodic_memories_fts(id, session_id, content)
        VALUES (new.id, new.session_id, new.content);
      END;
    `);

    // 3. Task State Graph Nodes
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS task_nodes (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        node_type TEXT NOT NULL CHECK(node_type IN ('Goal','Subgoal','Constraint','Fact','Artifact','ToolCall','Observation','Decision','Error')),
        status TEXT NOT NULL CHECK(status IN ('active','completed','pruned','failed')),
        summary TEXT NOT NULL,
        provenance_id TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_task_nodes_session ON task_nodes(session_id, status);
    `);

    // 4. Task State Graph Directed Edges
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS task_edges (
        source_id TEXT NOT NULL REFERENCES task_nodes(id),
        target_id TEXT NOT NULL REFERENCES task_nodes(id),
        relation TEXT NOT NULL CHECK(relation IN ('depends_on','derived_from','produced_by','contradicts','supports','supersedes')),
        PRIMARY KEY (source_id, target_id, relation)
      );
      CREATE INDEX IF NOT EXISTS idx_task_edges_source ON task_edges(source_id);
      CREATE INDEX IF NOT EXISTS idx_task_edges_target ON task_edges(target_id);
    `);

    // 5. Tool Cards
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS tool_cards (
        id TEXT PRIMARY KEY,
        server_name TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        capability_tags TEXT NOT NULL,
        one_line_purpose TEXT NOT NULL,
        compact_signature TEXT NOT NULL,
        full_schema_json TEXT NOT NULL,
        side_effect_level TEXT NOT NULL CHECK(side_effect_level IN ('readonly','write','destructive')),
        embedding BLOB
      );
      CREATE INDEX IF NOT EXISTS idx_tool_cards_tool_name ON tool_cards(tool_name);
      CREATE VIRTUAL TABLE IF NOT EXISTS tool_cards_fts USING fts5(
        id UNINDEXED,
        tool_name,
        capability_tags,
        one_line_purpose
      );
      CREATE TRIGGER IF NOT EXISTS trg_tool_cards_ai AFTER INSERT ON tool_cards BEGIN
        DELETE FROM tool_cards_fts WHERE id = new.id;
        INSERT INTO tool_cards_fts(id, tool_name, capability_tags, one_line_purpose)
        VALUES (new.id, new.tool_name, new.capability_tags, new.one_line_purpose);
      END;
      CREATE TRIGGER IF NOT EXISTS trg_tool_cards_ad AFTER DELETE ON tool_cards BEGIN
        DELETE FROM tool_cards_fts WHERE id = old.id;
      END;
      CREATE TRIGGER IF NOT EXISTS trg_tool_cards_au AFTER UPDATE ON tool_cards BEGIN
        DELETE FROM tool_cards_fts WHERE id = old.id;
        INSERT INTO tool_cards_fts(id, tool_name, capability_tags, one_line_purpose)
        VALUES (new.id, new.tool_name, new.capability_tags, new.one_line_purpose);
      END;
    `);
  }

  /**
   * Inserts or replaces a ToolCard in `tool_cards` and updates `tool_cards_fts`.
   *
   * @param card ToolCard to persist.
   *
   * @security Parameterized statement prevents SQL injection (CWE-89).
   */
  public upsertToolCard(card: ToolCard): void {
    this.upsertToolCards([card]);
  }

  /** Caller must hold the encompassing transaction for both table and index. */
  private upsertToolCardInTransaction(card: ToolCard): void {
    // SECURITY: Parameterized upsert query (CWE-89)
    const stmt = this.db.prepare(`
      INSERT INTO tool_cards (
        id, server_name, tool_name, capability_tags, one_line_purpose,
        compact_signature, full_schema_json, side_effect_level, embedding
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        server_name = excluded.server_name,
        tool_name = excluded.tool_name,
        capability_tags = excluded.capability_tags,
        one_line_purpose = excluded.one_line_purpose,
        compact_signature = excluded.compact_signature,
        full_schema_json = excluded.full_schema_json,
        side_effect_level = excluded.side_effect_level,
        embedding = excluded.embedding;
    `);

    stmt.run(
      card.id,
      card.server_name,
      card.tool_name,
      card.capability_tags,
      card.one_line_purpose,
      card.compact_signature,
      card.full_schema_json,
      card.side_effect_level,
      card.embedding
    );
  }

  /**
   * Batch upserts multiple ToolCards within a single atomic SQLite transaction.
   * Drastically reduces fsyncs and avoids lock contention under concurrent proxy execution.
   */
  public upsertToolCards(cards: ToolCard[]): void {
    if (cards.length === 0) return;
    this.db.exec('BEGIN IMMEDIATE;');
    try {
      for (const card of cards) {
        this.upsertToolCardInTransaction(card);
      }
      this.db.exec('COMMIT;');
    } catch (err) {
      try { this.db.exec('ROLLBACK;'); } catch { /* SQLite may have already rolled back. */ }
      throw err;
    }
  }

  /**
   * Retrieves a ToolCard by ID or fallback `tool_name`.
   */
  public getToolCard(id: string): ToolCard | null {
    // SECURITY: Parameterized query (CWE-89)
    const stmt = this.db.prepare(`
      SELECT id, server_name, tool_name, capability_tags, one_line_purpose,
             compact_signature, full_schema_json, side_effect_level, embedding
      FROM tool_cards WHERE id = ? OR tool_name = ? LIMIT 1;
    `);
    const row = stmt.get(id, id) as unknown as (Record<string, unknown> | undefined);
    if (!row) return null;

    return {
      id: String(row.id),
      server_name: String(row.server_name),
      tool_name: String(row.tool_name),
      capability_tags: String(row.capability_tags),
      one_line_purpose: String(row.one_line_purpose),
      compact_signature: String(row.compact_signature),
      full_schema_json: String(row.full_schema_json),
      side_effect_level: row.side_effect_level as ToolCard['side_effect_level'],
      embedding: row.embedding as Buffer,
    };
  }

  /**
   * Lists all registered ToolCards.
   */
  public listToolCards(): ToolCard[] {
    const stmt = this.db.prepare(`
      SELECT id, server_name, tool_name, capability_tags, one_line_purpose,
             compact_signature, full_schema_json, side_effect_level, embedding
      FROM tool_cards ORDER BY id ASC;
    `);
    const rows = stmt.all() as unknown as Record<string, unknown>[];
    return rows.map((r) => ({
      id: String(r.id),
      server_name: String(r.server_name),
      tool_name: String(r.tool_name),
      capability_tags: String(r.capability_tags),
      one_line_purpose: String(r.one_line_purpose),
      compact_signature: String(r.compact_signature),
      full_schema_json: String(r.full_schema_json),
      side_effect_level: r.side_effect_level as ToolCard['side_effect_level'],
      embedding: r.embedding as Buffer,
    }));
  }

  /**
   * Routes tools via hybrid FTS5 BM25 + vector cosine similarity rank fusion.
   *
   * @param query Search query.
   * @param topK Number of tools to return.
   * @returns Scored tool cards sorted by hybrid score descending.
   */
  public routeTools(query: string, topK: number = 5): ScoredToolCard[] {
    if (topK <= 0) {
      return [];
    }
    const allCards = this.listToolCards();
    if (allCards.length === 0) {
      return [];
    }

    const queryVec = computeDeterministicEmbedding(query);
    const ftsQuery = sanitizeFts5Query(query);

    const bm25Scores = new Map<string, number>();
    if (ftsQuery) {
      try {
        // SECURITY: Parameterized MATCH with sanitized query (CWE-89)
        const ftsStmt = this.db.prepare(`
          SELECT id, -bm25(tool_cards_fts, 2.5, 2.0, 1.0) as rank
          FROM tool_cards_fts
          WHERE tool_cards_fts MATCH ?
          ORDER BY rank DESC
          LIMIT 50;
        `);
        const rows = ftsStmt.all(ftsQuery) as unknown as { id: string; rank: number }[];
        let maxRank = 0;
        for (const row of rows) {
          if (row.rank > maxRank) {
            maxRank = row.rank;
          }
        }
        for (const row of rows) {
          const normalized = maxRank > 1e-12 ? Math.max(0, row.rank / maxRank) : 0;
          bm25Scores.set(row.id, normalized);
        }
      } catch {
        // Ignore FTS syntax errors gracefully
      }
    }

    const qTokens = query.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    const scored: ScoredToolCard[] = [];

    for (const card of allCards) {
      const cardVec = card.embedding && card.embedding.byteLength >= 4
        ? decodeEmbeddingBlob(card.embedding)
        : computeDeterministicEmbedding(`${card.server_name} ${card.tool_name} ${card.capability_tags} ${card.one_line_purpose}`);
      const vectorScore = cosineSimilarity(queryVec, cardVec);
      const bm25Score = bm25Scores.get(card.id) ?? 0.0;

      let tagBoost = 0.0;
      const cardTags = card.capability_tags.toLowerCase().split(/[,\s]+/).filter(Boolean);
      for (const t of qTokens) {
        if (t.length > 2 && cardTags.includes(t)) {
          tagBoost = 1.0;
          break;
        }
      }

      // Hybrid score matching crates/nexus-store: 0.50 * bm25 + 0.35 * vector + 0.15 * tagBoost
      const hybridScore = 0.50 * bm25Score + 0.35 * vectorScore + 0.15 * tagBoost;

      scored.push({
        card,
        score: hybridScore,
        bm25_score: bm25Score,
        vector_score: vectorScore,
      });
    }

    scored.sort((a, b) => b.score - a.score);
    return scored.slice(0, topK);
  }

  /**
   * Returns current counts for all 5 core tables.
   */
  public getStateSummary(): StateSummary {
    const getArtifacts = (): number => {
      const res = this.db.prepare('SELECT count(*) as count FROM artifacts;').get() as unknown as { count: number };
      return res ? Number(res.count) : 0;
    };
    const getEpisodic = (): number => {
      const res = this.db.prepare('SELECT count(*) as count FROM episodic_memories;').get() as unknown as { count: number };
      return res ? Number(res.count) : 0;
    };
    const getTaskNodes = (): number => {
      const res = this.db.prepare('SELECT count(*) as count FROM task_nodes;').get() as unknown as { count: number };
      return res ? Number(res.count) : 0;
    };
    const getTaskEdges = (): number => {
      const res = this.db.prepare('SELECT count(*) as count FROM task_edges;').get() as unknown as { count: number };
      return res ? Number(res.count) : 0;
    };
    const getToolCards = (): number => {
      const res = this.db.prepare('SELECT count(*) as count FROM tool_cards;').get() as unknown as { count: number };
      return res ? Number(res.count) : 0;
    };

    return {
      artifacts: getArtifacts(),
      episodicMemories: getEpisodic(),
      taskNodes: getTaskNodes(),
      taskEdges: getTaskEdges(),
      toolCards: getToolCards(),
    };
  }

  /**
   * Retrieves task graph nodes and directed edges for a session.
   */
  public getTaskGraph(sessionId?: string): { nodes: TaskNodeRow[]; edges: TaskEdgeRow[] } {
    let nodes: TaskNodeRow[] = [];
    if (sessionId !== undefined) {
      // SECURITY: Parameterized query (CWE-89)
      const stmt = this.db.prepare(`
        SELECT id, session_id, node_type, status, summary, provenance_id
        FROM task_nodes WHERE session_id = ? ORDER BY id ASC;
      `);
      nodes = stmt.all(sessionId) as unknown as TaskNodeRow[];
    } else {
      const stmt = this.db.prepare(`
        SELECT id, session_id, node_type, status, summary, provenance_id
        FROM task_nodes ORDER BY id ASC;
      `);
      nodes = stmt.all() as unknown as TaskNodeRow[];
    }

    // A session-scoped inspection must not return other sessions' edges, even
    // for legacy databases that contain cross-session relationships.
    const edges = sessionId !== undefined
      ? this.db.prepare(`
          SELECT e.source_id, e.target_id, e.relation FROM task_edges e
          JOIN task_nodes source ON source.id = e.source_id
          JOIN task_nodes target ON target.id = e.target_id
          WHERE source.session_id = ? AND target.session_id = ?
          ORDER BY e.source_id, e.target_id, e.relation;
        `).all(sessionId, sessionId) as unknown as TaskEdgeRow[]
      : this.db.prepare(`
          SELECT source_id, target_id, relation FROM task_edges
          ORDER BY source_id, target_id, relation;
        `).all() as unknown as TaskEdgeRow[];

    return { nodes, edges };
  }

  /**
   * Retrieves an artifact by its deterministic ID.
   */
  public getArtifact(id: string): ArtifactRow | null {
    // SECURITY: Parameterized query (CWE-89)
    const stmt = this.db.prepare(`
      SELECT id, tool_name, args_hash, raw_payload, byte_size, structure_map, created_at, ttl
      FROM artifacts WHERE id = ? LIMIT 1;
    `);
    const row = stmt.get(id) as unknown as (Record<string, unknown> | undefined);
    if (!row) return null;

    return {
      id: String(row.id),
      tool_name: String(row.tool_name),
      args_hash: String(row.args_hash),
      raw_payload: Buffer.from(row.raw_payload as Uint8Array),
      byte_size: Number(row.byte_size),
      structure_map: String(row.structure_map),
      created_at: Number(row.created_at),
      ttl: row.ttl !== null ? Number(row.ttl) : null,
    };
  }

  /**
   * Inserts an artifact record into `artifacts` table using ON CONFLICT DO UPDATE
   * so existing foreign-key references remain intact (crates/nexus-store parity).
   */
  public insertArtifact(artifact: ArtifactRow): void {
    // SECURITY: Parameterized upsert prevents SQL injection & preserves FK integrity (CWE-89)
    const stmt = this.db.prepare(`
      INSERT INTO artifacts (
        id, tool_name, args_hash, raw_payload, byte_size, structure_map, created_at, ttl
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        tool_name = excluded.tool_name,
        args_hash = excluded.args_hash,
        raw_payload = excluded.raw_payload,
        byte_size = excluded.byte_size,
        structure_map = excluded.structure_map,
        created_at = excluded.created_at,
        ttl = excluded.ttl;
    `);
    stmt.run(
      artifact.id,
      artifact.tool_name,
      artifact.args_hash,
      artifact.raw_payload,
      artifact.byte_size,
      artifact.structure_map,
      artifact.created_at,
      artifact.ttl
    );
  }

  /**
   * Closes the database connection cleanly.
   */
  public close(): void {
    this.db.close();
  }
}
