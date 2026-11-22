/**
 * @file tool-persistence.test.ts
 * @description Local SQLite and stdio fixtures validating atomic ToolCard persistence and rollback safety.
 * @security NIST SP 800-53 SI-10, OWASP ASVS L2 V5.3.4, CWE-89, CWE-362.
 */
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import { compileToolCard } from '../src/compiler/tool-card-compiler.js';
import { McpHostPool } from '../src/host/mcp-host-pool.js';
import { SqliteStore } from '../src/store/sqlite-store.js';
import type { McpToolDefinition } from '../src/types.js';

const fixture = resolve(dirname(fileURLToPath(import.meta.url)), 'fixtures/paginated-mcp-stdio.mjs');
const tool = (name: string, purpose: string): McpToolDefinition => ({
  name, one_line_purpose: purpose, inputSchema: { type: 'object', properties: {} },
});

async function database() {
  const dir = await mkdtemp(resolve(tmpdir(), 'nexus-card-atomic-'));
  const file = resolve(dir, 'state.db');
  const store = new SqliteStore(file);
  const raw = new DatabaseSync(file);
  return { dir, store, raw, async close() { raw.close(); store.close(); await rm(dir, { recursive: true, force: true }); } };
}

function ftsRows(db: DatabaseSync) {
  return db.prepare('SELECT id, one_line_purpose FROM tool_cards_fts ORDER BY id').all();
}

// Same trigger behavior used by the Rust schema; no Rust process is run here.
const RUST_STYLE_TRIGGERS = `
  CREATE TRIGGER trg_tool_cards_ai AFTER INSERT ON tool_cards BEGIN
    DELETE FROM tool_cards_fts WHERE id = new.id;
    INSERT INTO tool_cards_fts(id, tool_name, capability_tags, one_line_purpose)
      VALUES (new.id, new.tool_name, new.capability_tags, new.one_line_purpose);
  END;
  CREATE TRIGGER trg_tool_cards_au AFTER UPDATE ON tool_cards BEGIN
    DELETE FROM tool_cards_fts WHERE id = old.id;
    INSERT INTO tool_cards_fts(id, tool_name, capability_tags, one_line_purpose)
      VALUES (new.id, new.tool_name, new.capability_tags, new.one_line_purpose);
  END;
  CREATE TRIGGER trg_tool_cards_ad AFTER DELETE ON tool_cards BEGIN
    DELETE FROM tool_cards_fts WHERE id = old.id;
  END;
`;

describe('atomic tool card persistence', () => {
  for (const triggers of [false, true]) {
    const modeLabel = triggers ? 'with' : 'without';
    it('keeps one consistent FTS row on insert and update ' + modeLabel + ' Rust-style triggers', async () => {
      const test = await database();
      try {
        if (triggers) {
          test.raw.exec(`
            DROP TRIGGER IF EXISTS trg_tool_cards_ai;
            DROP TRIGGER IF EXISTS trg_tool_cards_au;
            DROP TRIGGER IF EXISTS trg_tool_cards_ad;
          `);
          test.raw.exec(RUST_STYLE_TRIGGERS);
        }
        const first = compileToolCard('fixture', tool('read_data', 'originaltoken'));
        const next = compileToolCard('fixture', tool('read_data', 'updatedtoken'));
        test.store.upsertToolCard(first);
        test.store.upsertToolCard(next);
        assert.equal(test.store.getToolCard(first.id)?.one_line_purpose, 'updatedtoken');
        assert.equal(test.store.getToolCard('read_data')?.one_line_purpose, 'updatedtoken');
        assert.deepEqual(ftsRows(test.raw).map(row => [row.id, row.one_line_purpose]), [[first.id, 'updatedtoken']]);
        const search = test.raw.prepare('SELECT id FROM tool_cards_fts WHERE tool_cards_fts MATCH ?');
        assert.equal(search.all('originaltoken').length, 0);
        assert.equal(search.all('updatedtoken').length, 1);
      } finally { await test.close(); }
    });
  }

  it('opens an existing Rust-triggered DB idempotently without duplicate trigger errors', async () => {
    const dir = await mkdtemp(resolve(tmpdir(), 'nexus-card-rust-init-'));
    const file = resolve(dir, 'state.db');
    const bootstrap = new SqliteStore(file);
    bootstrap.close();
    const reopened = new SqliteStore(file);
    try {
      const card = compileToolCard('fixture', tool('ping_tool', 'healthping'));
      reopened.upsertToolCard(card);
      assert.equal(reopened.getToolCard('ping_tool')?.id, card.id);
    } finally {
      reopened.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('rolls back the table and FTS deletion when a later FTS insertion fails', async () => {
    const test = await database();
    try {
      const first = compileToolCard('fixture', tool('read_one', 'oldone'));
      const second = compileToolCard('fixture', tool('read_two', 'oldtwo'));
      test.store.upsertToolCards([first, second]);
      // Replace the index with a constrained table for deterministic fault injection.
      test.raw.exec(`DROP TABLE tool_cards_fts;
        CREATE TABLE tool_cards_fts (id TEXT, tool_name TEXT, capability_tags TEXT,
          one_line_purpose TEXT CHECK(one_line_purpose != 'explode'));
        INSERT INTO tool_cards_fts SELECT id, tool_name, capability_tags, one_line_purpose FROM tool_cards;`);
      const failing = { ...second, one_line_purpose: 'explode' };
      assert.throws(() => test.store.upsertToolCard(failing), /CHECK constraint/);
      assert.equal(test.store.getToolCard(second.id)?.one_line_purpose, 'oldtwo');
      assert.deepEqual(ftsRows(test.raw).map(row => [row.id, row.one_line_purpose]), [[first.id, 'oldone'], [second.id, 'oldtwo']]);
      assert.throws(() => test.store.upsertToolCards([{ ...first, one_line_purpose: 'newone' }, failing]), /CHECK constraint/);
      assert.equal(test.store.getToolCard(first.id)?.one_line_purpose, 'oldone');
      assert.equal(test.store.getToolCard(second.id)?.one_line_purpose, 'oldtwo');
      assert.deepEqual(ftsRows(test.raw).map(row => [row.id, row.one_line_purpose]), [[first.id, 'oldone'], [second.id, 'oldtwo']]);
    } finally { await test.close(); }
  });

  it('preserves the original error and remains usable after an automatic SQLite rollback', async () => {
    const test = await database();
    try {
      const first = compileToolCard('fixture', tool('read_one', 'original'));
      const second = compileToolCard('fixture', tool('read_two', 'later'));
      test.store.upsertToolCard(first);
      test.raw.exec(`CREATE TRIGGER rollback_card BEFORE INSERT ON tool_cards
        WHEN NEW.id = 'fixture:read_two' BEGIN SELECT RAISE(ROLLBACK, 'injected rollback'); END;`);
      assert.throws(() => test.store.upsertToolCards([{ ...first, one_line_purpose: 'changed' }, second]), /injected rollback/);
      assert.equal(test.store.getToolCard(first.id)?.one_line_purpose, 'original');
      assert.equal(test.store.getToolCard(second.id), null);
      assert.deepEqual(ftsRows(test.raw).map(row => [row.id, row.one_line_purpose]), [[first.id, 'original']]);
      test.raw.exec('DROP TRIGGER rollback_card;');
      test.store.upsertToolCard(second);
      assert.equal(test.store.getToolCard(second.id)?.one_line_purpose, 'later');
    } finally { await test.close(); }
  });

  it('does not publish a new direct server if its first batch fails validation', async () => {
    const test = await database();
    const pool = new McpHostPool(test.store, { allowedServers: ['fixture'], allowedTools: ['fixture:read_one', 'fixture:read_two'] });
    try {
      const invalid: McpToolDefinition = { name: 'read_two', inputSchema: {
        type: 'object', properties: { value: { type: 'string', format: 'unsupported-fixture-format' } },
      } };
      assert.throws(() => pool.registerToolsDirect('fixture', [tool('read_one', 'original'), invalid]), /schema/i);
      assert.deepEqual(pool.listTools(), []);
      assert.deepEqual(pool.serverStatuses(), []);
      assert.equal(test.store.getToolCard('fixture:read_one'), null);
      assert.equal(ftsRows(test.raw).length, 0);
    } finally { await pool.close(); await test.close(); }
  });

  it('does not mutate direct registries if validation or persistence fails mid-batch', async () => {
    const test = await database();
    const pool = new McpHostPool(test.store, { allowedServers: ['fixture'], allowedTools: ['fixture:read_one', 'fixture:read_two'] });
    try {
      pool.registerToolsDirect('fixture', [tool('read_one', 'original')]);
      const invalid: McpToolDefinition = { name: 'read_two', inputSchema: {
        type: 'object', properties: { value: { type: 'string', format: 'unsupported-fixture-format' } },
      } };
      assert.throws(() => pool.registerToolsDirect('fixture', [tool('read_one', 'changed'), invalid]), /schema/i);
      assert.equal(pool.listTools()[0]?.one_line_purpose, 'original');
      assert.equal(test.store.getToolCard('fixture:read_one')?.one_line_purpose, 'original');
      assert.equal(test.store.getToolCard('fixture:read_two'), null);
      test.raw.exec(`CREATE TRIGGER fail_card BEFORE INSERT ON tool_cards
        WHEN NEW.id = 'fixture:read_two' BEGIN SELECT RAISE(ABORT, 'injected card failure'); END;`);
      assert.throws(() => pool.registerToolsDirect('fixture', [tool('read_one', 'changed'), tool('read_two', 'new')]), /injected card failure/);
      assert.equal(pool.listTools()[0]?.one_line_purpose, 'original');
      assert.equal(test.store.getToolCard('fixture:read_one')?.one_line_purpose, 'original');
      assert.equal(test.store.getToolCard('fixture:read_two'), null);
      assert.deepEqual(ftsRows(test.raw).map(row => [row.id, row.one_line_purpose]), [['fixture:read_one', 'original']]);
    } finally { await pool.close(); await test.close(); }
  });

  it('rolls back a paginated live discovery when persistence fails, and permits an explicit retry', async () => {
    const test = await database();
    const old = compileToolCard('paged', tool('echo_read', 'prior'));
    test.store.upsertToolCard(old);
    test.raw.exec(`CREATE TRIGGER fail_second BEFORE INSERT ON tool_cards
      WHEN NEW.id = 'paged:write_large' BEGIN SELECT RAISE(ABORT, 'injected card failure'); END;`);
    const pool = new McpHostPool(test.store, { allowedServers: ['paged'], allowedTools: ['paged:echo_read', 'paged:write_large'] });
    pool.registerServer('paged', { type: 'stdio', command: process.execPath, args: [fixture], env: {
      NEXUS_PAGED_MODE: 'valid', NEXUS_PAGED_MARKER: resolve(test.dir, 'writes'),
    } });
    try {
      await assert.rejects(pool.connectServer('paged'), /injected card failure/);
      assert.deepEqual(pool.listTools(), []);
      assert.equal(pool.isReady(), false);
      assert.equal(test.store.getToolCard('paged:echo_read')?.one_line_purpose, 'prior');
      assert.equal(test.store.getToolCard('paged:write_large'), null);
      assert.deepEqual(ftsRows(test.raw).map(row => [row.id, row.one_line_purpose]), [['paged:echo_read', 'prior']]);
      test.raw.exec('DROP TRIGGER fail_second;');
      const cards = await pool.connectServer('paged');
      assert.deepEqual(cards.map(card => card.id), ['paged:echo_read', 'paged:write_large']);
      assert.equal(pool.isReady(), true);
      assert.equal(test.store.listToolCards().length, 2);
      assert.equal(ftsRows(test.raw).length, 2);
    } finally { await pool.close(); await test.close(); }
  });
});
