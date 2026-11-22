"""Exercise extracted Rust SQLite SQL; not a Rust or cross-process test."""
import re
import sqlite3
import unittest
from pathlib import Path

SOURCE = (Path(__file__).resolve().parents[1] / 'crates/nexus-store/src/lib.rs').read_text(encoding='utf-8')
SCHEMA = re.search(r'(CREATE TABLE IF NOT EXISTS tool_cards \(.*?CREATE TRIGGER IF NOT EXISTS trg_tool_cards_au.*?\n            END;)', SOURCE, re.S).group(1)
UPSERT = re.search(r'"(INSERT INTO tool_cards \(id, server_name, tool_name, capability_tags, one_line_purpose, compact_signature, full_schema_json, side_effect_level, embedding\).*?embedding = excluded.embedding)"', SOURCE, re.S).group(1)


def row(id, purpose):
    return (id, 'server', id, 'batch', purpose, '()', '{}', 'readonly', None)


class ToolCardBatchSqlContractTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.db.executescript(SCHEMA)
        self.db.execute(UPSERT, row('first', 'oldword'))
        self.db.commit()

    def tearDown(self):
        self.db.close()

    def test_mid_batch_failure_rolls_back_upsert_and_fts_then_retry(self):
        self.db.execute("CREATE TRIGGER fail_batch BEFORE INSERT ON tool_cards WHEN new.id = 'second' BEGIN SELECT RAISE(ABORT, 'fixture'); END")
        self.db.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db:
                self.db.execute('BEGIN IMMEDIATE')
                self.db.execute(UPSERT, row('first', 'newword'))
                self.db.execute(UPSERT, row('second', 'otherword'))
        self.assertEqual(self.db.execute('SELECT id, one_line_purpose FROM tool_cards').fetchall(), [('first', 'oldword')])
        self.assertEqual(self.db.execute("SELECT id FROM tool_cards_fts WHERE tool_cards_fts MATCH 'oldword'").fetchall(), [('first',)])
        self.assertEqual(self.db.execute("SELECT id FROM tool_cards_fts WHERE tool_cards_fts MATCH 'newword'").fetchall(), [])
        self.db.execute('DROP TRIGGER fail_batch')
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            self.db.execute(UPSERT, row('first', 'newword'))
            self.db.execute(UPSERT, row('second', 'otherword'))
        self.assertEqual(self.db.execute('SELECT count(*) FROM tool_cards').fetchone()[0], 2)
        self.assertEqual(self.db.execute("SELECT id FROM tool_cards_fts WHERE tool_cards_fts MATCH 'newword'").fetchall(), [('first',)])
        self.assertEqual(self.db.execute("SELECT id FROM tool_cards_fts WHERE tool_cards_fts MATCH 'oldword'").fetchall(), [])


if __name__ == '__main__':
    unittest.main()
