"""Execute Rust-store SQL against SQLite, not a substitute for Rust/proxy tests."""
import re
import sqlite3
import unittest
from pathlib import Path

SOURCE = (Path(__file__).resolve().parents[1] / 'crates/nexus-store/src/lib.rs').read_text(encoding='utf-8')
match = re.search(r'"(INSERT INTO episodic_memories \(id, session_id, entry_type, content, source_artifact_id, confidence, embedding, created_at\).*?WHERE episodic_memories\.session_id = excluded\.session_id)"', SOURCE, re.DOTALL)
if not match:
    raise AssertionError('session-guarded memory UPSERT not found')
UPSERT = match.group(1)


class MemorySessionSqlContractTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.db.executescript('''
            CREATE TABLE episodic_memories(id TEXT PRIMARY KEY, session_id TEXT NOT NULL,
                entry_type TEXT NOT NULL, content TEXT NOT NULL, source_artifact_id TEXT,
                confidence REAL NOT NULL, embedding BLOB, created_at INTEGER NOT NULL);
            CREATE VIRTUAL TABLE episodic_memories_fts USING fts5(id UNINDEXED, session_id UNINDEXED, content);
            CREATE TRIGGER ai AFTER INSERT ON episodic_memories BEGIN
                INSERT INTO episodic_memories_fts(id, session_id, content) VALUES (new.id, new.session_id, new.content);
            END;
            CREATE TRIGGER au AFTER UPDATE ON episodic_memories BEGIN
                DELETE FROM episodic_memories_fts WHERE id = old.id;
                INSERT INTO episodic_memories_fts(id, session_id, content) VALUES (new.id, new.session_id, new.content);
            END;
        ''')

    def tearDown(self):
        self.db.close()

    def upsert(self, session, content):
        return self.db.execute(UPSERT, ('id', session, 'fact', content, None, 1.0, None, 1)).rowcount

    def test_collision_preserves_original_and_fts_same_session_updates(self):
        self.assertEqual(self.upsert('a', 'original kiwi'), 1)
        self.assertEqual(self.upsert('b', 'hijacked kiwi'), 0)
        self.assertEqual(self.db.execute('SELECT session_id, content FROM episodic_memories').fetchall(), [('a', 'original kiwi')])
        self.assertEqual(self.db.execute('SELECT session_id, content FROM episodic_memories_fts WHERE episodic_memories_fts MATCH ?', ('original',)).fetchall(), [('a', 'original kiwi')])
        self.assertEqual(self.db.execute('SELECT count(*) FROM episodic_memories_fts WHERE episodic_memories_fts MATCH ?', ('hijacked',)).fetchone()[0], 0)
        self.assertEqual(self.upsert('a', 'updated kiwi'), 1)
        self.assertEqual(self.db.execute('SELECT session_id, content FROM episodic_memories_fts WHERE episodic_memories_fts MATCH ?', ('updated',)).fetchall(), [('a', 'updated kiwi')])
        self.assertEqual(self.db.execute('SELECT count(*) FROM episodic_memories_fts WHERE episodic_memories_fts MATCH ?', ('original',)).fetchone()[0], 0)


if __name__ == '__main__':
    unittest.main()
