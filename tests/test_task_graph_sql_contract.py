"""Exercise task graph SQL text against SQLite; does not replace Rust/E2E tests."""
from __future__ import annotations

import re
import sqlite3
import unittest
from pathlib import Path

SOURCE = (Path(__file__).resolve().parents[1] / 'crates/nexus-store/src/lib.rs').read_text(encoding='utf-8')


def sql_between(prefix: str, suffix: str) -> str:
    match = re.search(r'"(' + re.escape(prefix) + r'.*?' + re.escape(suffix) + r')"', SOURCE, re.DOTALL)
    if not match:
        raise AssertionError(f'production SQL not found: {prefix}')
    return match.group(1)


UPSERT = sql_between('INSERT INTO task_nodes (id, session_id, node_type, status, summary, provenance_id)',
                     'AND task_nodes.node_type = excluded.node_type')
PRUNE = sql_between("UPDATE task_nodes SET status = 'pruned'", 'UNION SELECT target_id FROM task_edges WHERE source_id = ?2\n             )')


class TaskGraphSqlContractTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.db.executescript('''
        PRAGMA foreign_keys=ON;
        CREATE TABLE task_nodes(id TEXT PRIMARY KEY, session_id TEXT NOT NULL, node_type TEXT NOT NULL,
                                status TEXT NOT NULL, summary TEXT NOT NULL, provenance_id TEXT);
        CREATE TABLE task_edges(source_id TEXT NOT NULL REFERENCES task_nodes(id),
                                target_id TEXT NOT NULL REFERENCES task_nodes(id),
                                relation TEXT NOT NULL, PRIMARY KEY(source_id,target_id,relation));
        ''')

    def tearDown(self):
        self.db.close()

    def upsert(self, id, session, kind, status='active', summary='original'):
        return self.db.execute(UPSERT, (id, session, kind, status, summary, None)).rowcount

    def test_conditional_upsert_prevents_cross_session_and_type_changes(self):
        self.assertEqual(self.upsert('shared', 'a', 'Subgoal'), 1)
        self.assertEqual(self.upsert('shared', 'b', 'Subgoal', summary='stolen'), 0)
        self.assertEqual(self.upsert('shared', 'a', 'Goal', summary='changed type'), 0)
        self.assertEqual(self.db.execute('SELECT session_id, node_type, summary FROM task_nodes').fetchone(),
                         ('a', 'Subgoal', 'original'))
        self.assertEqual(self.upsert('shared', 'a', 'Subgoal', 'completed', 'updated'), 1)
        self.assertEqual(self.db.execute('SELECT status, summary FROM task_nodes').fetchone(), ('completed', 'updated'))

    def test_pruning_is_session_scoped_even_with_legacy_cross_session_edge(self):
        self.upsert('sub', 'a', 'Subgoal')
        self.upsert('local', 'a', 'ToolCall')
        self.upsert('foreign', 'b', 'Observation')
        self.db.executemany('INSERT INTO task_edges VALUES (?, ?, ?)', [('local', 'sub', 'depends_on'),
                                                                       ('foreign', 'sub', 'depends_on')])
        self.db.execute(PRUNE, ('a', 'sub'))
        states = dict(self.db.execute('SELECT id, status FROM task_nodes'))
        self.assertEqual(states['local'], 'pruned')
        self.assertEqual(states['foreign'], 'active')

    def test_sqlite_transaction_rolls_back_subgoal_and_pruning_on_insert_failure(self):
        self.upsert('sub', 'a', 'Subgoal')
        self.upsert('tool', 'a', 'ToolCall')
        self.db.execute("INSERT INTO task_edges VALUES ('tool', 'sub', 'depends_on')")
        self.db.execute("CREATE TRIGGER fail_fact BEFORE INSERT ON task_nodes WHEN new.id = 'fact:sub' BEGIN SELECT RAISE(ABORT, 'fixture'); END")
        self.db.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db:
                self.upsert('sub', 'a', 'Subgoal', 'completed', 'new')
                self.db.execute(PRUNE, ('a', 'sub'))
                self.upsert('fact:sub', 'a', 'Fact', 'completed', 'new')
        states = {id: (status, summary) for id, status, summary in self.db.execute('SELECT id, status, summary FROM task_nodes')}
        self.assertEqual(states, {'sub': ('active', 'original'), 'tool': ('active', 'original')})


if __name__ == '__main__':
    unittest.main()
