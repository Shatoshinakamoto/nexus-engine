"""Exercise actual artifact UPSERT with SQLite failures; not a proxy or Rust test."""
from __future__ import annotations

import re
import sqlite3
import unittest
from pathlib import Path

SOURCE = (Path(__file__).resolve().parents[1] / "crates/nexus-store/src/lib.rs").read_text(encoding="utf-8")
match = re.search(
    r'"(INSERT INTO artifacts \(id, tool_name, args_hash, raw_payload, byte_size, structure_map, created_at, ttl\).*?ttl = excluded.ttl)"',
    SOURCE,
    re.DOTALL,
)
if not match:
    raise AssertionError("production artifact UPSERT not found")
UPSERT = match.group(1)


class ArtifactStorageFailureFixtureTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("""CREATE TABLE artifacts (
            id TEXT PRIMARY KEY, tool_name TEXT NOT NULL, args_hash TEXT NOT NULL,
            raw_payload BLOB NOT NULL, byte_size INTEGER NOT NULL CHECK(byte_size >= 0),
            structure_map TEXT NOT NULL, created_at INTEGER NOT NULL, ttl INTEGER
        )""")

    def tearDown(self):
        self.db.close()

    def insert(self, payload):
        self.db.execute(UPSERT, ("artifact", "tool", "hash", payload, len(payload), "{}", 1, None))

    def test_insert_failure_and_recovery(self):
        self.db.execute("CREATE TRIGGER fail_insert BEFORE INSERT ON artifacts BEGIN SELECT RAISE(ABORT, 'injected'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.insert(b"must not persist")
        self.assertEqual(self.db.execute("SELECT count(*) FROM artifacts").fetchone()[0], 0)
        self.db.execute("DROP TRIGGER fail_insert")
        self.insert(b"recovered")
        self.assertEqual(self.db.execute("SELECT raw_payload FROM artifacts").fetchone()[0], b"recovered")

    def test_update_failure_preserves_preexisting_artifact(self):
        self.insert(b"original")
        self.db.execute("CREATE TRIGGER fail_update BEFORE UPDATE ON artifacts BEGIN SELECT RAISE(ABORT, 'injected'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.insert(b"replacement")
        self.assertEqual(self.db.execute("SELECT raw_payload FROM artifacts").fetchone()[0], b"original")


if __name__ == "__main__":
    unittest.main()
