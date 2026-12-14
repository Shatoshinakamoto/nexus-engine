# Notes for 2026-12-13_020812Z_front-matter_02a7265

## 2026-12-13 02:08 UTC

Ran on the uncommitted tree that became commit 02a72653 (same code). The 1.5B run was scored before the gate got its own date check (date_written): its 3 'ungrounded' dates were correct dates the older Python date parser missed (19/11/2024, 11 aprile 2025, 14/02/2025); the Rust grounding had accepted them correctly. After these runs the misses of set 1 were inspected, so set 1 is now a development set; the final gate uses a fresh set 2.
