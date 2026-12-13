# Notes for 2026-12-13_030625Z_explain-outline-mutation_bba883f

## 2026-12-13 03:11 UTC

Reading the results (added 2026-12-13 by the same thread): gate PASS, checked + reached 22 of 23 mutants caught (95.7%; checked 15/16, 13 of them by the very test the outline named; reached 7/7). The one checked miss is Refusal::code in hybrid.rs: a test text contains the word code, so name matching marked it checked although no test calls the method (the known name-matching limitation). The assumed PqSigningKey::fmt also survived (really untested). Each mutant took 0.7-0.9 s: nexus-pq-sign is small, so cargo recompiles only that crate; every caught row lists the failing tests. The recorder's redaction replaced some handles that contain the word key followed by a name (for example PqSigningKey methods) with [REDACTED:secret] in the log and results; the unredacted handles are in marks.json order and in the nexus explain output of 80506193.

## 2026-12-13 03:11 UTC

Correction to the note above: marks.json in results/ is redacted the same way (13 places), so the unredacted handles are only reproducible: run nexus explain 80506193^..80506193 --json at commit 7301dcc0 or later. The redacted strings are function names of crates/nexus-pq-sign/src/mldsa.rs at 80506193 (no secrets).
