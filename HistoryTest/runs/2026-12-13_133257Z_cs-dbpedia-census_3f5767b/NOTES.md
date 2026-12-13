# Notes for 2026-12-13_133257Z_cs-dbpedia-census_3f5767b

## 2026-12-13 13:33 UTC

Scratch digests (not committed, CC BY-SA): census corpus jsonl sha256 302053faea98b6833ec09ddec5662a38f62d2891360c2ce750848762b908455e (240,942 docs, DBpedia CSVs HF DeveloperOats/DBPedia_Classes rev 4d0aa96069f24063697e4df63b95be78d3f7fb7d); catdb sha256 723b539e027cb72e83b658906f22b972114512db9f6d0341c32f3f43284e2260 (793,731,072 bytes, 1,889 s build). Analysis: the 3 refused turns pass with the broad screen off, so the broad screen (not the locked core) refused them; the refusal carried the locked rule's name ms-child-safety-block, which hid that. The locked core alone refuses 102 of 240,942 docs (0.04%, encyclopedia text on crimes/legal cases etc.); the broad screen adds ~800. Fix in this change: broad-only refusals are named ms-child-safety-broad-screen (not locked), and the catdb chat context leaves out refused passages (runs 132022Z on, 132639Z off: 100/100 answered).
