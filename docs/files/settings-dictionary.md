# Settings dictionaries v1 and v2 (`claude-rust/core/src/settings_dict/`)

**What:** a frozen 16,659-byte text that both sides of a settings code already have. Codecs 2 (DEFLATE preset
dictionary) and 3 (context mixing) are primed with it, so common settings text (the standard CLAUDE.md security
instructions, config key names, connection kinds) costs almost nothing in a code. Compiled into the binary with
`include_bytes!`; read by `settings_pack.rs` and `settings_cm.rs` only.

**Pinned:** SHA-256 `4f4b673731dbf232fe4ca9d4175d495bf48cd58b320ebec266906e684855e18e`, checked by the unit test
`settings_pack::tests::dictionary_is_frozen`. Packed headers name it as dictionary id `1`.

**Added:** 2026-12-07 by the thread "Add project settings export and share codes" (owner asked for the smallest
possible codes). Measured effect: S1 1,703 B -> 445 B with DEFLATE + dictionary (869 B without), -> 370 B with
context mixing ([bench run](../../HistoryTest/runs/2026-12-07_052401Z_claude-rust-settings-bench_6b7d4a5/RUN.md)).

**Line ends:** the dictionaries have LF line ends. `.gitattributes` keeps the files at LF in every checkout, and
`settings_pack.rs` removes the carriage return of a CRLF line end while the program is compiled, so a program built on
Windows makes and opens the same codes (test `settings_pack::tests::a_crlf_checkout_gives_the_same_dictionary`).

## Contents (in order)

| Part | Why it is there |
|---|---|
| The nexus-engine `CLAUDE.md` secure development standards text | The most common long project instruction in this owner's projects; codes that carry it shrink by ~90%. |
| Vocabulary of settings keys, section names, connection kinds, connector names, model ids | Short JSON keys and values that appear in almost every bundle. |
| Canonical JSON of the default desktop config | Exported desktop settings repeat most of it. |

No secrets, personal data, private hosts or machine names are in it (checked with gitleaks 8.30.1 on
2026-12-07: no findings).

## v2 (`v2.txt`, dictionary id `2`)

**Pinned:** 19,124 bytes, SHA-256 `3aa4ecbef209628489c97b2c61c70ee8a2f2c86e367c3fc532f0089008cb2cdb`, checked by
`settings_pack::tests::dictionary_v2_is_frozen_and_v1_codes_still_open`. **Added:** 2026-12-07, same thread, after a
benchmark showed a gain ([bench run](../../HistoryTest/runs/2026-12-07_074626Z_settings-dict-v2-bench_0a06c74/RUN.md)):
held-out P2P-AI-IDE instructions 2,952 -> 2,401 characters; small bundles unchanged.

| Part | Why it is there |
|---|---|
| The P2P-AI `CLAUDE.md` additions (test archive rules, §9) and common project-memory words, placed **first** | Text that P2P-AI-family projects carry; placing it after v1 made small bundles 2.5-4% worse, in front it costs nothing. |
| The whole v1 text after it | So everything v1 compresses well still compresses well. |

The packer tries v1 and v2 and keeps the smaller, so v2 never makes a code longer. Old v1 codes still open.
Checked with gitleaks 8.30.1 on 2026-12-07: no findings.

## Changing it

**Never edit v1 or v2.** Every code made with it would decode to different bytes (the SHA-256 check then refuses it).
To improve it, add `v3.txt`, give it dictionary id `3`, keep v1 and v2 readable, measure it first with `nexus-settings bench --dict FILE`, and update the pinned-hash test. A new
version should be reviewed for private content before commit, because it ships inside every binary.

Risks: a dictionary that holds private text would publish it; a changed dictionary breaks every old code.
