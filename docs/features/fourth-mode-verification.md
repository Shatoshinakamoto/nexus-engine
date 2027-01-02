# Fourth mode capability verification (FM-V)

Status 2026-12-26: **2,239 done, 14,407 partial, 214 open of 16,860** fourth mode capabilities (CAP ids).

| Mark | Meaning | What it needs |
|---|---|---|
| `[x]` done | A person can use it | a passing archived test, and an entry under `reached` in the reach file |
| `[~]` partial | The code exists and passes its test, but only tests run it, or only a part of the promise is reached | a passing archived test |
| `[ ]` open | Not verified | - |

Until 2026-12-26 every capability with a passing test was ticked as done (16,619). The
[reach audit](../qa/fourth-mode-reach-audit-2026-12-26.md) showed that 14,360 of them are used by nothing a person can open
or call, and 23 only in part. The owner decided on 2026-12-26: these are partial, the total stays 16,860, and finishing
means connecting the repeat copies too. Older pages that say "N ids ticked" count test evidence, not done capabilities.

## 1. Overview

The fourth mode encyclopedia
([`docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md`](../track2/fourth-mode-500-plus-capabilities-encyclopedia.md))
lists 16,860 planned capabilities. The 2026-11-29 mock audit (MA-01) reset every earlier tick because none was backed
by a real run. FM-V gives a CAP id evidence only when a named Rust test checks what that capability's title promises,
and an archived `HistoryTest` run shows that test passing.

## 2. How it works

```mermaid
flowchart LR
  T[contract tests<br/>first doc line = CAP ids] --> R[HistoryTest run<br/>Verdict: pass + 'test X ... ok']
  R --> S[scripts/fourth_mode_cap_evidence.py]
  T --> S
  S --> J[docs/track2/fourth-mode-cap-evidence.json]
  H[docs/track2/fourth-mode-cap-reach.json<br/>edited by hand] --> S
  S --> E[encyclopedia .md/.txt marks]
  J --> V[scripts/verify-fourth-mode-checklist.py<br/>fails on any wrong mark or total]
  H --> RT
  J --> RT[runtime: include_str! both files<br/>receipts + checklist route]
```

- **Contract tests:** `crates/nexus-ollama/tests/fourth_mode_cap_contracts.rs` (13 tests: SafeTensors-NX, Cell-Major,
  Super-Weights, Matryoshka, Neural RAID, `.nxm` v2 Merkle root, ZBS, FWHT, CAT, waterfall) (14 with CAP-028 segment encryption),
  `crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs` (35 tests: Domains II to XIII, the safeguards, and the
  Domain XIV state and dataset routes over HTTP with the management token) and
  `crates/nexus-proxy/tests/fourth_mode_cap_contracts.rs` (CAP-541 artifact slices over HTTP, CAP-323 arithmetic
  against a direct tree evaluation) and `crates/nexus-airlock/tests/fourth_mode_cap_contracts.rs` (CAP-441 binary
  interception over real Pillow-encoded image files).
- **Id rule:** the first `///` line of each test names only the CAP ids it fully verifies. Ids the test only touches
  go on a `/// (Related, NOT verified by this test: ...)` line and are never ticked. A test may verify no id.
- **Evidence script:** `python3 -I scripts/fourth_mode_cap_evidence.py --run HistoryTest/runs/<run>` reads the
  test files, requires `## Verdict: pass` in the run's `RUN.md` and an `ok` line for each test in its logs, then
  writes the evidence JSON and the marks. `--marks` instead of `--run` only writes the marks again. `--check` only
  reports drift.
- **Reach file:** [`fourth-mode-cap-reach.json`](../track2/fourth-mode-cap-reach.json), edited by hand. `reached` maps an id,
  or a range `CAP-521..CAP-560`, to one sentence that says what a person uses and which test goes that way. `partly` does
  the same for ids where only a part is reached; it changes no mark, it says what is missing. A route that only runs one
  grid cell on demand does not count. An id in a range without evidence stays open.
- **Runtime:** `fourth_mode_domains::contract_verified_capabilities()` embeds the evidence JSON at build time.
  Every `CapabilityExecutionReceipt` carries `contract_verified` and `evidence_run`, and
  `in_use` says whether a shipped program reaches it. `GET /v1/nexus/capabilities/checklist` reports `done`, `done_ids` and
  `partial`, and for the test evidence `individually_verified`, `individually_verified_ids` and the status
  `CATALOGED_SOME_CONTRACT_VERIFIED`.

## 3. How it is secure

- **No false claims (NIST SSDF PW.8, SA-11):** a mark needs a passing archived run; `verify-fourth-mode-checklist.py` (in CI)
  fails on any mark that the evidence and reach files do not allow, and when a page quotes other totals.
- **Fail closed:** if the embedded JSON does not parse, the runtime reports zero verified capabilities.
- **Defects found and fixed by the tests** (see [`SECURITY-LOG.md`](../SECURITY-LOG.md), 2026-12-07 entry):
  `.nxm` v2 global Merkle root never checked (CWE-345), bitemporal row MAC field-boundary collision (CWE-345),
  `BigRat64` overflow on `i64::MIN` (CWE-190), unbounded SAT search (CWE-400), "MZ" read as PE without the
  `PE\0\0` header (CWE-125 risk on later parsing), Trojan Source filter missing U+061C (CVE-2021-42574 class), ANSI
  escape sequences printed into the PTY grid (CWE-150), secret scrubber over-redacting ordinary words.

## 4. How to use it

```bash
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
python3 -I scripts/history_test.py run --area fourth-mode-caps --kind unit --machine cloud --by <who> \
  --title "Fourth mode contract tests" --what "..." --how "..." --reproduce "..." -- \
  bash -c 'cargo test -p nexus-ollama --test fourth_mode_cap_contracts && cargo test -p nexus-runtime --test fourth_mode_cap_contracts && cargo test -p nexus-proxy --test fourth_mode_cap_contracts'
python3 -I scripts/fourth_mode_cap_evidence.py --run HistoryTest/runs/<new run>
python3 -I scripts/verify-fourth-mode-checklist.py
```

To add a capability: write a test whose first doc line names the CAP id, make it check the whole promise of that
CAP's title, commit, archive a run at that commit, then run the evidence script. The capability is then partial. To make it
done, connect it to something a person can use, let a test go through that way, add the id to the reach file, and run
`python3 -I scripts/fourth_mode_cap_evidence.py --marks` and `python3 -I scripts/master-roadmap-inventory.py`.

## 5. Dependencies

No new crates. The runtime uses the existing `serde_json`; the script uses only the Python standard library.

## 6. Limitations and known risks

- Contract level means the primitive behaves as its title says on test inputs; it is not a benchmark or a
  production-scale claim. Domain XIV has one verified id (CAP-541). The state routes (CAP-527..529) are tested over HTTP but their
  titles also promise KV-cache anchors, SQLite savepoints and sub-millisecond forks, which are not built, so they
  stay unticked. Many planned Domain XIV endpoints do not exist yet.
- CAP-1861 onward are combinatorial expansions; most can only be verified through the base capabilities they
  combine.

## 7. Troubleshooting

- `verify-fourth-mode-checklist.py` fails: a mark does not fit the two files, or a page quotes an old total. The message
  names the command or the page.
- The evidence script refuses a run: the run's verdict is not `pass`, or a test named in the files has no `ok` line.

## 8. Test evidence

- [`HistoryTest/runs/2026-12-08_052244Z_fourth-mode-caps_7686534`](../../HistoryTest/runs/2026-12-08_052244Z_fourth-mode-caps_7686534) (every TEST_FILES file except the real-model file, 1,580 tests, 10,655 ids; adds CAP-114 live 3D neural firing view)
- [`HistoryTest/runs/2026-12-08_051100Z_fourth-mode-caps_af97520`](../../HistoryTest/runs/2026-12-08_051100Z_fourth-mode-caps_af97520) (every TEST_FILES file, all 10,812 ids in one run; lead thread: XI base ids 405-440 except 435 + XIV 530-533, 546, 547, 549, 551, 557, 558)
- [`HistoryTest/runs/2026-12-12_124948Z_fourth-mode-caps_3159c43`](../../HistoryTest/runs/2026-12-12_124948Z_fourth-mode-caps_3159c43) (targeted: `fourth_mode_mesh_deep.rs` 118 ok, 5 GPU cells ignored; adds 8 Domain VI ids: Noise transport column 3, stream form)
- [`HistoryTest/runs/2026-12-12_123749Z_fourth-mode-caps_05559b8`](../../HistoryTest/runs/2026-12-12_123749Z_fourth-mode-caps_05559b8) (targeted: `fourth_mode_mesh_deep.rs` 117 tests + `fourth_mode_mesh_zk.rs` in --release --features zk; adds 33 Domain VI ids: CAP-225 and deep-grid column 1 for topics 0, 1, 2, 4)
- [`HistoryTest/runs/2026-12-08_050524Z_fourth-mode-caps_6e7b9a4`](../../HistoryTest/runs/2026-12-08_050524Z_fourth-mode-caps_6e7b9a4) (every TEST_FILES file except the real-model file, 1,526 tests pass; adds Domain VI deep columns 2, 12, 13; 10784 after merging main)
- [`HistoryTest/runs/2026-12-08_051826Z_fourth-mode-caps_9a01d0f`](../../HistoryTest/runs/2026-12-08_051826Z_fourth-mode-caps_9a01d0f) (targeted: tests/fourth_mode_xiv_api.rs 6/6 + dialect/api_surface regressions; Domain XIV CAP-544, 550, 552, 554, 559, 560)
- [`HistoryTest/runs/2026-12-08_045228Z_fourth-mode-caps_03ca40c`](../../HistoryTest/runs/2026-12-08_045228Z_fourth-mode-caps_03ca40c) (every TEST_FILES file except the real-model file, 1,305 tests, 8,668 ids; III-V deep grids CAP-3861..6860 (2,880 ids, 24 columns per cell, column 16 GPU open) and CAP-200)
- [`HistoryTest/runs/2026-12-08_045303Z_fourth-mode-caps_7bd2bda`](../../HistoryTest/runs/2026-12-08_045303Z_fourth-mode-caps_7bd2bda) (every TEST_FILES file; adds Domain VII deep-grid columns 2, 12, 13 (120 ids), see [`docs/features/sqlite-nx.md`](./sqlite-nx.md))
- [`HistoryTest/runs/2026-12-08_044355Z_fourth-mode-caps_6995c35`](../../HistoryTest/runs/2026-12-08_044355Z_fourth-mode-caps_6995c35) (every TEST_FILES file plus nexus-fm-sys, 954 tests, 3,049 ids; adds deep grids Domains 1-2 and grid B 901..932)
- [`HistoryTest/runs/2026-12-08_042241Z_fourth-mode-caps_0b8f2c3`](../../HistoryTest/runs/2026-12-08_042241Z_fourth-mode-caps_0b8f2c3) (every TEST_FILES file at its commit, 5,611 ids in one run, real-model file in --release with pinned models; adds Domain VII telemetry rows CAP-1286..1293 and deep grid CAP-7861..8860 (840 ids), see [`docs/features/sqlite-nx.md`](./sqlite-nx.md))
- [`HistoryTest/runs/2026-12-08_043206Z_fourth-mode-caps_05ad163`](../../HistoryTest/runs/2026-12-08_043206Z_fourth-mode-caps_05ad163) (every TEST_FILES file, all 4,939 ids in one run; XII-XIII deep rows with io_uring prefetch column (24 columns per cell))
- [`HistoryTest/runs/2026-12-08_043206Z_fourth-mode-caps_05ad163`](../../HistoryTest/runs/2026-12-08_043206Z_fourth-mode-caps_05ad163) (every TEST_FILES file, all 4,939 ids in one run; XII-XIII deep rows with io_uring prefetch column (24 columns per cell))
- [`HistoryTest/runs/2026-12-08_042939Z_fourth-mode-caps_be269b4`](../../HistoryTest/runs/2026-12-08_042939Z_fourth-mode-caps_be269b4) (31 TEST_FILES, real-model file excluded; 4761 ids in one run, 1003 tests pass; adds the Domain VI deep grid CAP-6861..7860 and CAP-215; 4867 after merging main)
- [`HistoryTest/runs/2026-12-08_042229Z_fourth-mode-caps_b5ce6e6`](../../HistoryTest/runs/2026-12-08_042229Z_fourth-mode-caps_b5ce6e6) (every TEST_FILES file except fourth_mode_ix_x_real (needs real model weights), 970 tests pass, 4,090 ids in one run; adds 221 Domain III-V ids: core CAP-098..196 closures and every III-V profile row CAP-938..1168; CAP-114 removed from the map by hand because its title promises the desktop 3D firing view, which is not built)
- [`HistoryTest/runs/2026-12-08_040301Z_fourth-mode-caps_ecc1027`](../../HistoryTest/runs/2026-12-08_040301Z_fourth-mode-caps_ecc1027) (every TEST_FILES file, all 3,870 ids in one run; XII-XIII deep-expansion rows: 9 engines x 8 copies x 23 columns on the shared deep-grid harness)
- [`HistoryTest/runs/2026-12-08_040302Z_fourth-mode-caps_d5dbd19`](../../HistoryTest/runs/2026-12-08_040302Z_fourth-mode-caps_d5dbd19) (26 TEST_FILES, 1414 ids in one run, 715 tests pass; closes the Domain VI telemetry rows CAP-1209..1216; 2214 after merging main)
- [`HistoryTest/runs/2026-12-08_045841Z_fourth-mode-caps_0ecf45b`](../../HistoryTest/runs/2026-12-08_045841Z_fourth-mode-caps_0ecf45b) (35 TEST_FILES (real-model file skipped), 1,553 tests pass; closes Domain VIII deep columns 2/12/13/24, 160 ids CAP-8861..9860; Domain VIII 1,077 / 1,117; FM-V 10,656 after merge)
- [`HistoryTest/runs/2026-12-08_035439Z_fourth-mode-caps_ad28cf8`](../../HistoryTest/runs/2026-12-08_035439Z_fourth-mode-caps_ad28cf8) (every TEST_FILES file, 817 tests, 2,137 ids in one run; the Domain VII profile file ran without --features sqlite-nx, so its 69 ids rest on their own run; adds 800 Domain VIII deep-grid ids CAP-8861..9860, [mcp-nx.md](./mcp-nx.md))
- [`HistoryTest/runs/2026-12-08_034427Z_fourth-mode-caps_01416fd`](../../HistoryTest/runs/2026-12-08_034427Z_fourth-mode-caps_01416fd) (every TEST_FILES file, all 1,406 ids in one run; XII-XIII extended rows: new topics airlock magic bytes, OCR firewall, PTY+DWARF+PCAP, lock order+cancel-safety, posture seal; shared telemetry/tenant/power/divergence qualities)
- [`HistoryTest/runs/2026-12-08_034419Z_fourth-mode-caps_68ba6bb`](../../HistoryTest/runs/2026-12-08_034419Z_fourth-mode-caps_68ba6bb) (every TEST_FILES file at its commit, 1,164 ids in one run; adds 69 Domain VII SQLite-NX profile rows CAP-1246..1285, 1294..1322, see [`docs/features/sqlite-nx.md`](./sqlite-nx.md))
- [`HistoryTest/runs/2026-12-08_034114Z_fourth-mode-caps_3876bb6`](../../HistoryTest/runs/2026-12-08_034114Z_fourth-mode-caps_3876bb6) (every TEST_FILES file at the time, all 1,247 ids; Domain XI topics 4/6/7, CAP-407, CAP-410)
- [`HistoryTest/runs/2026-12-08_034140Z_fourth-mode-caps_f97ea93`](../../HistoryTest/runs/2026-12-08_034140Z_fourth-mode-caps_f97ea93) (22 TEST_FILES, 1137 ids in one run, 580 tests pass; adds the Domain VI profile rows CAP-1169..1245; 1217 after merging main)
- [`HistoryTest/runs/2026-12-08_033624Z_fourth-mode-caps_cc7f881`](../../HistoryTest/runs/2026-12-08_033624Z_fourth-mode-caps_cc7f881) (every TEST_FILES file incl. nexus-proxy fourth_mode_mcp_nx_more_caps and fourth_mode_mcp_nx_profiles, all 1,158 ids in one run, 608 tests pass; adds 64 Domain VIII ids, which completes Domain VIII base ids CAP-281..320 and profile rows CAP-1323..1399, [mcp-nx.md](./mcp-nx.md))
- [`HistoryTest/runs/2026-12-08_032219Z_fourth-mode-caps_0dc315f`](../../HistoryTest/runs/2026-12-08_032219Z_fourth-mode-caps_0dc315f) (every TEST_FILES file, all 1,094 ids in one run; adds 17 Domain XII-XIII base rows: XII 446, 448, 451, 461, 463, 465, 467, 469, 473, 477, 478, 480 and XIII 503, 504, 506, 514, 520, see [`docs/features/fourth-mode-world-state-and-software-agents.md`](../features/fourth-mode-world-state-and-software-agents.md))
- [`HistoryTest/runs/2026-12-08_032201Z_fourth-mode-caps_ae21bff`](../../HistoryTest/runs/2026-12-08_032201Z_fourth-mode-caps_ae21bff) (18 TEST_FILES incl. the two new nexus-mesh files, 950 ids in one run, 515 tests pass; adds 15 Domain VI knowledge mesh ids; 1077 after merging main)
- [`HistoryTest/runs/2026-12-08_032121Z_fourth-mode-caps_ea74104`](../../HistoryTest/runs/2026-12-08_032121Z_fourth-mode-caps_ea74104) (every TEST_FILES file plus nexus-fm-sys, 497 tests, 1035 ids; adds Domain I/II hardware primitives and sweep finish rows)
- [`HistoryTest/runs/2026-12-08_032307Z_fourth-mode-caps_fe21c23`](../../HistoryTest/runs/2026-12-08_032307Z_fourth-mode-caps_fe21c23) (every TEST_FILES file, all 962 ids in one run; + shared telemetry stream, Domain XI telemetry rows CAP-1594..1597, 1599)
- [`HistoryTest/runs/2026-12-08_031912Z_fourth-mode-caps_86c869f`](../../HistoryTest/runs/2026-12-08_031912Z_fourth-mode-caps_86c869f) (every TEST_FILES file, all 957 ids in one run; adds 22 Domain VII SQLite-NX part 2 ids CAP-241, 244, 248, 250..252, 254, 259, 260, 264, 266, 269..279)
- [`HistoryTest/runs/2026-12-08_031059Z_fourth-mode-caps_3e0e69a`](../../HistoryTest/runs/2026-12-08_031059Z_fourth-mode-caps_3e0e69a) (every TEST_FILES file, all 935 ids in one run; adds shared tenant isolation and Domain XI tenant rows CAP-1602..1605, 1607; also first evidence for 10 Domain IX-X ids from fourth_mode_ix_x_close/ephemeral (CAP-330, 335, 336, 343, 352, 355, 370, 383, 388, 395), counted in the IX-X row by that thread)
- [`HistoryTest/runs/2026-12-08_030413Z_fourth-mode-caps_8a78918`](../../HistoryTest/runs/2026-12-08_030413Z_fourth-mode-caps_8a78918) (every TEST_FILES file, all 920 ids in one run; adds shared power-budget scaling and Domain XI power rows CAP-1618..1621, 1623)
- [`HistoryTest/runs/2026-12-08_025649Z_fourth-mode-caps_3f62ac4`](../../HistoryTest/runs/2026-12-08_025649Z_fourth-mode-caps_3f62ac4) (every TEST_FILES file, all 915 ids in one run; adds shared divergence scoring, Domain XI CAP-1626..1629)
- [`HistoryTest/runs/2026-12-07_235453Z_fourth-mode-caps_8c768df`](../../HistoryTest/runs/2026-12-07_235453Z_fourth-mode-caps_8c768df) (every TEST_FILES file, all 911 ids in one run; adds CAP-553 `POST /v1/nexus/repro/pack`)
- [`HistoryTest/runs/2026-12-07_234838Z_fourth-mode-caps_8bb71d8`](../../HistoryTest/runs/2026-12-07_234838Z_fourth-mode-caps_8bb71d8) (every TEST_FILES file, all 910 ids in one run; adds CAP-555 `POST /v1/nexus/context/pack` and CAP-556 `POST /v1/nexus/airlock/ingest`). Run `2026-12-07_234605Z_fourth-mode-caps_e22ab53` is marked invalid (recorded mid-rebase).
- [`HistoryTest/runs/2026-12-07_233939Z_fourth-mode-caps_6a3cbb4`](../../HistoryTest/runs/2026-12-07_233939Z_fourth-mode-caps_6a3cbb4) (every TEST_FILES file incl. Domains XII-XIII, all 908 ids in one run; adds CAP-430 stagnation escape)
- [`HistoryTest/runs/2026-12-07_233430Z_fourth-mode-caps_77e891f`](../../HistoryTest/runs/2026-12-07_233430Z_fourth-mode-caps_77e891f) (every TEST_FILES file, all 907 ids in one run; adds 115 Domain XII-XIII ids, see [`fourth-mode-world-state-and-software-agents.md`](fourth-mode-world-state-and-software-agents.md); the run before it, `2026-12-07_232558Z_fourth-mode-caps_392836c`, failed on the CAP-499 leak test and is kept on record)
- [`HistoryTest/runs/2026-12-07_233000Z_fourth-mode-caps_f2dcc1d`](../../HistoryTest/runs/2026-12-07_233000Z_fourth-mode-caps_f2dcc1d) (every TEST_FILES file incl. Domain VIII MCP-NX, all 792 ids in one run)
- [`HistoryTest/runs/2026-12-07_232830Z_fourth-mode-caps_33b1fcf`](../../HistoryTest/runs/2026-12-07_232830Z_fourth-mode-caps_33b1fcf) (343 tests before the Domain VIII merge, 740 ids; adds 30 Domain XI profile rows, see [`fourth-mode-domain-xi-profiles.md`](fourth-mode-domain-xi-profiles.md))
- [`HistoryTest/runs/2026-12-07_232242Z_fourth-mode-caps_a39c5cb`](../../HistoryTest/runs/2026-12-07_232242Z_fourth-mode-caps_a39c5cb) (301 tests over the TEST_FILES then on main; adds 52 Domain VIII MCP-NX ids, [mcp-nx.md](./mcp-nx.md))
- [`HistoryTest/runs/2026-12-07_232152Z_fourth-mode-caps_ba08e39`](../../HistoryTest/runs/2026-12-07_232152Z_fourth-mode-caps_ba08e39) (338 tests over every TEST_FILES file incl. Domain III-V, all 710 ids in one run; adds CAP-411 user interrupt)
- [`HistoryTest/runs/2026-12-07_231323Z_fourth-mode-caps_d721e0b`](../../HistoryTest/runs/2026-12-07_231323Z_fourth-mode-caps_d721e0b) (336 tests, 708 ids in one run, recorded just before CAP-423 landed; adds 191 Domain III-V ids: backbones, self-growth, assimilation and their grid rows, see [`fourth-mode-backbones-growth-assimilation.md`](./fourth-mode-backbones-growth-assimilation.md))
- [`HistoryTest/runs/2026-12-07_231521Z_fourth-mode-caps_ed27f62`](../../HistoryTest/runs/2026-12-07_231521Z_fourth-mode-caps_ed27f62) (235 tests, all 518 ids in one run; adds CAP-423 RAM ceiling)
- [`HistoryTest/runs/2026-12-07_230545Z_fourth-mode-caps_dcb6566`](../../HistoryTest/runs/2026-12-07_230545Z_fourth-mode-caps_dcb6566) (234 tests, all 517 ids in one run; adds CAP-421 idle suspension, CAP-424 QoS lanes)
- [`HistoryTest/runs/2026-12-07_224927Z_fourth-mode-caps_d732770`](../../HistoryTest/runs/2026-12-07_224927Z_fourth-mode-caps_d732770) (232 tests, all 515 ids in one run; adds CAP-436 kernel mount probe, probe median 96 us debug build on AVX2)
- [`HistoryTest/runs/2026-12-07_223636Z_fourth-mode-caps_fc372bf`](../../HistoryTest/runs/2026-12-07_223636Z_fourth-mode-caps_fc372bf) (Domain XI evidence: 231 tests across the TEST_FILES then on main, adds CAP-413, 414, 417)
- [`HistoryTest/runs/2026-12-07_223103Z_fourth-mode-caps_efada2b`](../../HistoryTest/runs/2026-12-07_223103Z_fourth-mode-caps_efada2b) (current evidence run: all 167 contract tests in every TEST_FILES file, 417 CAP ids; adds CAP-418..420 agent coordination and CAP-426 .nxrepro)
- [`HistoryTest/runs/2026-12-07_215434Z_fourth-mode-caps_23d808b`](../../HistoryTest/runs/2026-12-07_215434Z_fourth-mode-caps_23d808b) (54 contract tests in four crates, 79 CAP ids; adds CAP-527..529 cognitive workspace)
- [`HistoryTest/runs/2026-12-07_222048Z_fourth-mode-caps_dc259db`](../../HistoryTest/runs/2026-12-07_222048Z_fourth-mode-caps_dc259db) (evidence run for CAP-543 latent bus and CAP-545 SLA envelope; 71 contract tests in five crates; the swarm/sweep ids come from that thread's run)
- [`HistoryTest/runs/2026-12-07_221711Z_fourth-mode-caps_0ee4382`](../../HistoryTest/runs/2026-12-07_221711Z_fourth-mode-caps_0ee4382) (passed, no new ids: doc-line format; see its NOTES)
- [`HistoryTest/runs/2026-12-07_220501Z_fourth-mode-caps_dcf920d`](../../HistoryTest/runs/2026-12-07_220501Z_fourth-mode-caps_dcf920d) (current evidence run: 69 contract tests in five crates incl. nexus-store `--features sqlite-nx`, 94 CAP ids; adds Domain VII SQLite-NX CAP-242/243/246/247/249/253/256/257/258/262/265/267/268 and routes CAP-539/540, see [sqlite-nx.md](./sqlite-nx.md))
- [`HistoryTest/runs/2026-12-07_213751Z_fourth-mode-caps_1e4cf3b`](../../HistoryTest/runs/2026-12-07_213751Z_fourth-mode-caps_1e4cf3b) (superseded: 76 CAP ids; added CAP-323 and CAP-441)
- [`HistoryTest/runs/2026-12-07_213051Z_fourth-mode-caps_7c235bd`](../../HistoryTest/runs/2026-12-07_213051Z_fourth-mode-caps_7c235bd) (earlier evidence run, 74 ids)
- [`HistoryTest/runs/2026-12-07_211202Z_fourth-mode-caps_593c4ac`](../../HistoryTest/runs/2026-12-07_211202Z_fourth-mode-caps_593c4ac) (earlier evidence run, 72 ids)
- [`HistoryTest/runs/2026-12-07_210531Z_fourth-mode-caps_babe4c3`](../../HistoryTest/runs/2026-12-07_210531Z_fourth-mode-caps_babe4c3) (earlier evidence run, 47 passed)
- [`HistoryTest/runs/2026-12-07_210309Z_fourth-mode-caps_5882677`](../../HistoryTest/runs/2026-12-07_210309Z_fourth-mode-caps_5882677) (first run, 47 passed)
