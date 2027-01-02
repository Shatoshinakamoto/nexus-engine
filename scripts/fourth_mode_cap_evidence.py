#!/usr/bin/env python3
# =============================================================================
# File: scripts/fourth_mode_cap_evidence.py
# @security NIST SP 800-53 SI-7 / AU-10 / SA-11, NIST SSDF PW.8 / RV.1, CWE-20 / CWE-22 / CWE-345
# Purpose: Turns an archived Fourth Mode contract-test run into tick evidence for the
#          16,860-capability encyclopedia (FM-V, 2026-12-07). It is the only supported
#          way to tick a CAP id: `scripts/verify-fourth-mode-checklist.py` fails on any
#          tick without an entry in docs/track2/fourth-mode-cap-evidence.json.
#
#          How a CAP id earns a tick:
#            1. A test in one of TEST_FILES has a doc comment whose FIRST line starts with
#               the ids it verifies, e.g. `/// CAP-089: gated delta rule ...`. Ids on the
#               "(Related, NOT verified by this test: ...)" line are ignored on purpose.
#            2. The named HistoryTest run's logs show `test <name> ... ok` for that test,
#               and none of the tests naming that id failed in the run.
#            3. The run's RUN.md verdict is `pass`.
#          Then the id is added to the evidence map (existing entries are kept).
#
#          Owner decision 2026-12-26: evidence alone is not enough for a tick. The mark is
#            [x]  evidence, and docs/track2/fourth-mode-cap-reach.json says that a shipped
#                 program reaches the capability
#            [~]  evidence, but only tests (or a part of the promise) reach it: partial
#            [ ]  no evidence
#          and this script writes it into both encyclopedia editions (.md and .txt).
#
# Usage:   python3 -I scripts/fourth_mode_cap_evidence.py --run <run folder name> [--check]
#          python3 -I scripts/fourth_mode_cap_evidence.py --marks [--check]
#            --marks   take no run; only write the marks again (after an edit of the reach file).
#            --check   only report what would change; exit 1 if the files are out of date.
# Inputs:  repository files only (test sources, the run folder, the two encyclopedias,
#          the evidence JSON, the reach JSON). No network.
# Outputs: rewrites docs/track2/fourth-mode-cap-evidence.json and the two encyclopedia
#          editions in place; prints a summary.
# Dependencies: Python 3 standard library only.
# =============================================================================

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEST_FILES = [
    ROOT / "crates/nexus-ollama/tests/fourth_mode_cap_contracts.rs",
    ROOT / "crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs",
    ROOT / "crates/nexus-proxy/tests/fourth_mode_cap_contracts.rs",
    ROOT / "crates/nexus-airlock/tests/fourth_mode_cap_contracts.rs",
    ROOT / "crates/nexus-runtime/tests/fourth_mode_ix_x_contracts.rs",
    # Domain XIV endpoints (2026-12-08): state patches, debugger, tuner, atlas, NEXUS-Wire, Assistants + MCP.
    ROOT / "crates/nexus-runtime/tests/fourth_mode_xiv_api.rs",
    # Domain XIV deep grid, quality columns over every existing endpoint (2026-12-08): xiv_layer middleware.
    ROOT / "crates/nexus-runtime/tests/fourth_mode_xiv_layer.rs",
    # Domain XIV engine quality columns 6/8/14/16/17/19 (2026-12-12): xiv_engine.rs, own file so layer-test editors do not collide.
    ROOT / "crates/nexus-runtime/tests/fourth_mode_xiv_engine_layer.rs",
    ROOT / "crates/nexus-runtime/tests/fourth_mode_xiv_profile_rows.rs",
    # Domain IX / X base ids closed 2026-12-08 (CAP-383 in its own binary: process-wide switch).
    ROOT / "crates/nexus-runtime/tests/fourth_mode_ix_x_close.rs",
    ROOT / "crates/nexus-runtime/tests/fourth_mode_ix_x_ephemeral.rs",
    ROOT / "crates/nexus-runtime/tests/fourth_mode_ix_x_hoare.rs",
    ROOT / "crates/nexus-runtime/tests/fourth_mode_ix_x_slices.rs",
    ROOT / "crates/nexus-runtime/tests/fourth_mode_ix_x_profiles.rs",
    # Real models, run with --release and NEXUS_REAL_MODELS (see the file header); without the
    # models its tests FAIL, so a run lacking them adds none of its ids.
    ROOT / "crates/nexus-runtime/tests/fourth_mode_ix_x_real.rs",
    # CAP-396 Groth16 disclosure (2026-12-08): run with --release (0.3M-constraint proofs).
    ROOT / "crates/nexus-zk-audit/tests/fourth_mode_zk_disclosure.rs",
    # Domain VI private knowledge mesh (2026-12-07): docs/features/knowledge-mesh.md
    ROOT / "crates/nexus-mesh/tests/fourth_mode_cap_contracts.rs",
    # Domain VI live mesh: Noise_IK transport, gossip, consultation, sweeps, threshold cells (2026-12-08).
    ROOT / "crates/nexus-mesh/tests/fourth_mode_mesh_net_caps.rs",
    # Domain VI DiLoCo, DP, canary audit, registries, schemas, twins, advisories, anchors, branches, leaderboard.
    ROOT / "crates/nexus-mesh/tests/fourth_mode_mesh_more_caps.rs",
    # Domain VI profile rows CAP-1169..1245 (mesh topics x shared qualities), runtime test (2026-12-08).
    ROOT / "crates/nexus-runtime/tests/fourth_mode_mesh_profiles.rs",
    # Domain VI deep grid CAP-6861..7860: 5 mesh engines x 8 copies x harness columns (2026-12-08).
    ROOT / "crates/nexus-runtime/tests/fourth_mode_mesh_deep.rs",
    # Domain VI CAP-225 zero-knowledge verifier receipts (2026-12-12): run with --release --features zk.
    ROOT / "crates/nexus-mesh/tests/fourth_mode_mesh_zk.rs",
    # Domain VI CAP-236 TPM-sealed master key (2026-12-12): Windows + TPM only, `--features tpm` (PC check FM-PC-13).
    ROOT / "crates/nexus-mesh/tests/fourth_mode_mesh_tpm.rs",
    # Domain VII CAP-280 TPM-keyed page-encrypted state database (2026-12-19): Windows + TPM only,
    # `--features tpm,sqlite-nx` (PC check FM-PC-VII-3).
    ROOT / "crates/nexus-mesh/tests/fourth_mode_vii_tpm_state_db.rs",
    # Domain VII SQLite-NX (feature `sqlite-nx`); run with --features sqlite-nx.
    ROOT / "crates/nexus-store/tests/fourth_mode_cap_contracts.rs",
    # Domain VII part 2 (2026-12-08): cursors, views, embedders, entities, compaction, DP budgets.
    ROOT / "crates/nexus-store/tests/fourth_mode_vii_more_caps.rs",
    # Domain VII extended profile rows CAP-1246..1322 (2026-12-08): qualities x SQLite-NX topics.
    ROOT / "crates/nexus-store/tests/fourth_mode_vii_profiles.rs",
    # Domain VII telemetry rows CAP-1286..1293 (2026-12-08): db telemetry SSE / recent routes over HTTP.
    ROOT / "crates/nexus-proxy/tests/fourth_mode_vii_telemetry.rs",
    # Domain VII deep grid CAP-7861..8860 (2026-12-08): five SQLite-NX engines on the shared deep-grid harness.
    ROOT / "crates/nexus-proxy/tests/fourth_mode_vii_deep_grid.rs",
    ROOT / "crates/nexus-proxy/tests/fourth_mode_xiv_proxy_layer.rs",
    ROOT / "crates/nexus-proxy/tests/fourth_mode_xiv_proxy_engine.rs",
    # Domains I-II + sweep/slice routes + grid rows (thread "Build fourth-mode slice swarms and sweeps", 2026-12-07).
    ROOT / "crates/nexus-runtime/tests/fourth_mode_swarm_sweep_caps.rs",
    ROOT / "crates/nexus-runtime/tests/fourth_mode_pcie_caps.rs",
    # Domains I-II finishing rows, hardware primitives (2026-12-08): docs/features/fourth-mode-hw-primitives.md
    ROOT / "crates/nexus-runtime/tests/fourth_mode_domain_i_ii_finish.rs",
    # Deep grids Domains 1-2 (CAP-1861..3860) on the shared harness fourth_mode_deep_grid.rs (2026-12-08).
    ROOT / "crates/nexus-runtime/tests/fourth_mode_deep_i_ii_caps.rs",
    # Domain XI multi-agent coordination on the task graph (CAP-418..420).
    ROOT / "crates/nexus-store/tests/fourth_mode_coordination_caps.rs",
    # Domain VII CAP-255 / CAP-263 (2026-12-08): real Postgres + MariaDB servers started by the tests; see
    # docs/features/federation.md for the prerequisites (NEXUS_FED_PG_BIN, NEXUS_FED_MARIADB_DIR).
    ROOT / "crates/nexus-federation/tests/fourth_mode_federation.rs",
    # Domain XI working memory and skill transfer in the context packer (CAP-414, CAP-417).
    ROOT / "crates/nexus-packer/tests/fourth_mode_cap_contracts.rs",
    # Domains III-V backbones, self-growth, assimilation + their grid rows (2026-12-07):
    # docs/features/fourth-mode-backbones-growth-assimilation.md
    ROOT / "crates/nexus-runtime/tests/fourth_mode_iii_v_caps.rs",
    # Domains III-V deep-expansion rows CAP-3861..6860 (2026-12-08): 15 engines x 8 copies x 23 harness columns.
    ROOT / "crates/nexus-runtime/tests/fourth_mode_iii_v_deep.rs",
    # Domains IX-X deep-expansion rows CAP-9861..11860 (2026-12-08): 10 engines x 8 copies x 24 harness columns.
    ROOT / "crates/nexus-runtime/tests/fourth_mode_ix_x_deep.rs",
    # Domain XI deep-expansion rows CAP-11861..12860 (2026-12-08): 5 engines x 8 copies x 24 harness columns.
    ROOT / "crates/nexus-runtime/tests/fourth_mode_xi_deep.rs",
    ROOT / "crates/nexus-runtime/tests/fourth_mode_gpu_cells.rs",
    # CAP-435 ring IPC proxy <-> runtime <-> Node mcp-gateway (2026-12-08): docs/features/fourth-mode-ring-ipc.md
    ROOT / "crates/nexus-proxy/tests/fourth_mode_ring_ipc.rs",
    # Domains XII-XIII world state + software agents, base rows and extended profile rows
    # (2026-12-07): docs/features/fourth-mode-world-state-and-software-agents.md
    ROOT / "crates/nexus-runtime/tests/fourth_mode_xii_xiii_contracts.rs",
    ROOT / "crates/nexus-runtime/tests/fourth_mode_xii_xiii_profiles.rs",
    # Domains XII-XIII remaining base rows (2026-12-08): code advisors, perception, PDF, C2PA, sensors.
    ROOT / "crates/nexus-runtime/tests/fourth_mode_xii_xiii_more.rs",
    # Domains XII-XIII deep-expansion rows CAP-12861..14860 (2026-12-08): 9 engines x 8 copies x 23 columns.
    ROOT / "crates/nexus-runtime/tests/fourth_mode_xii_xiii_deep.rs",
    # Domain VIII MCP-NX tool layer (crates/nexus-proxy/src/mcp_nx/, thread "Build fourth-mode MCP-NX tool layer").
    ROOT / "crates/nexus-proxy/tests/fourth_mode_mcp_nx_caps.rs",
    # Domain VIII batch 2 (2026-12-08): failure hints, prefetch, WASI micro-tools + synthesis, competence,
    # resource sync, process trees, browser broker, validator savepoints, desktop cards, workflow macros.
    # cap292/cap320 run the claude-ui node tests (needs `npm ci --ignore-scripts` in claude-ui first).
    ROOT / "crates/nexus-proxy/tests/fourth_mode_mcp_nx_more_caps.rs",
    # Domain VIII profile rows CAP-1363..1399 through the shared runtime quality modules.
    ROOT / "crates/nexus-proxy/tests/fourth_mode_mcp_nx_profiles.rs",
    # Domain VIII deep grid CAP-8861..9860 through the shared deep-grid harness (20 columns x 5 topics x 8 copies).
    ROOT / "crates/nexus-proxy/tests/fourth_mode_mcp_nx_deep_grid.rs",
    # Wave 2 (2027-01-01): 77 CAP rows (SEG 6 DMA-BUF, Mamba-2/SSM capsules/sneakernet, 40 route invariants).
    ROOT / "crates/nexus-runtime/tests/fourth_mode_wave2_77_caps.rs",
]
MD_PATH = ROOT / "docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md"
TXT_PATH = ROOT / "docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.txt"
EVIDENCE_PATH = ROOT / "docs/track2/fourth-mode-cap-evidence.json"
REACH_PATH = ROOT / "docs/track2/fourth-mode-cap-reach.json"
# One id, or `first..last`. SECURITY: fixed shape, bounded digits (CWE-20, CWE-1333).
REACH_KEY = re.compile(r"CAP-(\d{3,5})(?:\.\.CAP-(\d{3,5}))?")
TOTAL = 16860
# SECURITY: run names are matched against the recorder's exact pattern before any path join
# (no separators, no `..`), so --run cannot point outside HistoryTest/runs (CWE-22).
RUN_NAME = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{6}Z_[A-Za-z0-9._-]{1,80}$")
# SECURITY: anchored patterns with bounded repetition only (no ReDoS, CWE-1333).
TEST_FN = re.compile(r"^(?:async )?fn ([a-z0-9_]{1,120})\(\)")
FIRST_DOC = re.compile(r"^/// ((?:CAP-\d{3,5} ){0,127}CAP-\d{3,5}):")
LOG_LINE = re.compile(r"^test ([a-z0-9_]{1,120}) \.\.\. (ok|FAILED|ignored)$", re.M)
MD_ENTRY = re.compile(r"^(\d+\.\s+)\[( |x|~)\](\s+\*\*`CAP-(\d+)`\s+—)", re.M)
TXT_ENTRY = re.compile(r"^(\d+\.\s+)\[( |x|~)\](\s+CAP-(\d+)\s+—)", re.M)
SCOPE = (
    "contract: unit-scale behaviour checked against an independent reference or adversarial "
    "input; the encyclopedia's scale, speed and integration claims are not covered"
)


def test_caps() -> dict[str, list[int]]:
    """Maps test function name -> CAP ids its first doc line claims to verify."""
    out: dict[str, list[int]] = {}
    for path in TEST_FILES:
        lines = path.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines):
            m = TEST_FN.match(line)
            if not m or i < 1 or lines[i - 1].strip() not in ("#[test]", "#[tokio::test]"):
                continue
            # Walk up to the first line of the contiguous doc comment block.
            j = i - 2
            while j >= 0 and lines[j].startswith("///"):
                j -= 1
            first = lines[j + 1] if j + 1 < i - 1 else ""
            d = FIRST_DOC.match(first)
            ids = [int(x) for x in re.findall(r"CAP-(\d+)", d.group(1))] if d else []
            if m.group(1) in out:
                raise SystemExit(f"duplicate test name {m.group(1)} across test files")
            out[m.group(1)] = ids
    return out


def run_results(run: str) -> dict[str, str]:
    """Maps test name -> ok/FAILED/ignored from the run's logs; requires a pass verdict."""
    if not RUN_NAME.fullmatch(run):
        raise SystemExit(f"not a run folder name: {run!r}")
    folder = ROOT / "HistoryTest" / "runs" / run
    run_md = folder / "RUN.md"
    if not run_md.is_file():
        raise SystemExit(f"run folder missing: {folder}")
    if "## Verdict: pass" not in run_md.read_text(encoding="utf-8"):
        raise SystemExit("run verdict is not `pass`; no evidence taken from it")
    results: dict[str, str] = {}
    for log in sorted((folder / "logs").glob("*")):
        if log.is_file():
            for name, status in LOG_LINE.findall(log.read_text(encoding="utf-8", errors="replace")):
                # A name seen twice keeps the worst status (FAILED beats ok).
                if results.get(name) != "FAILED":
                    results[name] = status
    if not results:
        raise SystemExit("no `test ... ok` lines in the run's logs")
    return results


def load_reach() -> tuple[set[int], set[int]]:
    """Returns (reached ids, partly reached ids) from the reach file.

    Raises ValueError for an unknown key shape, a bad range, an empty reason, or an id that is
    both reached and partly reached (fail closed: a typing error must not turn into a tick).
    """
    data = json.loads(REACH_PATH.read_text(encoding="utf-8"))
    out = []
    for name in ("reached", "partly"):
        ids: set[int] = set()
        for key, why in data[name].items():
            m = REACH_KEY.fullmatch(key)
            first = int(m.group(1)) if m else 0
            last = int(m.group(2) or first) if m else 0
            if not 1 <= first <= last <= TOTAL or not isinstance(why, str) or not why.strip():
                raise ValueError(f"reach file: bad entry {key!r}")
            ids.update(range(first, last + 1))
        out.append(ids)
    if out[0] & out[1]:
        raise ValueError(f"reach file: both reached and partly: {sorted(out[0] & out[1])[:10]}")
    return out[0], out[1]


def mark(cap: int, evidence: set[int], reached: set[int]) -> str:
    """The mark an id must carry: "x" done, "~" partial, " " open."""
    if cap not in evidence:
        return " "
    return "x" if cap in reached else "~"


def write_marks(
    text: str, pattern: re.Pattern, evidence: set[int], reached: set[int]
) -> tuple[str, int]:
    """Sets the right mark on every entry; returns (text, number changed)."""
    changed = 0

    def sub(m: re.Match) -> str:
        nonlocal changed
        want = mark(int(m.group(4)), evidence, reached)
        changed += want != m.group(2)
        return f"{m.group(1)}[{want}]{m.group(3)}"

    return pattern.sub(sub, text), changed


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0] if __doc__ else None)
    source = ap.add_mutually_exclusive_group(required=True)
    source.add_argument("--run", help="HistoryTest run folder name")
    source.add_argument("--marks", action="store_true", help="only write the marks again")
    ap.add_argument("--check", action="store_true", help="report only; exit 1 if stale")
    args = ap.parse_args()

    caps = test_caps() if args.run else {}
    results = run_results(args.run) if args.run else {}
    passed: set[int] = set()
    failed: set[int] = set()
    by_cap: dict[int, list[str]] = {}
    for name, ids in caps.items():
        status = results.get(name)
        for cap in ids:
            by_cap.setdefault(cap, []).append(name)
            if status == "ok":
                passed.add(cap)
            else:
                failed.add(cap)  # missing from the log counts as not verified
    verified = passed - failed

    data = {"evidence": {}, "scope": {}, "tests": {}}
    if EVIDENCE_PATH.is_file():
        data.update(json.loads(EVIDENCE_PATH.read_text(encoding="utf-8")))
    ev, scope, tests = data["evidence"], data["scope"], data["tests"]
    for cap in sorted(verified):
        key = f"CAP-{cap:03d}"
        ev[key] = args.run
        scope[key] = SCOPE
        tests[key] = sorted(by_cap[cap])
    data["_doc"] = (
        "Written by scripts/fourth_mode_cap_evidence.py (FM-V). evidence: CAP id -> HistoryTest "
        "run that passed the tests named under tests; scope: what that evidence covers. "
        "See docs/features/fourth-mode-verification.md."
    )
    new_json = json.dumps(data, indent=2, sort_keys=True) + "\n"
    evidence = {int(k[4:]) for k in ev}
    reached, _ = load_reach()

    md, n_md = write_marks(MD_PATH.read_text(encoding="utf-8"), MD_ENTRY, evidence, reached)
    txt, n_txt = write_marks(TXT_PATH.read_text(encoding="utf-8"), TXT_ENTRY, evidence, reached)
    stale = (
        n_md
        or n_txt
        or not EVIDENCE_PATH.is_file()
        or EVIDENCE_PATH.read_text(encoding="utf-8") != new_json
    )
    print(
        f"tests={len(caps)} verified_ids_from_run={len(verified)} not_verified_ids={len(failed)} "
        f"evidence_total={len(ev)} done={len(evidence & reached)} partial={len(evidence - reached)} "
        f"changed_marks_md={n_md} changed_marks_txt={n_txt}"
    )
    if args.check:
        return 1 if stale else 0
    EVIDENCE_PATH.write_text(new_json, encoding="utf-8")
    MD_PATH.write_text(md, encoding="utf-8")
    TXT_PATH.write_text(txt, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
