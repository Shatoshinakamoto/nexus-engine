#!/usr/bin/env python3
"""Verify `UNX-DSK-06` - the handover of `DR-26`, `DR-27` and `DR-40`
(video and audio generation views, the read-only pipeline graph, and
the workflow import dialog) into the desktop redesign plan, section
11.8.

The check parses the section, pins every row (id, decision, waits-on),
cross-checks every cited runtime route against the actual router mounts
in `crates/nexus-runtime/src/server.rs`, and refuses doc drift.
Run: `python3 scripts/verify-dsk06-requirements.py` (exit 0 = green).
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAN = ROOT / "docs/architecture/claude-desktop-redesign-plan.md"
SERVER = ROOT / "crates/nexus-runtime/src/server.rs"

checks = []


def check(name, ok, note=""):
    checks.append((name, bool(ok), note))


text = PLAN.read_text(encoding="utf-8")
server = SERVER.read_text(encoding="utf-8")

# 1. The section exists with the task id and the date.
section_match = re.search(
    r"### 11\.8 Video, audio, workflows and workflow import \(`UNX-DSK-06`, 2026-11-26\)(.*?)(?=\n## 12\.)",
    text,
    re.S,
)
check("section 11.8 exists, dated, with the task id", section_match is not None)
section = section_match.group(1) if section_match else ""
flat = " ".join(section.split())

# 2. The three rows with their decisions and waits-on.
rows = [
    ("DR-26", "Accepted in part", "UNX-D6"),
    ("DR-27", "Accepted in part", None),
    ("DR-40", "Accepted in part", None),
]
for dr, decision, waits in rows:
    row = re.search(r"\| `" + dr + r"` \| (.*?) \| \*\*(.*?)\*\*[^|]* \| (.*?) \| (.*?) \|\n", section)
    ok = row is not None and decision in row.group(2)
    check(f"{dr} is a row with the decision '{decision}'", ok)
    if row:
        if waits:
            check(f"{dr} names its wait ({waits})", waits in row.group(4))
        else:
            decision_cell = row.group(2) + " " + row.group(3)
            check(
                f"{dr} names its later-phase piece",
                "later-phase" in row.group(4) or "lands with" in decision_cell,
            )

# 3. The honest dispositions.
check(
    "DR-26 renders the documented limits as data and the jobs with cancel",
    "0.5..=30.0" in flat and "14/25" in flat and "POST /v1/nexus/jobs/video" in flat
    and "POST /v1/nexus/jobs/audio" in flat
    and "drains a queued job immediately" in flat,
)
check(
    "DR-26 names the digest-keyed artifact + record and the G4 post-processing rule",
    "digest-keyed file handle with its generation record" in flat
    and "part-does-not-fit-base:" in flat
    and "UNX-RUN-09" in flat and '"/v1/nexus/image/contract"' in server,
)
check(
    "DR-27 renders the pipeline rows as data through inspect and the offer lane",
    "`inspect` action" in flat and "UNX-CMP-03" in flat and "UNX-CMP-10" in flat
    and "not-offered:" in flat and "read-only today" in flat,
)
check(
    "DR-40 pins the named stage refusals as the compatibility report",
    "references unknown component" in flat and "the role-contract refusal naming the two roles" in flat
    and "one report line" in flat,
)
check(
    "the workflow-file reader waits on UNX-P8",
    "UNX-P8" in flat and '"Planned"' in flat and "never a made-up value" in flat,
)
check(
    "frame interpolation is named as having no runtime contract yet",
    "frame interpolation has no runtime contract yet" in flat,
)

# 4. Every cited route is really mounted in the runtime router.
cited_routes = [
    "/v1/nexus/video/contract",
    "/v1/nexus/audio/contract",
    "/v1/nexus/jobs/video",
    "/v1/nexus/jobs/audio",
    "/v1/nexus/jobs/preview",
    "/v1/nexus/composites/operate",
    "/v1/nexus/composites/prompt-help/plan",
]
for route in cited_routes:
    check(
        f"route {route} is cited in 11.8 and mounted in server.rs",
        route in flat and f'"{route}"' in server,
    )

# 5. The carry-over rules.
check(
    "untrusted text is always shown as text and the report never executes",
    "shown as text" in flat and "never executed or rendered" in flat,
)
check(
    "handles are digest-keyed only; raw paths never cross the bridge",
    "digest-keyed" in flat and "never raw paths" in flat,
)
check(
    "generation records with no strip option; the offline switch hard-stops",
    "no strip option" in flat and "hard-stops every media call" in flat,
)
check(
    "the bridge methods are named and allow-listed",
    "create.video.submit" in flat and "workflow.graph.read" in flat and "workflow.import.plan" in flat and "allow-listed" in flat,
)
check(
    "the view tests read recorded responses from the runtime integration tests",
    "runtime_integration.rs" in flat,
)
check(
    "the section commits to the established layout and tokens",
    "existing tokens" in flat and "no new visual language" in flat,
)

passed = sum(1 for _, ok, _ in checks if ok)
for name, ok, note in checks:
    print(f"{'PASS' if ok else 'FAIL'} {name}{'  -> ' + note if (note and not ok) else ''}")
print(f"\n{passed}/{len(checks)} checks")
sys.exit(0 if passed == len(checks) else 1)
