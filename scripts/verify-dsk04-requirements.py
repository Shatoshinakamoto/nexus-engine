#!/usr/bin/env python3
"""Verify `UNX-DSK-04` - the handover of `DR-18`, `DR-19` and `DR-38`
(voice, read-aloud and audio or video attached in chat) into the
desktop redesign plan, section 11.6.

The check parses the section, pins every row (id, decision, waits-on)
and cross-checks every cited runtime route against the actual router
mounts in `crates/nexus-runtime/src/server.rs`, refusing doc drift.
Run: `python3 scripts/verify-dsk04-requirements.py` (exit 0 = green).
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
    r"### 11\.6 Voice, read-aloud and audio or video in chat \(`UNX-DSK-04`, 2026-11-26\)(.*?)(?=\n## 12\.)",
    text,
    re.S,
)
check("section 11.6 exists, dated, with the task id", section_match is not None)
section = section_match.group(1) if section_match else ""
flat = " ".join(section.split())

# 2. The three rows with their decisions and waits-on.
for dr, decision_part, waits in [
    ("DR-18", "Accepted in part", "UNX-RUN-06"),
    ("DR-19", "Accepted in part", "UNX-RUN-06"),
    ("DR-38", "Accepted in part", "UNX-RUN-17"),
]:
    row = re.search(r"\| `" + dr + r"` \| (.*?) \| \*\*(.*?)\*\*, later phase \| (.*?) \| (.*?) \|\n", section)
    ok = row is not None and decision_part in row.group(2)
    check(f"{dr} is a row with the decision '{decision_part}'", ok)
    if row:
        check(f"{dr} names its wait ({waits.split(':')[0]})", waits.split(':')[0].split(' + ')[0] in row.group(4))

# 3. The F-G33 recording-state decision is carried.
check(
    "the recording state belongs to the desktop per F-G33, with the backend gate on the event stream",
    "F-G33" in flat and "always visible" in flat and "reports its state on the event stream" in flat,
)
check(
    "the recording indicator cannot be covered and is announced (DR-30)",
    "cannot be covered by content" in flat and "DR-30" in flat,
)

# 4. Every cited route is really mounted in the runtime router.
cited_routes = [
    "/v1/nexus/media/upload",
    "/v1/audio/transcriptions",
    "/v1/audio/speech",
    "/v1/nexus/voice/cascade",
    "/v1/nexus/av/contract",
    "/v1/nexus/av/plan",
    "/v1/nexus/jobs/events",
    "/v1/nexus/media/safeguards",
]
for route in cited_routes:
    check(
        f"route {route} is cited in 11.6 and mounted in server.rs",
        route in flat and f'"{route}"' in server,
    )

# 5. The consent gate and the no-strip rule are carried over.
check(
    "the voice picker never offers voice cloning and links the consent step (UNX-SEC-07)",
    "never offers voice cloning" in flat and "UNX-SEC-07" in flat,
)
check(
    "generated-speech outputs carry generation records with no strip option (UNX-SEC-08)",
    "UNX-SEC-08" in flat and "no strip option" in flat,
)

# 6. The honest markers: refusal cards, Planned badges, passthrough.
check(
    "the honest refusal card wording is pinned (backend-unavailable rendered as text)",
    "backend-unavailable" in flat and "never a fake transcript" in flat,
)
check(
    "the indicator wording is pinned for audio and video",
    "cannot hear audio" in flat and "cannot hear/watch" in flat,
)
check(
    "media bytes stay opaque (UNX-API-14 passthrough)",
    "UNX-API-14" in flat and "pass through untouched" in flat,
)

# 7. The handover block: bridge, tests, security notes.
check(
    "the bridge methods are named and allow-listed",
    "chat.media.attach" in flat and "chat.cascade.plan" in flat and "allow-listed" in flat,
)
check(
    "the view tests read recorded responses from the runtime integration tests",
    "runtime_integration.rs" in flat,
)
check(
    "handles are digest-keyed only; raw paths never cross the bridge",
    "digest-keyed" in flat and "never raw paths" in flat,
)
check(
    "the either-fps-or-nframes rule is shown, never guessed",
    "either-fps-or-nframes" in flat,
)

# 8. The existing-tokens rule (no new visual language).
check(
    "the section commits to the established layout and tokens",
    "existing tokens" in flat and "no new visual language" in flat,
)

passed = sum(1 for _, ok, _ in checks if ok)
for name, ok, note in checks:
    print(f"{'PASS' if ok else 'FAIL'} {name}{'  -> ' + note if (note and not ok) else ''}")
print(f"\n{passed}/{len(checks)} checks")
sys.exit(0 if passed == len(checks) else 1)
