#!/usr/bin/env python3
"""Verify `UNX-DSK-05` - the handover of `DR-20` to `DR-25` and `DR-39`
(create, canvas, jobs, gallery, inline media, safeguards, image
editing, sweeps and prompt help) into the desktop redesign plan,
section 11.7.

The check parses the section, pins every row (id, decision, waits-on),
cross-checks every cited runtime route against the actual router mounts
in `crates/nexus-runtime/src/server.rs`, and refuses doc drift.
Run: `python3 scripts/verify-dsk05-requirements.py` (exit 0 = green).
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
    r"### 11\.7 Create, jobs, gallery, inline media, safeguards and prompt help \(`UNX-DSK-05`, 2026-11-26\)(.*?)(?=\n## 12\.)",
    text,
    re.S,
)
check("section 11.7 exists, dated, with the task id", section_match is not None)
section = section_match.group(1) if section_match else ""
flat = " ".join(section.split())

# 2. The seven rows with their decisions and waits-on.
rows = [
    ("DR-20", "Accepted", "UNX-D6"),
    ("DR-21", "Accepted in part", "UNX-D6"),
    ("DR-22", "Accepted", None),
    ("DR-23", "Accepted in part", "gallery index"),
    ("DR-24", "Accepted", "UNX-D6"),
    ("DR-25", "Accepted", None),
    ("DR-39", "Accepted", "UNX-D6"),
]
for dr, decision, waits in rows:
    row = re.search(r"\| `" + dr + r"` \| (.*?) \| \*\*(.*?)\*\*[^|]* \| (.*?) \| (.*?) \|\n", section)
    ok = row is not None and decision in row.group(2)
    check(f"{dr} is a row with the decision '{decision}'", ok)
    if row:
        if waits:
            check(f"{dr} names its wait ({waits})", waits in row.group(4))
        else:
            check(f"{dr} waits on nothing", "mounted today" in row.group(4))

# 3. The acceptance rule itself is pinned.
check(
    "DR-20 renders only the contract's bounded fields and the named refusals",
    "GET /v1/nexus/image/contract" in flat and "width-not-multiple-of-64:500" in flat
    and "sampler-unknown:Magic" in flat and "never a fake image" in flat,
)
check(
    "the G4 rule gates the adapters and control models",
    "only parts whose declared fits include the chosen base" in flat and "part-does-not-fit-base:" in flat,
)
check(
    "DR-22 is fully backed: list, events, progress units, cancel, resume",
    all(r in flat for r in [
        "GET /v1/nexus/jobs",
        "GET /v1/nexus/jobs/events?since=<seq>",
        "stages, jobs, renders, bytes, files",
        "POST /v1/nexus/jobs/:job_id/cancel",
        "POST /v1/nexus/jobs/:job_id/resume",
    ]),
)
check(
    "a queued cancel drains immediately and an array cancel cascades",
    "drains it immediately" in flat and "cascades to its children" in flat,
)
check(
    "DR-21 refuses to send a guessed request (the mask field is named as missing)",
    "does not yet carry the mask field" in flat and "disabled rather than sending a guessed request" in flat,
)
check(
    "DR-23 keeps the no-strip rule and waits on the gallery index",
    "no-strip rule" in flat and "gallery index" in flat,
)
check(
    "DR-25 pins the locked-core refusal wording and the consent gate",
    "locked-core:<id> cannot be switched off (UNX-D10)" in flat and "consent-required:<scope>" in flat,
)
check(
    "DR-39 pins the sweep route and the prompt-help honest refusal",
    "POST /v1/nexus/jobs/array" in flat and "1..=64 items" in flat
    and "POST /v1/nexus/composites/prompt-help/plan" in flat and "not-offered:" in flat,
)
check(
    "inline tool answers render as text and link the Jobs drawer",
    "shown as text, never rendered" in flat and "links to the Jobs drawer" in flat,
)

# 4. Every cited route is really mounted in the runtime router.
cited_routes = [
    "/v1/nexus/image/contract",
    "/v1/nexus/image/generate",
    "/v1/nexus/jobs/image",
    "/v1/nexus/jobs",
    "/v1/nexus/jobs/events",
    "/v1/nexus/jobs/preview",
    "/v1/nexus/jobs/array",
    "/v1/nexus/jobs/queue/policy",
    "/v1/nexus/jobs/:job_id/cancel",
    "/v1/nexus/jobs/:job_id/resume",
    "/v1/nexus/media/upload",
    "/v1/nexus/media/safeguards",
    "/v1/nexus/media/safeguards/toggle",
    "/v1/nexus/media/safeguards/preset",
    "/v1/nexus/media/consent",
    "/v1/nexus/media/consent/revoke",
    "/v1/nexus/media/generation-record",
    "/v1/nexus/media/generation-record/verify",
    "/v1/nexus/composites/prompt-help/plan",
]
for route in cited_routes:
    check(
        f"route {route} is cited in 11.7 and mounted in server.rs",
        route in flat and f'"{route}"' in server,
    )

# 5. The records and the legal gates carry over.
check(
    "the settings ride the generation records (UNX-SEC-08) with verify",
    "UNX-SEC-08" in flat and "/v1/nexus/media/generation-record/verify" in flat,
)
check(
    "the safeguard gates follow the page-08 §8.1 legal read (UNX-SEC-07)",
    "UNX-SEC-07" in flat and "page-08 §8.1 legal read" in flat,
)
check(
    "the media tools come from the gateway (UNX-API-11)",
    "UNX-API-11" in flat and "isError" in flat,
)

# 6. The honest markers.
check(
    "the Planned badge rule is carried (never a made-up value)",
    '"Planned" badge' in flat and "never a made-up value" in flat,
)
check(
    "untrusted text is always shown as text",
    "untrusted text" in flat and "shown as text" in flat,
)

# 7. The handover block: bridge, tests, security notes.
check(
    "the bridge methods are named and allow-listed",
    "create.submit" in flat and "create.sweep.run" in flat and "create.promptHelp.plan" in flat and "allow-listed" in flat,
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
    "consent ids stay local and the offline switch hard-stops media calls",
    "consent ids stay local" in flat and "hard-stops every media call" in flat,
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
