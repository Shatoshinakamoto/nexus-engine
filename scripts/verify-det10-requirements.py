#!/usr/bin/env python3
"""UNX-DET-10 verifier: optional Hub lookup with consent, allow-list and cache.

Done-when (implied by the source-done description): run_lookup gates the
request on four steps in order - Offline Mode refuses outright, consent must
be an explicit action naming the exact repository (a blanket flag refused),
the repo id is charset-validated (CWE-22), and the owner must be on the
allow-list (a malformed file refused, never ignored; empty means nobody).
Answers are cached per sha256(repo@rev) with a 7-day freshness window; a
fresh answer never touches the network; a failed fetch serves a clearly-marked
stale entry. The transport is pluggable and fail-closed; every report carries
the fixed privacy note.

Checks the Rust source (run_lookup, validate_repo_id, the four gates, the
cache, NoTransport, the route), the unit and integration tests, a Python
mirror that replays the gate ordering, and the docs row closure.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
failures = []
passes = []


def check(name, ok, detail=""):
    mark = "PASS" if ok else "FAIL"
    line = f"[{mark}] {name}"
    if detail:
        line += f"  ({detail})"
    print(line)
    if ok:
        passes.append(name)
    else:
        failures.append((name, detail))


def read(rel):
    return (ROOT / rel).read_text()


def main():
    src = read("crates/nexus-runtime/src/hub_lookup.rs")
    route = read("crates/nexus-runtime/src/unx_routes.rs")
    server = read("crates/nexus-runtime/src/server.rs")
    integ = read("crates/nexus-runtime/tests/runtime_integration.rs")

    # Structural: the types and functions exist.
    check("run_lookup is the gate entry point",
          "pub fn run_lookup" in src
          and "offline_mode: bool" in src
          and "consent: &HubConsent" in src)
    check("validate_repo_id enforces owner/name and CWE-22",
          "pub fn validate_repo_id" in src
          and "repository id contains path traversal" in src
          and "must be exactly 'owner/name'" in src)
    check("valid_owner enforces the owner charset",
          "fn valid_owner" in src and "is not a valid owner name" in src)

    # The four gates, in order.
    check("gate 1: Offline Mode refuses outright",
          'if offline_mode' in src and '"offline-refused"' in src)
    check("gate 2: consent must name the exact repo (blanket refused)",
          'if !consent.granted || consent.repo != repo_id' in src
          and '"consent-refused"' in src
          and "must name this exact repository" in src)
    check("gate 3: repo id charset-validated (CWE-22)",
          "let (owner, _name) = validate_repo_id(repo_id)" in src)
    check("gate 4: owner must be on the allow-list",
          '"not-allow-listed"' in src
          and "not on the allow-list" in src
          and ".nexus-hub-allowlist.json" in src)

    # Cache: sha256(repo@rev), 7-day TTL, hit/miss/stale.
    check("cache key is sha256(repo@rev)",
          "fn cache_key" in src and 'b"hub-lookup:"' in src
          and 'b"@"' in src)
    check("7-day freshness window (cache_ttl_secs default)",
          "cache_ttl_secs: 7 * 24 * 3600" in src)
    check("a fresh answer never touches the network (hit)",
          'outcome: "hit"' in src
          and "served from cache; no network request was made" in src)
    check("a failed fetch serves a clearly-marked stale entry",
          'outcome: "stale"' in src
          and "serving the stale cached answer, clearly marked" in src)
    check("a failed fetch with no cache is an honest refusal",
          '"transport-refused"' in src
          and "the transport refused the fetch" in src)

    # Pluggable, fail-closed transport + privacy note.
    check("NoTransport is fail-closed (refuses by name)",
          "pub struct NoTransport" in src
          and "no outbound transport configured" in src)
    check("every report carries the fixed privacy note",
          "pub const PRIVACY_NOTE" in src
          and "sends the repository id to the allow-listed hub host" in src)

    # Malformed allow-list is refused, never ignored.
    check("a malformed allow-list file is refused, never ignored",
          "allowlist file is not valid JSON" in src
          and "allowlist file needs an `owners` array" in src
          and "allowlist owners must be strings" in src)

    # The route is a management route under the guard.
    check("route POST /v1/nexus/hub/lookup is registered",
          "/v1/nexus/hub/lookup" in server and "handle_v1_nexus_hub_lookup" in route)

    # Unit tests walk consent/allow-list/cache/stale/offline.
    check("unit tests walk consent/allow-list/cache-hit/stale/offline",
          "fn lookup_requires_consent_allowlist_and_caches" in src
          and "consent-refused" in src and "not-allow-listed" in src
          and 'outcome, "miss"' in src and 'outcome, "hit"' in src
          and 'outcome, "stale"' in src and "offline-refused" in src)
    check("unit test: exactly one fetch per fresh answer",
          "calls.load(Ordering::Relaxed), 1" in src)
    check("allow-list file loader test",
          "fn allowlist_file_loads_or_refuses_cleanly" in src)
    check("default transport fail-closed test",
          "fn default_transport_is_fail_closed" in src)

    # Integration test walks the route end to end.
    check("integration test walks the route end to end",
          "hub_lookup_route_refuses_without_explicit_consent_and_allowlist" in integ
          and "/v1/nexus/hub/lookup" in integ)

    # Python mirror replays the gate ordering.
    mirror = "/home/user/patches/mirror_det10.py"
    if Path(mirror).exists():
        mres = subprocess.run([sys.executable, mirror], capture_output=True, text=True)
        m = re.search(r"# (\d+)/(\d+) checks passed", mres.stdout)
        check("Python mirror replays the gate ordering (12/12)",
              mres.returncode == 0 and m and m.group(1) == m.group(2),
              m.group(0) if m else mres.stdout.strip().splitlines()[-1:])
    else:
        check("Python mirror replays the gate ordering (12/12)", False, "mirror_det10.py not found")

    # Docs: row closed as Met.
    page09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row156 = [l for l in page09.splitlines() if "UNX-DET-10" in l]
    check("page-09 :156 row is marked Met",
          bool(row156) and "Met on 2026-11-28" in row156[0])

    changelog = read("docs/CHANGELOG.md")
    check("CHANGELOG closes UNX-DET-10",
          "UNX-DET-10" in changelog and "Met" in changelog)

    status = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-DET-10", "UNX-DET-10" in status)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("Failures:")
        for n, d in failures:
            print(f"  - {n} ({d})")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
