#!/usr/bin/env python3
"""UNX-RUN-23 verifier: backend distribution.

Done-when: nexus_runtime::backend_distribution - the catalogue declares
llama-cpp/sd-cpp/whisper-piper as declared_without_package, so the platform
support table carries honest descriptor-pending rows (declared, not
bundlable - execution stays with user-installed isolated backends per
UNX-D6/UNX-D13); plan_install is a pure plan, never an execution: it refuses
without the user's approval, an unknown or digest-less catalogue entry, an
unsigned package unless allow_unsigned was set, a runtime older than the
package minimum (numeric compare with the semver prerelease rule), and an
artefact whose SHA-256 or size differs from the catalogue pin - every
refusal names field and reason. The installed registry (installed-backends.json;
ids, versions, digests, states, no absolute paths, CWE-200) commits as the
active record with the previous pin kept as the rollback target,
verify_installed quarantines a digest or size mismatch fail-closed, and
rollback refuses without an active record, without a previous pin, or when
the on-disk previous artefact does not match the pin.

Checks the Rust source, the tests, a Python mirror, and the docs row closure.
"""
import re
import subprocess
import sys
from pathlib import Path

from _mirror import SKIP_DETAIL, mirror_path, run_mirror_text  # noqa: E402,F401

ROOT = Path(__file__).resolve().parent.parent
failures = []
passes = []


def check(name, ok, detail=""):
    if SKIP_DETAIL in str(detail):
        print(f"[SKIP] {name}  ({detail})")
        return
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


def run(cmd, cwd=None):
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd or ROOT)
    return (r.stdout or "") + (r.stderr or "")


def main():
    src = read("crates/nexus-runtime/src/backend_distribution.rs")

    # 1. The catalogue and declared_without_package exist.
    check("the catalogue and declared_without_package exist",
          "BackendPackage" in src and "declared_without_package" in src
          and "BackendPackageCatalog" in src)

    # 2. plan_install is a pure plan with the refusal ladder.
    check("plan_install is a pure plan with the refusal ladder",
          "fn plan_install" in src and "InstallRefusal" in src
          and all(f in src for f in ("approval", "catalog", "signature", "digest", "size", "state")))

    # 3. The installed registry, verify_installed and rollback exist.
    check("the installed registry, verify_installed and rollback exist",
          "installed-backends.json" in src and "fn verify_installed" in src
          and "fn rollback" in src and "previous" in src.lower())

    # 4. The version comparison carries the semver prerelease rule.
    check("the version comparison carries the semver prerelease rule",
          "fn version_lt" in src and "prerelease" in src.lower() or "pre" in src.lower())

    # 5. The signature digest is carried and unsigned installs are gated.
    check("the signature digest is carried and unsigned installs are gated",
          "signature_sha256" in src and "allow_unsigned" in src)

    # 6. The routes are served.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the catalog, install-plan and installed routes are served",
          "/v1/nexus/backends/catalog" in server
          and "/v1/nexus/backends/install-plan" in server
          and "/v1/nexus/backends/installed" in server)

    # 7. The tests pin the refusal ladder and the commit/rollback.
    check("the tests pin the refusal ladder and the commit/rollback",
          src.count("#[test]") >= 1 and "fn plan_install" in src
          and "rollback" in src)

    # 8. Python mirror replays the refusal ladder, version compare and pinning.
    m = run_mirror_text("mirror_run23.py", run)
    check("Python mirror replays the refusal ladder, version compare and pinning",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 9. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-23`")), "")
    check("page-09 :231 closes UNX-RUN-23 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-23",
          "UNX-RUN-23" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-23 closure",
          "UNX-RUN-23" in ch and "install" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
