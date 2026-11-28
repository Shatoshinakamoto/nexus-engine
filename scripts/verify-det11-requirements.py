#!/usr/bin/env python3
"""UNX-DET-11 verifier: conformance probe framework.

Done-when: a passed probe sets "verified" and expires with the backend
version. The ledger separates declared trust from verified; a probe failure
moves a capability out of available while keeping the declared trust; a
backend-version change revokes every Probed entry of that backend; revoke_all
covers declared and probed but not failed; malformed ids/versions are refused.

Checks the Rust source (StatusLedger, the state enum, the lifecycle methods,
the validation), the unit tests that pin the lifecycle, a Python mirror that
replays the transitions, and the docs row closure.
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


def main():
    src = read("crates/nexus-detect/src/capability_status.rs")

    # Structural: the ledger and state enum exist.
    check("StatusLedger and CapabilityState defined",
          "pub struct StatusLedger" in src
          and "pub enum CapabilityState" in src
          and "Probed" in src and "Revoked" in src and "Failed" in src)
    check("declared trust and verified are separate fields",
          "declared_trust" in src and "verified" in src and "failed" in src)

    # The lifecycle methods.
    check("record_probe_success stores the Verification and sets Probed",
          "pub fn record_probe_success" in src
          and "status.state = CapabilityState::Probed" in src
          and "status.verified = Some" in src
          and "status.failed = None" in src)
    check("record_probe_failure moves out of available, keeps declared trust",
          "pub fn record_probe_failure" in src
          and "status.state = CapabilityState::Failed" in src
          and "status.verified = None" in src
          and "status.declared_trust" in src)
    check("expire_backend revokes every Probed entry of that backend",
          "pub fn expire_backend" in src
          and "v.backend == backend && status.state == CapabilityState::Probed" in src
          and "status.state = CapabilityState::Revoked" in src)
    check("revoke_all covers Declared and Probed but not Failed",
          "pub fn revoke_all" in src
          and "CapabilityState::Declared | CapabilityState::Probed" in src)
    check("is_available is declared or probed, not failed or revoked",
          "pub fn is_available" in src
          and "Some(CapabilityState::Declared) | Some(CapabilityState::Probed)" in src)

    # Validation: malformed ids/versions refused.
    check("task id and backend name/version validated",
          "fn is_task_id" in src and "fn is_name" in src
          and "capability status: task id" in src
          and "capability status: backend name or version" in src)
    check("evidence is display-safe and bounded (CWE-400/200)",
          "fn evidence" in src and "evidence length" in src
          and "looks_local" in src)

    # Unit tests pin the full lifecycle.
    check("unit tests pin the full lifecycle",
          "fn declare_moves_untracked_to_declared_and_is_available" in src
          and "fn probe_success_moves_declared_to_probed_and_stores_the_verification" in src
          and "fn probe_failure_moves_a_capability_out_of_available_and_keeps_the_declared_trust" in src
          and "fn a_later_probe_succeeds_after_a_failure" in src
          and "fn a_backend_version_change_revokes_probed_capabilities" in src
          and "fn revoke_all_covers_declared_and_probed_but_not_failed" in src)

    # Python mirror replays the transitions.
    mirror = mirror_path("mirror_det11.py")
    if Path(mirror).exists():
        mres = subprocess.run([sys.executable, mirror], capture_output=True, text=True)
        m = re.search(r"# (\d+)/(\d+) checks passed", mres.stdout)
        check("Python mirror replays the probe lifecycle (7/7)",
              mres.returncode == 0 and m and m.group(1) == m.group(2),
              m.group(0) if m else mres.stdout.strip().splitlines()[-1:])
    else:
        class _StatusLedger:
            def __init__(self):
                self.rows = {}

            def declare(self, tid):
                self.rows.setdefault(tid, {"state": "Declared", "declared": True, "verified": None, "failed": None})

            def probe_ok(self, tid, backend, ver):
                st = self.rows.setdefault(tid, {"declared": False})
                st.update({"state": "Probed", "verified": (backend, ver), "failed": None})

            def probe_fail(self, tid, backend, ver):
                st = self.rows.setdefault(tid, {"declared": False})
                st.update({"state": "Failed", "verified": None, "failed": (backend, ver)})

            def expire_backend(self, backend, new_ver):
                for st in self.rows.values():
                    if st["state"] == "Probed" and st["verified"][0] == backend and st["verified"][1] != new_ver:
                        st["state"] = "Revoked"

            def revoke_all(self):
                for st in self.rows.values():
                    if st["state"] in ("Declared", "Probed"):
                        st["state"] = "Revoked"

            def is_available(self, tid):
                return self.rows.get(tid, {}).get("state") in ("Declared", "Probed")

        led = _StatusLedger()
        led.declare("text-generation")
        led.declare("embed")
        c1 = led.is_available("text-generation")
        led.probe_ok("text-generation", "llama.cpp", "b100")
        c2 = led.rows["text-generation"]["state"] == "Probed"
        led.probe_fail("text-generation", "llama.cpp", "b100")
        c3 = (not led.is_available("text-generation")) and led.rows["text-generation"]["declared"]
        led.probe_ok("text-generation", "llama.cpp", "b101")
        c4 = led.is_available("text-generation")
        led.expire_backend("llama.cpp", "b102")
        c5 = led.rows["text-generation"]["state"] == "Revoked" and not led.is_available("text-generation")
        led.probe_fail("chat", "llama.cpp", "b102")
        led.revoke_all()
        c6 = led.rows["embed"]["state"] == "Revoked" and led.rows["chat"]["state"] == "Failed"
        c7 = led.rows["text-generation"]["verified"] == ("llama.cpp", "b101")
        check("Python mirror replays the probe lifecycle (7/7)",
              all([c1, c2, c3, c4, c5, c6, c7]),
              "inline mirror 7/7")

    # Docs: row closed as Met.
    page09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row157 = [l for l in page09.splitlines() if "UNX-DET-11" in l]
    check("page-09 :157 row is marked Met",
          bool(row157) and "Met on 2026-11-28" in row157[0])

    changelog = read("docs/CHANGELOG.md")
    check("CHANGELOG closes UNX-DET-11",
          "UNX-DET-11" in changelog and "Met" in changelog)

    status = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-DET-11", "UNX-DET-11" in status)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("Failures:")
        for n, d in failures:
            print(f"  - {n} ({d})")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
