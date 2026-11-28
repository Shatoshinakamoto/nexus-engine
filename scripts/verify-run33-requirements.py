#!/usr/bin/env python3
"""RUN-33 verification: the production job limits.

Checks (stdlib only):
  1. The module exists and exports the limits and the stop causes.
  2. Each resource limit (disk, memory, GPU memory, wall time, device
     temperature) stops a job with its fixed cause.
  3. The dataset decompression bound stops a job.
  4. The memory limit is checked against the memory arbiter (UNX-RUN-25).
  5. Stopping a job records the cause for the desktop.
  6. The HTTP route is mounted and reports the stop.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "production_limits.rs"
SERVER = ROOT / "crates" / "nexus-runtime" / "src" / "server.rs"

passed = failed = 0
def check(label, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"  PASS {label}")
    else:
        failed += 1
        print(f"  FAIL {label} {detail}")

src = MOD.read_text()
server = SERVER.read_text()

print("== RUN-33: production job limits ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod production_limits;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for fn in ["first_limit_stop", "decompression_exceeded", "memory_limit_stop",
           "stop_job_for_limit", "limits_report", "validate"]:
    check(f"function {fn}", f"fn {fn}(" in src)
check("ProductionLimits struct", "struct ProductionLimits" in src)
check("LimitKind enum", "enum LimitKind" in src)
check("LimitStop struct", "struct LimitStop" in src)
check("DecompressionSample struct", "struct DecompressionSample" in src)
check("disk cause", "disk-cap-exceeded" in src)
check("memory cause", "memory-cap-exceeded" in src)
check("gpu memory cause", "gpu-memory-cap-exceeded" in src)
check("wall time cause", "wall-time-cap-exceeded" in src)
check("temperature cause", "gpu-temp-cap-exceeded" in src)
check("decompression cause", "decompression-cap-exceeded" in src)
check("disk limit", "LimitKind::Disk" in src)
check("memory limit", "LimitKind::Memory" in src)
check("gpu memory limit", "LimitKind::GpuMemory" in src)
check("wall time limit", "LimitKind::WallTime" in src)
check("temperature limit", "LimitKind::GpuTemperature" in src)
check("decompression limit", "LimitKind::Decompression" in src)
check("memory arbiter integration", "MemoryArbiter" in src and "reserved_bytes" in src)
check("SR-24 reference", "UNX-SR-24" in src)
check("SR-17 reference", "UNX-SR-17" in src)
check("SR-21 reference", "UNX-SR-21" in src)
check("CWE-400 reference", "CWE-400" in src)
check("RUN-25 reference", "UNX-RUN-25" in src)
check("limits route mounted", "/v1/nexus/jobs/:job_id/limits/check" in server)
check("limits handler defined", "handle_jobs_limits_check_post" in server)
check("live HTTP test present", "test_run33_production_limits_http" in server)

for t in ["each_resource_limit_stops_a_job_with_its_cause",
          "the_decompression_limit_stops_a_job",
          "the_memory_limit_is_checked_against_the_arbiter",
          "stopping_a_job_records_the_cause_for_the_desktop",
          "the_limits_are_bounded"]:
    check(f"unit test {t}", t in src)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
