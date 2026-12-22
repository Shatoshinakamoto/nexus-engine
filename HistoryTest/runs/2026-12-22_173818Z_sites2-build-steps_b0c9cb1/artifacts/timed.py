"""Throwaway: run one command, print its exit code, wall time and the memory of its largest process."""
import json, resource, subprocess, sys, time
start = time.time()
code = subprocess.run(sys.argv[1:]).returncode
use = resource.getrusage(resource.RUSAGE_CHILDREN)
print(json.dumps({"exit": code, "seconds": round(time.time() - start, 1), "largest_process_gb": round(use.ru_maxrss / 1024 / 1024, 2),
                  "cpu_seconds": round(use.ru_utime + use.ru_stime, 1)}))
sys.exit(code)
