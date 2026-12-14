# Notes for 2026-12-12_184533Z_drive-safeguards_331c775

## 2026-12-12 18:47 UTC

run3.sh (scratch, not kept), set -euo pipefail: cargo test -p nexus-ollama --lib; nexus-ollama drive-latency twice over a 64 MiB random scratch file (--stall-ms 10, second pass with --compare): 8 blocks compared, 0 wrong, 0 stalls; nexus-ollama mem-soak --gib 2 --workers 2 --minutes 1 (debug build): 27.9 GB checked, 26 passes, 0 errors.
