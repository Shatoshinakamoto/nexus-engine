#!/usr/bin/env bash
# NNS-6 real-model check: profile Qwen2.5 0.5B, verify it, and show that a tampered file, an untrusted key and a
# different model are refused. Arguments: <out dir> <model> <other model>. Exits non-zero if any expectation fails.
set -euo pipefail
OUT="$1"; M="$2"; OTHER="$3"; B=target/release/nexus-runtime
# SECURITY: the throwaway signing key lives OUTSIDE the archived output folder, so no private key is ever archived.
export NEXUS_UPDATE_KEY="[REDACTED:secret] NXN_TEST_KEY to a key path outside OUT}"
"$B" nxn profile --model "$M" --out "$OUT/qwen05.nxn" | tee "$OUT/profile.json"
"$B" nxn inspect --model "$M" --file "$OUT/qwen05.nxn" | tee "$OUT/inspect.json"
python3 -I -c 'import sys;b=bytearray(open(sys.argv[1],"rb").read());b[300]^=1;open(sys.argv[2],"wb").write(b)' "$OUT/qwen05.nxn" "$OUT/tampered.nxn"
expect_refused() { if "$B" nxn inspect "$@" > "$OUT/r.json" 2>/dev/null; then echo "ACCEPTED (bad): $*"; exit 1; fi; echo "refused as expected: $(cat "$OUT/r.json")"; }
expect_refused --model "$M" --file "$OUT/tampered.nxn"
expect_refused --model "$OTHER" --file "$OUT/qwen05.nxn"
NEXUS_UPDATE_KEY="[REDACTED:secret] "$NEXUS_UPDATE_KEY")/absent.pk8" expect_refused --model "$M" --file "$OUT/qwen05.nxn"
ls -l "$OUT"/qwen05.nxn
echo ALL-EXPECTATIONS-MET
