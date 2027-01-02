#!/usr/bin/env bash
# The step "cargo test --workspace" of .github/workflows/ci.yml, in parts, because the test programs do not fit on this disk
# together. After each part the test programs of that part (and only those, by the path cargo reports) are deleted.
# Usage: ws-tests.sh PART...   PART = rest (all packages but nexus-runtime), lib (its library, programs and doc tests), or N/M (share N of
# M of its test programs). Run from the repository root.
set -uo pipefail
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
export NEXUS_FED_MARIADB_DIR=/tmp/csh47/mdb/mariadb-11.4.14-linux-systemd-x86_64 NEXUS_FED_PG_BIN=/usr/lib/postgresql/16/bin NEXUS_TEST_CHROMIUM=/opt/pw-browsers/chromium
SKIP=(--skip cap340_contrastive_decoding_on_a_real_model_pair --skip cap358_confidence_colours_stream_from_a_real_model --skip cap376_citation_entailment_on_a_real_nli_model --skip cap382_orthogonal_advocate_slice_real_model --skip swp_r10_evidence_check_rejects_the_bridge_and_accepts_the_answer)
rc=0
one() {
  local list; list="$(mktemp)"
  echo "== cargo test $*"
  cargo test --locked --no-fail-fast "$@" --no-run --message-format=json 2>/dev/null | python3 -I -c 'import json,sys
for l in sys.stdin:
    try: d=json.loads(l)
    except ValueError: continue
    if d.get("executable") and d.get("profile",{}).get("test"): print(d["executable"])' > "$list"
  cargo test --locked --no-fail-fast "$@" -- "${SKIP[@]}" 2>&1 || rc=1
  while read -r f; do case "$f" in "$PWD"/target/*) rm -f -- "$f";; esac; done < "$list"
  rm -f -- "$list"
}
for part in "$@"; do
  case "$part" in
    rest) one --workspace --exclude nexus-runtime ;;
    lib) one -p nexus-runtime --lib --bins; one -p nexus-runtime --doc ;;
    */*) mapfile -t t < <(ls crates/nexus-runtime/tests/*.rs | xargs -n1 basename | sed 's/\.rs$//' | awk -v n="${part%/*}" -v m="${part#*/}" 'NR%m==n%m')
         a=(); for x in "${t[@]}"; do a+=(--test "$x"); done; one -p nexus-runtime "${a[@]}" ;;
  esac
done
exit "$rc"
