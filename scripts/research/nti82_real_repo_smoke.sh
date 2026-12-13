#!/usr/bin/env bash
# File: scripts/research/nti82_real_repo_smoke.sh
#
# Purpose: NTI-82 real-folder check for the Develop board "Converge". It puts six roadmap rows of this repository on a
#   scratch board, four that are built (NTI-95, NTI-78, NTI-5, NTI-82 itself) and two that are not built yet
#   (NTI-110 runtime browse route, NTI-103 MCP-NX desktop cards), runs `nexus-develop converge --dry-run --json`
#   against the whole nexus-engine checkout, and checks that exactly the two unbuilt rows are reported as left.
#   It also prints the wall time and how many code files were read, so the cost on a large real folder is known.
#
# Usage: scripts/research/nti82_real_repo_smoke.sh NEXUS_DEVELOP_BIN REPO_DIR
#   NEXUS_DEVELOP_BIN  absolute path of a built nexus-develop (cargo build -p claude-rust-core --bin nexus-develop)
#   REPO_DIR           the nexus-engine checkout to compare (read only)
# Exit codes: 0 pass, 1 a check failed, 2 bad arguments.
#
# Security: read only on REPO_DIR (converge runs no command, follows no link); the board lives in a fresh mktemp
#   folder that is removed on exit; arguments are passed to the program as an argument list (no eval, CWE-78);
#   no network use. set -euo pipefail per CLAUDE.md.
# Dependencies: bash, python3 (JSON checks, run with -I), coreutils.

set -euo pipefail

if [[ $# -ne 2 || ! -x "$1" || ! -d "$2" ]]; then
  echo "usage: $0 NEXUS_DEVELOP_BIN REPO_DIR" >&2
  exit 2
fi
BIN="$1"
REPO="$(cd "$2" && pwd -P)"
DATA="$(mktemp -d)"
# SECURITY: the scratch board is removed however the script ends.
trap 'rm -rf -- "$DATA"' EXIT

dev() { "$BIN" "--nexus-data-dir=$DATA" "$@"; }

PJ="$(dev act projectCreate '{"name":"nexus-engine roadmap rows"}' | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["value"]["id"])')"

# One plan item with acceptance lines; the JSON is built by python3 so no text is spliced into JSON by hand.
add() {
  local title="$1" detail="$2"
  python3 -I -c 'import json,sys; print(json.dumps({"projectId": sys.argv[1], "kind": "roadmap", "title": sys.argv[2], "detail": sys.argv[3]}))' \
    "$PJ" "$title" "$detail" | dev act itemAdd - >/dev/null
}

# Built rows (lines checked by hand against main before this script was written).
add "NTI-95 clean-tree check" $'file: claude-rust/core/src/git_index.rs\nsymbol: command_risk_in\ntest: a_clean_tree_keeps_the_no_op_forms_normal_and_they_change_nothing'
add "NTI-78 desktop browser agent" $'file: claude-ui/src/components/BrowserAgent.tsx\nsymbol: browse_watch\ntext: "browse.start" in claude-rust/core/src/methods.rs'
add "NTI-5 nexus pack" $'file: claude-rust/core/src/pack.rs\nsymbol: pack_cmd'
add "NTI-82 converge" $'file: claude-rust/core/src/develop_converge.rs\nsymbol: converge\ntest: gate_adds_the_three_planted_items_and_nothing_built'
# Not built yet on main (plan rows NTI-110 and NTI-103 are open).
add "NTI-110 runtime browse route" $'file: crates/nexus-runtime/src/browse_routes.rs\nsymbol: browse_route'
add "NTI-103 MCP-NX desktop cards" $'test: mcp_nx_cards_reach_the_desktop'

start="$(date +%s%N)"
dev converge --project "$PJ" --folder "$REPO" --dry-run --json >"$DATA/report.json"
end="$(date +%s%N)"
echo "wall_ms=$(( (end - start) / 1000000 ))"

python3 -I - "$DATA/report.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))["converge"]
built = sorted(b["title"] for b in r["built"])
left = sorted(l["title"] for l in r["left"])
print("checked", r["checked"], "filesRead", r["filesRead"], "codeNotRead", r["codeNotRead"], "truncated", r["truncated"])
print("built", built)
for l in r["left"]:
    print("left", l["title"], [m["line"] + " (" + m["why"] + ")" for m in l["missing"]])
ok = (
    built == ["NTI-5 nexus pack", "NTI-78 desktop browser agent", "NTI-82 converge", "NTI-95 clean-tree check"]
    and left == ["NTI-103 MCP-NX desktop cards", "NTI-110 runtime browse route"]
    and r["added"] == 0 and r["dryRun"] is True and r["truncated"] is False
)
print("PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
PY
