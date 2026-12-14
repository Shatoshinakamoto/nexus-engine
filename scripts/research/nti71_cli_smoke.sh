#!/usr/bin/env bash
# =============================================================================
# File: scripts/research/nti71_cli_smoke.sh
# Purpose: NTI-71 smoke check of the person CLI `nexus-catdb teach` with the REAL isolated converter
#          (`nexus-docconv`, NTI-45): a PDF and a DOCX are converted and taught, `context` answers from them and
#          cites the file; refusals (no helper next to the program, unsupported extension) are fixed codes.
#          A development check only (HistoryTest evidence), never shipped.
# Usage:   scripts/research/nti71_cli_smoke.sh TARGET_DIR FIXTURE_DIR
#          TARGET_DIR  = the cargo target profile folder holding nexus-catdb and nexus-docconv (e.g. target/debug)
#          FIXTURE_DIR = crates/nexus-runtime/tests/fixtures/docconv (self-written text)
# Output:  one line per check ("ok ..." / "FAIL ..."), exit 0 when every check passed, 1 otherwise, 64 on usage.
# Security: runs as the normal user; scratch files live in a private mktemp folder removed on exit; the helper
#           is named by absolute path only (never PATH, CWE-426); nothing is fetched from the network.
# Dependencies: bash, coreutils, grep.
# =============================================================================
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 TARGET_DIR FIXTURE_DIR" >&2
  exit 64
fi
TARGET="$(cd "$1" && pwd)"
FIX="$(cd "$2" && pwd)"
CATDB="$TARGET/nexus-catdb"
HELPER="$TARGET/nexus-docconv"
# SECURITY: private scratch folder (mode 0700 from mktemp), always removed.
WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT
fails=0
# Each check computes its status as `cond && s=0 || s=$?` so `set -e` never stops the script half way.
check() { # check NAME STATUS
  if [ "$2" -eq 0 ]; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi
}

DB="$WORK/notes.catdb"
export NEXUS_DOCCONV_BIN="$HELPER"

# 1. A PDF is converted and taught; the JSON names the converter and the source file.
out="$("$CATDB" --db "$DB" teach --category garden --file "$FIX/report.pdf" 2>"$WORK/err1")" && rc=0 || rc=$?
echo "$out" > "$WORK/teach_pdf.json"
grep -Eq '"source": ?"report.pdf"' "$WORK/teach_pdf.json" && grep -Eq '"format": ?"pdf"' "$WORK/teach_pdf.json" && s=0 || s=$?
check "teach report.pdf (rc=$rc) -> source report.pdf, format pdf" "$s"

# 2. A DOCX into another category, with an explicit source name.
"$CATDB" --db "$DB" teach --category minutes --file "$FIX/report.docx" --source "coop-report.docx" \
  > "$WORK/teach_docx.json" 2>"$WORK/err2" && rc=0 || rc=$?
grep -Eq '"source": ?"coop-report.docx"' "$WORK/teach_docx.json" && s=0 || s=$?
check "teach report.docx --source coop-report.docx (rc=$rc)" "$s"

# 3. The routed context answers from the document and cites it.
"$CATDB" --db "$DB" context "how many active members did the garden cooperative have" > "$WORK/context.json" 2>/dev/null || true
grep -q "forty two active members" "$WORK/context.json" && grep -Eq "report.pdf|coop-report.docx" "$WORK/context.json" && s=0 || s=$?
check "context answers 'forty two active members' with a file citation" "$s"

# 4. No helper: a copy of nexus-catdb in a folder without nexus-docconv, variable unset -> converter_not_found.
mkdir -p "$WORK/bin"
cp "$CATDB" "$WORK/bin/nexus-catdb"
env -u NEXUS_DOCCONV_BIN "$WORK/bin/nexus-catdb" --db "$DB" teach --category garden --file "$FIX/report.docx" \
  > /dev/null 2>"$WORK/err4" && rc=0 || rc=$?
[ "$rc" -ne 0 ] && grep -q "converter_not_found" "$WORK/err4" && s=0 || s=$?
check "no helper -> refused converter_not_found (rc=$rc)" "$s"

# 5. A relative NEXUS_DOCCONV_BIN is ignored (CWE-426): same refusal.
(cd "$TARGET" && NEXUS_DOCCONV_BIN="nexus-docconv" "$WORK/bin/nexus-catdb" --db "$DB" teach --category garden \
  --file "$FIX/report.docx" > /dev/null 2>"$WORK/err5") && rc=0 || rc=$?
[ "$rc" -ne 0 ] && grep -q "converter_not_found" "$WORK/err5" && s=0 || s=$?
check "relative NEXUS_DOCCONV_BIN ignored -> converter_not_found (rc=$rc)" "$s"

# 6. A corrupt document is refused with a fixed code and nothing is taught.
printf 'PK\003\004 not a real office file' > "$WORK/broken.docx"
"$CATDB" --db "$DB" teach --category garden --file "$WORK/broken.docx" > /dev/null 2>"$WORK/err6" && rc=0 || rc=$?
[ "$rc" -ne 0 ] && grep -q "document_not_converted" "$WORK/err6" && s=0 || s=$?
check "corrupt .docx -> document_not_converted (rc=$rc)" "$s"

echo "checks failed: $fails"
[ "$fails" -eq 0 ]
