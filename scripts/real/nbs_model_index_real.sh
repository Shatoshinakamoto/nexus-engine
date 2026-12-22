#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/nbs_model_index_real.sh
# Purpose: real-data gate for the model-card `model-index` part of NBS-21. Downloads live Hugging Face card metadata
#          (most-downloaded repos tagged eval-results and model-index, `expand[]=cardData`), imports them, and checks:
#            - at least 10 LibriSpeech WER records come from card model-index entries (mapped `mi:` names);
#            - every WER is a fraction in (0, 0.5] (percent on the card divided by 100; nothing guessed);
#            - every record verifies and cites the repo URL, the file digest and the model-index key;
#            - OpenAI's whisper-small card gives clean < other (a sanity check on the clean/other split).
# Usage: from the repository root: [NBS_SRC_DIR=DIR] bash scripts/real/nbs_model_index_real.sh (network access to
#          huggingface.co).
# Security: download via scripts/research/nbs_fetch_sources.py (fixed URLs, size caps, strict repo-id file names:
#          CWE-918, CWE-22, CWE-400); throw-away keys in a mktemp folder removed on exit; set -euo pipefail.
#          CWE-20 (ambiguous percent/fraction values skipped, never guessed), CWE-345.
# Dependencies: bash, python3, target/debug/nexus-bench.
# =============================================================================
set -euo pipefail
cargo build -q -p nexus-bench
B="$PWD/target/debug/nexus-bench"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
# NBS_SRC_DIR (optional): reuse an earlier real download (folder huggingface/ from nbs_fetch_sources.py, taken with the
# same --hf-limit 150). The 150 most used models of each kind take several minutes to read one by one.
if [ -n "${NBS_SRC_DIR:-}" ] && [ -d "$NBS_SRC_DIR/huggingface" ]; then
  mkdir -p "$W/src"; cp -r "$NBS_SRC_DIR/huggingface" "$W/src/huggingface"
  echo "source huggingface: reused from NBS_SRC_DIR"
else
  python3 -I scripts/research/nbs_fetch_sources.py --out "$W/src" --source huggingface --hf-limit 150
fi
"$B" import huggingface "$W/src/huggingface" --key-dir "$W/key" --out-dir "$W/rec" > "$W/import.json"
"$B" verify "$W/rec" > "$W/verify.json"
python3 -I - "$W" <<'PY'
import glob, json, sys
w = sys.argv[1]
imp = json.load(open(f"{w}/import.json"))
print("import:", imp["written"], "written; skipped", imp["skipped"])
v = json.load(open(f"{w}/verify.json"))
assert v and all(x["ok"] for x in v), "a record did not verify"
wer = {}
for f in glob.glob(f"{w}/rec/*.json"):
    r = json.load(open(f))
    if r["benchmark"].startswith("librispeech-"):
        loc = r["source"]["locator"]
        assert "model-index mi:librispeech_asr|" in loc, loc
        assert r["source"]["url"] == "https://huggingface.co/" + r["model_id"], r["source"]["url"]
        assert len(r["source"]["sha256"]) == 64
        assert 0 < r["value_micro"] <= 500_000, (r["model_id"], r["value_micro"])
        wer[(r["model_id"], r["benchmark"])] = r["value_micro"] / 1e6
print(f"LibriSpeech WER records from model cards: {len(wer)}")
for k in sorted(wer):
    print(f"  {k[0]:<45} {k[1]:<22} {wer[k]:.4f}")
assert len(wer) >= 10, len(wer)
ws = ("openai/whisper-small", "librispeech-clean-wer"), ("openai/whisper-small", "librispeech-other-wer")
assert wer[ws[0]] < wer[ws[1]], wer
PY
echo "NBS-21 model-index gate: PASS"
