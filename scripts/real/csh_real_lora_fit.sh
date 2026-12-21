#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/csh_real_lora_fit.sh
# Purpose: real-file check for the community sharing hub (plan rows CSH-2, CSH-5, CSH-7): download one real
#          third-party PEFT LoRA (mavrii-dev/qwen2.5-0.5b-instruct-python-lora, Apache-2.0, pinned by SHA-256) and
#          header-only byte ranges of three real base models from Hugging Face, then run `nexus-share` to describe
#          the adapter, grade it against each model, pack + sign + verify + install it, and (when KUBO points at a
#          Kubo `ipfs` binary) check that Kubo computes the same package CID and accepts the CAR.
# Inputs / trust boundaries: files from huggingface.co (UNTRUSTED; the adapter is checked against a pinned digest,
#          the headers are only parsed by nexus-share's capped readers). Arguments: $1 = nexus-share binary.
# Outputs: JSON lines on stdout; exit 0 only when every expected result is seen.
# Security: set -euo pipefail; all variables quoted; work folder from mktemp and removed on exit; https only, no
#          `curl | bash`; nothing downloaded is executed (CWE-494, CWE-78). Needs network access to huggingface.co.
# Dependencies: bash, curl, sha256sum, Python 3 as python3, python or py -3 (only to read 8 header bytes and JSON fields).
# =============================================================================
set -euo pipefail

BIN="${1:?usage: csh_real_lora_fit.sh PATH_TO_nexus-share}"
HF="https://huggingface.co"
LORA_REPO="mavrii-dev/qwen2.5-0.5b-instruct-python-lora"
# SECURITY: full pinned SHA-256 of the adapter weights and fixed repository revisions, so a changed upstream
# branch cannot change what this check tests (CWE-494, SLSA). Revisions read from the HF API 2026-12-21.
LORA_SHA="4fd68c46616906d89f50ebad0e8e08cca579a1438759fba8036bba27cc0cfaac"
LORA_REV="5ecafffc2e23deebae61af586617143e596743a1"
Q05_GGUF_REV="9217f5db79a29953eb74d5343926648285ec7e67"
Q15_GGUF_REV="91cad51170dc346986eccefdc2dd33a9da36ead9"
Q05_ST_REV="7ae557604adf67be50417f59c2c2f167def9a775"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

fetch() { curl --proto '=https' -sSfL "$@"; }

# A Python 3 that really runs: `python3` (Linux, macOS), else `python` or the `py -3` launcher (Windows Git Bash,
# where `python3` can be a Microsoft Store stub that only opens the Store; PC finding CSH-PC-1, 2026-12-21).
PY=()
for cand in "python3" "python" "py -3"; do
  read -r -a try <<< "${cand}"
  if command -v "${try[0]}" >/dev/null 2>&1 && "${try[@]}" -I -c 'import sys; sys.exit(sys.version_info[0] != 3)' >/dev/null 2>&1; then
    PY=("${try[@]}")
    break
  fi
done
[[ ${#PY[@]} -gt 0 ]] || { echo "no working Python 3 (python3, python or py -3) found" >&2; exit 1; }

mkdir -p "${WORK}/lora" "${WORK}/st"
for f in adapter_model.safetensors adapter_config.json README.md; do
  fetch -o "${WORK}/lora/${f}" "${HF}/${LORA_REPO}/resolve/${LORA_REV}/${f}"
done
got="$(sha256sum "${WORK}/lora/adapter_model.safetensors" | cut -d' ' -f1)"
[[ "${got}" == "${LORA_SHA}" ]] || { echo "adapter digest mismatch: ${got}" >&2; exit 1; }

# Header-only slices: the readers never touch tensor data, so 24 MiB covers the GGUF metadata + tensor table.
fetch -r 0-25165823 -o "${WORK}/q05.gguf" "${HF}/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/${Q05_GGUF_REV}/qwen2.5-0.5b-instruct-q4_k_m.gguf"
fetch -r 0-25165823 -o "${WORK}/q15.gguf" "${HF}/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/${Q15_GGUF_REV}/qwen2.5-1.5b-instruct-q4_k_m.gguf"
fetch -r 0-7 -o "${WORK}/n.bin" "${HF}/Qwen/Qwen2.5-0.5B-Instruct/resolve/${Q05_ST_REV}/model.safetensors"
n="$("${PY[@]}" -I -c 'import struct,sys; print(struct.unpack("<Q", open(sys.argv[1],"rb").read(8))[0])' "${WORK}/n.bin")"
fetch -r "0-$((n + 7))" -o "${WORK}/st/model.safetensors" "${HF}/Qwen/Qwen2.5-0.5B-Instruct/resolve/${Q05_ST_REV}/model.safetensors"
fetch -o "${WORK}/st/config.json" "${HF}/Qwen/Qwen2.5-0.5B-Instruct/resolve/${Q05_ST_REV}/config.json"

grade() { "${BIN}" fit --adapter "${WORK}/lora" --model "$1" | "${PY[@]}" -I -c 'import json,sys; print(json.load(sys.stdin)["grade"])'; }
fail=0
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1 = $2"; else echo "FAIL $1 = $2 (want $3)"; fail=1; fi; }

"${BIN}" inspect-lora "${WORK}/lora" | "${PY[@]}" -I -c 'import json,sys; c=json.load(sys.stdin); print("adapter", c["format"], "rank", c["rank"], "targets", len(c["targets"]), c["shape_fingerprint"])'
check "fit vs Qwen2.5-0.5B-Instruct Q4_K_M GGUF" "$(grade "${WORK}/q05.gguf")" compatible_variant
check "fit vs Qwen2.5-0.5B-Instruct safetensors" "$(grade "${WORK}/st")" compatible_variant
check "fit vs Qwen2.5-1.5B-Instruct Q4_K_M GGUF" "$(grade "${WORK}/q15.gguf")" incompatible
# Ollama keeps GGUF files as content-addressed blobs without an extension (CSH-PC-2): found by the magic bytes.
cp "${WORK}/q05.gguf" "${WORK}/sha256-$(sha256sum "${WORK}/q05.gguf" | cut -d' ' -f1)"
check "fit vs the same GGUF named like an Ollama blob" "$(grade "${WORK}"/sha256-*)" compatible_variant

"${BIN}" pack "${WORK}/lora" --out "${WORK}/pkg" --kind lora --name qwen25-05b-python-lora --version 1.0.0 \
  --title "Python coding LoRA for Qwen2.5 0.5B Instruct" --summary "Real third-party LoRA used to test the sharing hub." \
  --licence Apache-2.0 --key-dir "${WORK}/keys" --pq --tag python --keep-staged > "${WORK}/pack.json"
root="$("${PY[@]}" -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["root_cid"])' "${WORK}/pack.json")"
echo "package root ${root}"
"${BIN}" verify "${WORK}/pkg" --require-pq > /dev/null && echo "PASS verify (hybrid signature required)"
"${BIN}" install "${WORK}/pkg" --to "${WORK}/installed" --require-pq > /dev/null && echo "PASS install"
cmp -s "${WORK}/lora/adapter_model.safetensors" "${WORK}/installed/adapter_model.safetensors" && echo "PASS installed bytes equal"

if [[ -n "${KUBO:-}" ]]; then
  export IPFS_PATH="${WORK}/ipfs"
  "${KUBO}" init --profile test > /dev/null 2>&1
  kcid="$("${KUBO}" add --offline -Q --cid-version=1 -r "${WORK}/pkg/content")"
  check "Kubo CID of the package folder" "${kcid}" "${root}"
  "${KUBO}" dag import "${WORK}/pkg/content.car" | grep -q "${root}" && echo "PASS Kubo imports the CAR"
fi
exit "${fail}"
