#!/usr/bin/env bash
# Runs native nexus-mirage on each reference picture and compares it with the official engine capture.
# Inputs: MIRAGE_DIR (model folder), MIRAGE_NXM (.nxm of it), COCO_JPG (COCO train2017 id 231049), MIRAGE_EVIDENCE.
# Only local files are read; nothing is downloaded. Exit 0 when every official box and text string matches.
set -uo pipefail
BIN=target/release/nexus-mirage; M="${MIRAGE_DIR:?set MIRAGE_DIR}"; E="${MIRAGE_EVIDENCE:?set MIRAGE_EVIDENCE (folder with synth1.png, gray.png, official/*.json)}"; mkdir -p "$E/native"; rc=0
for x in "synth1.png $E/synth1.png" "gray.png $E/gray.png" "coco_231049.jpg ${COCO_JPG:?}"; do
  set -- $x
  "$BIN" describe --model "$M" --image "$2" --masks polygons > "$E/native/$1.json" || rc=1
  python3 -I scripts/research/mirage/compare_native.py "$E/native/$1.json" "$E/official/$1.json" "$1" > "$E/compare_$1.json"; r=$?
  echo "$1: compare exit $r"; python3 -c "import json;d=json.load(open('$E/compare_$1.json'));[print(' ',r['kind'],r.get('official_string') or '',r['official_score'],'->',r['native_score'],'iou',r['iou'],'OK' if r['match'] else 'DIFF') for r in d['rows']];print('  native extra boxes:',d['native_extra_boxes'])"
  [ $r -ne 0 ] && rc=1
done
# Same flags as the folder run above (incl. --masks), so the two outputs are comparable field for field.
"$BIN" describe --model "${MIRAGE_NXM:?}" --image "$E/synth1.png" --masks polygons > "$E/native/synth1_from_nxm.json" && cmp <(python3 -c "import json;d=json.load(open('$E/native/synth1_from_nxm.json'))['native'];print(d['objects'],d['text'])") <(python3 -c "import json;d=json.load(open('$E/native/synth1.png.json'))['native'];print(d['objects'],d['text'])") && echo ".nxm run identical to folder run"
"$BIN" describe --model "$M" --image "$E/synth1.png" --engine both | python3 -c "import json,sys;print('engine both, official part:',json.load(sys.stdin)['official'])"
exit $rc
