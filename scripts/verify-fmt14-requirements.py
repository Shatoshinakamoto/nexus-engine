#!/usr/bin/env python3
"""UNX-FMT-14 verification: the packaging and auxiliary kinds of page 02 section 3.9.

Focus of this round: the two bundle kinds the roadmap left open -
LiteRT-LM `.litertlm` and MediaPipe `.task` bundles.  NeMo tar listing was
closed earlier (registry `nemo-archive` + the member-matching sniffer test).

Checks (stdlib only):
  1. The registry carries the two bundle entries with the right method/class.
  2. The registry entry ids are unique and the document parses.
  3. The registry crate test asserts both bundles are claimed by extension.
  4. The sniffer test names both bundles and never shows them as unknown.
  5. No extension collision with the existing single-file formats.
  6. The `.tflite` kind is still recognised by magic bytes (mediapipe counts it).
  7. The NeMo tar kind is still recognised by members (previously closed).
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REG = ROOT / "registry" / "unx-formats.json"
SNIFF = ROOT / "crates" / "nexus-detect" / "src" / "sniff.rs"
REG_RS = ROOT / "crates" / "nexus-detect" / "src" / "registry.rs"

passed = failed = 0
def check(label, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"  PASS {label}")
    else:
        failed += 1
        print(f"  FAIL {label} {detail}")

print("== UNX-FMT-14: packaging kinds (LiteRT-LM / MediaPipe bundles) ==")

check("registry file exists", REG.is_file())
doc = json.loads(REG.read_text())
fmts = doc["formats"]
by_id = {f["id"]: f for f in fmts}

check("registry parses", True)
check("schema_version 1", doc.get("schema_version") == 1)
ids = [f["id"] for f in fmts]
check("no duplicate ids", len(ids) == len(set(ids)))

lt = by_id.get("litertlm-bundle")
mp = by_id.get("mediapipe-task-bundle")
check("litertlm-bundle entry present", lt is not None)
check("mediapipe-task-bundle entry present", mp is not None)

if lt:
    check("litertlm extension .litertlm", lt.get("extensions") == [".litertlm"],
          str(lt.get("extensions")))
    check("litertlm method extension-only-opaque",
          lt["detection"]["method"] == "extension-only-opaque")
    check("litertlm class S1", lt.get("safety_class") == "S1")
    check("litertlm tier T3", lt.get("planned_tier") == "T3")
    check("litertlm inspect-only", lt.get("default_action") == "inspect-only")

if mp:
    check("mediapipe extension .task", mp.get("extensions") == [".task"],
          str(mp.get("extensions")))
    check("mediapipe method extension-only-opaque",
          mp["detection"]["method"] == "extension-only-opaque")
    check("mediapipe class S1", mp.get("safety_class") == "S1")
    check("mediapipe tier T3", mp.get("planned_tier") == "T3")
    check("mediapipe inspect-only", mp.get("default_action") == "inspect-only")

# extension collisions
from collections import defaultdict
ext_map = defaultdict(list)
for f in fmts:
    for e in f.get("extensions", []):
        ext_map[e].append(f["id"])
check(".litertlm claimed once", ext_map.get(".litertlm") == ["litertlm-bundle"],
      str(ext_map.get(".litertlm")))
check(".task claimed once", ext_map.get(".task") == ["mediapipe-task-bundle"],
      str(ext_map.get(".task")))

tflite = by_id.get("tflite")
check("tflite still magic-bytes TFL3",
      tflite is not None
      and tflite["detection"]["method"] == "magic-bytes"
      and tflite["detection"]["magic_hex"] == "54464c33",
      str(tflite.get("detection") if tflite else None))

nemo = by_id.get("nemo-archive")
check("nemo-archive still tar-header with ckpt markers",
      nemo is not None
      and nemo["detection"]["method"] == "tar-header"
      and "model_weights.ckpt" in nemo["detection"]["markers"],
      str(nemo.get("detection") if nemo else None))

# registry crate test asserts both are claimed by extension
reg_src = REG_RS.read_text()
check("registry test claims .litertlm",
      ".claimed_by_extension(\".litertlm\")" in reg_src
      and "litertlm-bundle" in reg_src)
check("registry test claims .task",
      ".claimed_by_extension(\".task\")" in reg_src
      and "mediapipe-task-bundle" in reg_src)

# sniffer test names both bundles and never shows them as unknown
sniff_src = SNIFF.read_text()
check("sniffer test present",
      "fn litertlm_and_mediapipe_bundles_are_named_not_unknown" in sniff_src)
check("sniffer names litertlm-bundle", "Some(\"litertlm-bundle\")" in sniff_src)
check("sniffer names mediapipe-task-bundle",
      "Some(\"mediapipe-task-bundle\")" in sniff_src)
check("sniffer reports not-byte-verified for bundles",
      'has(&r, "not-byte-verified")' in sniff_src)
check("sniffer marks bundles Guessed",
      "Trust::Guessed" in sniff_src and "r.trust, Some(Trust::Guessed)" in sniff_src)
check("sniffer S1 class for bundles",
      "Some(SafetyClass::S1)" in sniff_src)

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
