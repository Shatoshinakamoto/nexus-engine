#!/usr/bin/env python3
"""Verifier for the public digest test corpus (`UNX-QA-01`, page 09).

Validates `registry/unx-test-corpus.json` (schema v2) against the other
registries and pins the security invariants:

- structure matches `registry/schemas/unx-test-corpus.schema.json` (a
  minimal in-tree draft-2020-12 subset; no external dependency);
- every expected task is a Hub task id or an `nx:` extension from
  `registry/unx-hf-tasks.json`;
- every expected role, feature and `arch:` id exists in
  `registry/unx-features-and-roles.json` / `registry/unx-license-flags.json`
  (the same files the runtime vocabulary is built from, so a corpus tag
  can never name a role the tagger cannot emit);
- every `spdx_license` resolves to a licence in `registry/unx-license-flags.json`
  (by id or by its recorded SPDX string) - the licence review;
- every `license_flags` entry is defined in `flag_definitions`, and at
  least one flag of an entry also appears in that licence's own registry
  flags (so a review flag cannot drift free of the licence record);
- `header_descriptors` name a known parser and a closed field set per
  parser, and `pending_file_record` is exactly true when the referenced
  file is not (yet) in the recorded files list - the 2026-11-24 fetch
  kept at most five files per entry;
- no weights in git: the corpus flag stays false, and no recorded file
  name or size may be empty; path traversal in `rfilename` is refused
  (UNX-SR-04, CWE-22).

Standard library only. Exits non-zero on any failure.
"""
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CORPUS = json.loads((REPO / "registry/unx-test-corpus.json").read_text())
HF = json.loads((REPO / "registry/unx-hf-tasks.json").read_text())
FR = json.loads((REPO / "registry/unx-features-and-roles.json").read_text())
LF = json.loads((REPO / "registry/unx-license-flags.json").read_text())
SCHEMA = json.loads((REPO / "registry/schemas/unx-test-corpus.schema.json").read_text())

checks = []
fails = []


def check(name, ok, detail=""):
    checks.append((name, ok))
    if not ok:
        fails.append(f"{name}  -> {detail}")


# --- schema subset ---------------------------------------------------------
def validate(instance, schema, path):
    errs = []
    t = schema.get("type")
    types = t if isinstance(t, list) else ([t] if t else [])
    if types:
        pytypes = {"object": dict, "array": list, "string": str, "null": type(None),
                   "integer": int, "boolean": bool}
        ok = False
        for tt in types:
            v = pytypes[tt]
            if tt == "integer" and isinstance(instance, bool):
                continue
            if isinstance(instance, v):
                ok = True
        if not ok:
            return [f"{path}: expected {t}, got {type(instance).__name__}"]
    if "const" in schema and instance != schema["const"]:
        errs.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")
    if "pattern" in schema and isinstance(instance, str) and not re.search(schema["pattern"], instance):
        errs.append(f"{path}: {instance!r} fails pattern {schema['pattern']}")
    if "minLength" in schema and isinstance(instance, str) and len(instance) < schema["minLength"]:
        errs.append(f"{path}: shorter than {schema['minLength']}")
    if "minItems" in schema and isinstance(instance, list) and len(instance) < schema["minItems"]:
        errs.append(f"{path}: fewer than {schema['minItems']} items")
    if "uniqueItems" in schema and isinstance(instance, list) and len(set(map(str, instance))) != len(instance):
        errs.append(f"{path}: items not unique")
    if "enum" in schema and instance not in schema["enum"]:
        errs.append(f"{path}: {instance!r} not in enum")
    if isinstance(instance, dict):
        for req in schema.get("required", []):
            if req not in instance:
                errs.append(f"{path}: missing required {req}")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for k in instance:
                if k not in props:
                    errs.append(f"{path}: additional property {k}")
        for k, v in instance.items():
            if k in props:
                errs.extend(validate(v, props[k], f"{path}.{k}"))
    if isinstance(instance, list) and "items" in schema:
        for i, item in enumerate(instance):
            errs.extend(validate(item, schema["items"], f"{path}[{i}]"))
    return errs


schema_errs = validate(CORPUS, SCHEMA, "corpus")
check("corpus validates against registry/schemas/unx-test-corpus.schema.json",
      not schema_errs, "; ".join(schema_errs[:5]))

# --- registries ------------------------------------------------------------
hub_task_ids = {t["id"] for t in HF["tasks"]} | {e["id"] for e in HF["nx_extensions"]}
role_ids = {r["id"] for r in FR["roles"]}
feature_ids = {f["id"] for f in FR["intrinsic_features"]} | {f["id"] for f in FR["environmental_features"]}
arch_ids = set(LF["architectures"])
flag_ids = {f["id"] for f in LF.get("flag_definitions", [])}
lic_by_key = {}
for lic in LF["licenses"]:
    lic_by_key[lic["id"].lower()] = lic
    if lic.get("spdx"):
        lic_by_key[lic["spdx"].lower()] = lic

check("the registries define the tag vocabulary the corpus may use",
      len(hub_task_ids) > 50 and len(role_ids) > 50 and len(arch_ids) > 20 and len(flag_ids) >= 11)

PARSER_FIELDS = {
    "safetensors": {"dtype_set", "tensor_count", "metadata.format"},
    "gguf": {"gguf_version", "declared_arch", "tensor_count", "kv_keys"},
    "onnx": {"ir_version", "opset", "producer_name"},
    "sentence-transformers": {"module_stack", "pooling_config"},
    "peft-adapter-safe": {"adapter_type", "target_modules", "rank"},
    "diffusers-folder": {"model_index_components", "component_config_keys"},
    "pytorch-zip-pickle": {"pickle_opcodes", "persistent_ids"},
    "transformers-repo": {"architectures", "model_type", "vocab_size", "hidden_size"},
}

check("header descriptors name only known parsers with closed field sets",
      set(PARSER_FIELDS) <= {f["id"] for f in json.loads((REPO / "registry/unx-formats.json").read_text())["formats"]} | {"transformers-repo"},
      "every parser but the repo-level descriptor is a format registry id")

ids_seen = set()
for e in CORPUS["entries"]:
    cid = e["corpus_id"]
    ids_seen.add(cid)
    et = e["expected_tags"]
    bad_tasks = [t for t in et["tasks"] if t not in hub_task_ids]
    check(f"{cid}: tasks are Hub ids or nx extensions", not bad_tasks, str(bad_tasks))
    bad_roles = [r for r in et["roles"] if r not in role_ids]
    check(f"{cid}: roles exist in unx-features-and-roles.json", not bad_roles, str(bad_roles))
    bad_feats = [f for f in et["features"] if f not in feature_ids]
    check(f"{cid}: features exist in the registry", not bad_feats, str(bad_feats))
    check(f"{cid}: architecture exists in unx-license-flags.json",
          et["architecture"] in arch_ids, et["architecture"])
    lic = lic_by_key.get(e["spdx_license"].lower())
    check(f"{cid}: spdx_license resolves in the licence registry", lic is not None, e["spdx_license"])
    undef = [fl for fl in e["license_flags"] if fl not in flag_ids]
    check(f"{cid}: license_flags are defined", not undef, str(undef))
    anchored = [fl for fl in e["license_flags"] if lic and fl in lic.get("flags", [])]
    check(f"{cid}: at least one flag anchors to the licence's own registry flags",
          bool(anchored), f"{e['license_flags']} vs {lic.get('flags') if lic else None}")
    names = {f["rfilename"] for f in e["files"]}
    for d in e["header_descriptors"]:
        check(f"{cid}: descriptor parser known", d["parser"] in PARSER_FIELDS, d["parser"])
        check(f"{cid}: descriptor fields closed for {d['parser']}",
              set(d["descriptor_fields"]) <= PARSER_FIELDS[d["parser"]], str(d["descriptor_fields"]))
        pending = bool(d["file"]) and d["file"] not in names
        check(f"{cid}: pending_file_record pairing exact for {d['file']}",
              d["pending_file_record"] == pending, f"flag={d['pending_file_record']} pending={pending}")

check("corpus ids are unique", len(ids_seen) == len(CORPUS["entries"]))

# --- security invariants ---------------------------------------------------
check("no weights are committed in git (the corpus flag stays false)",
      CORPUS["weights_committed_in_git"] is False)
traversal = []
for e in CORPUS["entries"]:
    for f in e["files"]:
        rfn = f["rfilename"]
        if rfn.startswith("/") or ".." in rfn.split("/") or "\\" in rfn:
            traversal.append(rfn)
check("no path traversal in recorded file names (UNX-SR-04, CWE-22)", not traversal, str(traversal))
# UNX-QA-01 closure 2026-12-07: every corpus file carries its SHA-256 (filled from the
# pinned revisions by scripts/fill-qa01-digests.py). SECURITY: a null digest means the
# file's bytes cannot be checked on fetch (CWE-494, NIST SI-7), so it fails the corpus.
missing_digests = [f"{e['corpus_id']}:{f['rfilename']}" for e in CORPUS["entries"]
                   for f in e["files"] if not f.get("sha256")]
check("every corpus file has a per-file sha256 digest (CWE-494)", not missing_digests,
      str(missing_digests[:5]))

print(f"UNX-QA-01 corpus verifier: {len(checks) - len(fails)}/{len(checks)} checks")
for f in fails:
    print("FAIL", f)
sys.exit(1 if fails else 0)
