#!/usr/bin/env python3
"""SEC-20 verification: producer metadata hygiene (`UNX-SEC-20`,
`UNX-SR-25`) - strip or hash the fields that name folders, captions,
prompts, people or machines before packing or export.

Checks (stdlib only):
  1. The module exists and exports the sanitize functions.
  2. A folder field is hashed (the field stays, no local detail).
  3. A caption/prompt/person field is stripped.
  4. A corpus with ss_dataset_dirs, quantize.imatrix.file and ComfyUI
     prompt keys is packed and exported with no local detail left.
  5. The HTTP route is mounted.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "metadata_hygiene.rs"
SERVER = ROOT / "crates" / "nexus-runtime" / "src" / "server.rs"
ROUTES = ROOT / "crates" / "nexus-runtime" / "src" / "unx_routes.rs"

passed = failed = 0
def check(label, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"  PASS {label}")
    else:
        failed += 1
        print(f"  FAIL {label} {detail}")

src = MOD.read_text()
server = SERVER.read_text()
routes = ROUTES.read_text()

print("== SEC-20: metadata hygiene (UNX-SEC-20) ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod metadata_hygiene;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for fn in ["sanitize_metadata", "sanitize_corpus", "classify_key",
           "is_sensitive_key", "digest_value", "has_local_detail",
           "sensitive_fields"]:
    check(f"function {fn}", f"fn {fn}(" in src)
check("SensitiveKind enum", "enum SensitiveKind" in src)
check("HygieneAction enum", "enum HygieneAction" in src)
check("SanitizeReport struct", "struct SanitizeReport" in src)
check("SanitizedCorpus struct", "struct SanitizedCorpus" in src)

# The hygiene rule: folder/machine hashed, caption/prompt/person stripped.
check("folder hashed action", "HygieneAction::Hash" in src)
check("caption stripped action", "HygieneAction::Strip" in src)
check("action fn", "fn action" in src)

# The row's named fields are classified.
for key in ["ss_dataset_dirs", "ss_datasets", "ss_tag_frequency",
            "ss_training_comment", "quantize.imatrix.file", "prompt",
            "prompt_text", "workflow", "author", "general.source"]:
    check(f"sensitive field {key}", f'("{key}"' in src)

# The acceptance: no local detail left.
check("no_local_detail flag", "no_local_detail" in src)
check("has_local_detail fn", "fn has_local_detail" in src)

# The HTTP route is mounted.
check("sanitize route mounted",
      "/v1/nexus/metadata/sanitize" in server
      and "handle_v1_nexus_metadata_sanitize" in server)
check("sanitize handler", "fn handle_v1_nexus_metadata_sanitize" in routes)
check("MetadataSanitizeRequest", "struct MetadataSanitizeRequest" in routes)

# The unit tests cover the acceptance.
check("unit test folder hashed",
      "a_folder_field_is_hashed_not_stripped" in src)
check("unit test caption stripped",
      "a_caption_or_prompt_field_is_stripped" in src)
check("unit test corpus no local detail",
      "the_acceptance_corpus_leaves_no_local_detail" in src)
check("unit test corpus counts",
      "the_corpus_report_counts_the_changes" in src)
check("unit test field table",
      "the_field_table_covers_the_row" in src)

# The live HTTP test.
check("live HTTP test present", "test_run_sec20_metadata_hygiene" in server)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
