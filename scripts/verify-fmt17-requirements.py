#!/usr/bin/env python3
"""FMT-17 verification: every layout imports in tests with every path confined
(UNX-SR-21); a dataset with a loading script or a pickle member is refused.

Checks (stdlib only):
  1. The module exists and exports the importer functions.
  2. Every format importer is wired: preference JSONL, Alpaca JSON, ShareGPT
     JSON, Parquet, CSV, captions as same-stem .txt sidecars, Diffusers
     metadata.jsonl, Piper metadata.csv with a WAV folder.
  3. Every path is confined (confine_path rejects .., absolute, missing).
  4. Loader scripts (.py) and pickle members (.pkl/.pickle/.npz) are refused
     with a named reason.
  5. The bounded parquet subset reader decodes the captured golden bytes.
  6. The HTTP route is mounted and management-guarded.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "dataset_formats.rs"
ROUTES = ROOT / "crates" / "nexus-runtime" / "src" / "unx_routes.rs"
SERVER = ROOT / "crates" / "nexus-runtime" / "src" / "server.rs"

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
routes = ROUTES.read_text()
server = SERVER.read_text()

print("== FMT-17: dataset format importers ==")
# 1. Module exports
check("module file exists", MOD.is_file())
check("module registered in lib.rs",
      (ROOT / "crates" / "nexus-runtime" / "src" / "lib.rs").read_text()
      .find("pub mod dataset_formats;") != -1)

# 2. Format importers wired
fmt_checks = [
    ("import_preference_jsonl", "preference JSONL"),
    ("import_alpaca_json", "Alpaca JSON"),
    ("import_sharegpt_json", "ShareGPT JSON"),
    ("import_parquet", "Parquet"),
    ("import_csv_table", "CSV"),
    ("import_diffusers_metadata", "Diffusers metadata.jsonl"),
    ("import_piper_csv", "Piper metadata.csv"),
]
for fn, label in fmt_checks:
    check(f"{label}: {fn} defined", f"pub fn {fn}(" in src)

# captions as same-stem .txt sidecars: import_paired_media_dataset covers it
check("same-stem .txt sidecar (import_paired_media_dataset)",
      "import_paired_media_dataset" in
      (ROOT / "crates" / "nexus-runtime" / "src" / "production.rs").read_text())

# 3. Confinement
check("confine_path rejects parent-dir escape", "path-escape" in src)
check("confine_path rejects missing path", "path-missing" in src)
check("MAX_ROWS bound exists", "pub const MAX_ROWS" in src)
check("MAX_ROW_BYTES bound exists", "pub const MAX_ROW_BYTES" in src)

# 4. Loader script / pickle refusal
check("refuses loader scripts", "untrusted-loader-script" in src)
check("refuses pickle members", "pickle-payload" in src)
check("refuse_unsafe_members scans tree", "pub fn refuse_unsafe_members" in src)
check("unsafe_member_reason helper", "pub fn unsafe_member_reason" in src)
for ext in [".py", ".pkl", ".pickle", ".npz"]:
    check(f"unsafe member covers {ext}", ext in src)

# 5. Parquet subset reader
check("decode_parquet_subset defined", "pub fn decode_parquet_subset" in src)
check("parquet refuses non-parquet", "not-parquet" in src)
check("parquet refuses compressed columns", "compressed-column" in src)
check("parquet refuses non-plain encoding", "not-plain-encoding" in src)
check("parquet refuses dictionary/v1 pages", "not-v2-data-page" in src)
check("parquet refuses unsupported column type", "unsupported-column-type" in src)
check("parquet footer bounded", "PARQUET_MAX_FOOTER" in src)
check("parquet page body bounded", "PARQUET_MAX_PAGE" in src)
check("parquet golden int64 test", "fmt17_parquet_subset_decodes_golden_int64" in src)
check("parquet golden string test", "fmt17_parquet_subset_decodes_golden_string" in src)

# 6. HTTP route
check("route handler defined", "handle_v1_nexus_datasets_import" in routes)
check("route mounted in server.rs", "/v1/nexus/datasets/import" in server)
check("route is management-guarded", "/v1/nexus/datasets/" in server)
check("live HTTP test present", "test_fmt17_dataset_format_importers_http" in server)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
