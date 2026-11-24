#!/usr/bin/env python3
"""Run the repository's five documentation tests directly, without building the product.

Purpose:
    The docs tests T1-F20-01, T1-F20-02, T1-F20-03, T2-F20-03 and T2-F20-04 in tests/e2e/
    only need the repository root, so this script calls them as plain functions with a
    small stand-in context. It is the quick check to run after a docs-only change.
    See docs/commands/docs-tests.md.
Inputs:   optional repository root (default: the repository this script is in).
Outputs:  one PASS or FAIL line per test; exit 0 when all pass, 1 otherwise.
Trust boundary: imports the repository's own test modules (trusted code under review).
Security: read-only; no network, no subprocess; Python standard library only.
Dependencies: none beyond Python 3.9+ and the repository's tests/e2e package.
"""
import sys, types, pathlib
# Default to this script's repository so it can be run from any folder.
root = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent
# SECURITY: only the repository's own tests/e2e package is put on the import path;
# nothing outside the repository is imported (CWE-427).
sys.path.insert(0, str(root))
import tests.e2e.tier1_f11_f20 as t1
import tests.e2e.tier2_f11_f20 as t2
# The five docs tests read only ctx.repo_root, so a namespace with that one field is enough.
ctx = types.SimpleNamespace(repo_root=root)
wanted = [
    (t1, 'test_t1_f20_01_docs_core_files_and_specs_mirror'),
    (t1, 'test_t1_f20_02_docs_features_seven_sections'),
    (t1, 'test_t1_f20_03_docs_commands_config_and_files'),
    (t2, 'test_t2_f20_03_static_scan_no_hardcoded_secrets'),
    (t2, 'test_t2_f20_04_docs_relative_links_and_index_completeness'),
]
bad = 0
for mod, name in wanted:
    fn = getattr(mod, name)
    # The @e2e_test decorator wraps the function; call the original.
    fn = getattr(fn, '__wrapped__', fn)
    try:
        fn(ctx)
        print('PASS', name)
    except Exception as e:  # report and continue so every test is shown
        bad += 1
        print('FAIL', name, '::', type(e).__name__, str(e)[:300])
sys.exit(1 if bad else 0)
