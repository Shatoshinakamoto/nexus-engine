# Notes for 2026-12-20_125502Z_desktop-convert-nxdb51-fix_96bc882

## 2026-12-20 12:57 UTC

PC check 2026-12-20 found chat by 'x.nxdbm' answered 404 (validate_model_name stripped .nxdbm) and an empty .convert-staging left. Fix: suffix kept in model names, stripped only when building the output; empty staging folder removed. New assertions in desktop_convert_to_and_from_an_nxdb_model_folder (chat 200, no staging). Runtime lib 1494, HTTP 3/3, families 5/5. Verdict: pass.
