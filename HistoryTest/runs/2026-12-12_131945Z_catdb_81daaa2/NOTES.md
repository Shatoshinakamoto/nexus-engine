# Notes for 2026-12-12_131945Z_catdb_81daaa2

## 2026-12-12 13:24 UTC

1 failure: lessons_share_lab looked up the same error with a different last path part (/tmp/build-99 vs /other/dir), which the new shape rule (file names kept) treats as a different lesson. Fixed: digit runs in file names are generic, and the lab looks up /other/build-7. Re-run follows.
