# Notes for 2026-12-22_125048Z_sites2-merge-checks_28ca26e

## 2026-12-22 12:53 UTC

After this run, three docs files gained lines that link to it and to the three merge-check runs before it (docs/features/sites2-prototype.md section 8, docs/CHANGELOG.md, docs/SECURITY-LOG.md), the roadmap inventory files and the test-history index were regenerated, and a note was added to run 2026-12-22_123232Z_sites2-merge-checks_4983143. Nothing under sites2/ changed. On that final tree these were run again and exited 0: python3 scripts/docs-tests.py (6 of 6), python3 -I scripts/master-roadmap-inventory.py --check (735 documents), node sites2/tools/build.mjs --check (5 files up to date), node sites2/tools/check.mjs (all checks passed; 2,715 run folders, this run included) and python3 -I scripts/mend_conflicts.py --check (0 files with markers). They are written down here and not archived as a further run, because a run that links to itself from the docs it checks cannot be finished.

## 2026-12-22 13:02 UTC

Precision. Of the test commands of the CI job e2e-validate, this run has the compile check, the suite validation, the unit test discovery (with the container's system Python 3.13.18, where the job uses a virtual environment on Python 3.11) and the conflict-marker check. It does not have the two test scripts of the job's step 'Test Track 2 converter and weight compiler' (research/converter/test_gguf_reader.py and research/weight-compiler/test_compile_weights.py), so 'the Python steps of the e2e-validate job' in the text above says too much. Those two scripts and the unit test discovery in a virtual environment are run 2026-12-22_130120Z_sites2-ci-replay_6960d75 (pass, 3 of 3 commands).
