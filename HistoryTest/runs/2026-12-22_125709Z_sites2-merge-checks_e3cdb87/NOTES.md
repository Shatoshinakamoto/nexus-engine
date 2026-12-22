# Notes for 2026-12-22_125709Z_sites2-merge-checks_e3cdb87

## 2026-12-22 12:58 UTC

Correction. The log of this run is logs/output2.log. The section 'How it was run' names it logs/output.log, which is the name used in the run before this one.

## 2026-12-22 13:02 UTC

Precision. Of the test commands of the CI job e2e-validate, this run has the compile check, the suite validation, the unit test discovery (with the container's system Python 3.13.18, where the job uses a virtual environment on Python 3.11) and the conflict-marker check. It does not have the two test scripts of the job's step 'Test Track 2 converter and weight compiler' (research/converter/test_gguf_reader.py and research/weight-compiler/test_compile_weights.py), so 'the Python steps of the e2e-validate job' in the text above says too much. Those two scripts and the unit test discovery in a virtual environment are run 2026-12-22_130120Z_sites2-ci-replay_6960d75 (pass, 3 of 3 commands).
