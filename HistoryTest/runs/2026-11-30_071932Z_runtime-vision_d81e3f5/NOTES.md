# Notes for 2026-11-30_071932Z_runtime-vision_d81e3f5

## 2026-11-30 07:34 UTC

The 'uncommitted changes' flag: while the run was in progress, docs pages and the next stage's (NRT-2 embeddings) source edits were being written in the same checkout. The nexus-runtime binary under test was built from the exact tree of commit d81e3f56 before the run started and was not rebuilt during it (the NRT-2 build went to a separate target directory). Picture digests are printed at the top of logs/output.log. Model: Ollama gemma3:4b model blob sha256:f06e91e1... and projector blob sha256:7a50f960..., converted with nexus-ollama compile --policy q8_0.
