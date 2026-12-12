# Notes for 2026-12-12_123205Z_fast-anything-vendor_74b5306

## 2026-12-12 12:33 UTC

Analysis 2026-12-12: manifest verify passed (162 files, 0 mismatched). Upstream build passed. 302 of 304 upstream tests passed, including marketplaces_list_the_plugin (fixed by restoring .agents/). The 2 failures are java::tests::nan_and_infinity_travel_tagged and java::tests::the_recorder_adds_edge_cases: javac 'cannot find symbol FastAnythingRec' because upstream needs Java 22+ (multi-file source launch, JEP 458) and this container has OpenJDK 21.0.13. Not a NEXUS change and not a fork defect. Read as partial: fork is intact and works; Java port path needs JDK 22+ (documented in docs/features/fast-anything.md).
