# Notes for 2026-12-02_011955Z_runtime-vision_213cbdb

## 2026-12-02 01:24 UTC

Review 2026-12-02: the bee picture answer was "beetle" (wrong insect). The test passed only because it checked for the substring "bee". The reference match (soft tokens and logits) and the coco answer stand; the bee answer check is a false pass. The test now matches whole words and asks two bee questions (flower colour, animal); see the next runtime-vision run.
