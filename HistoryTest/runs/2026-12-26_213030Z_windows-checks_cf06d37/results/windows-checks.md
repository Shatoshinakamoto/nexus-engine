# Windows checks X-1 to X-16, build cf06d37b1, 2026-12-26

Written down from the written report of the PC run. The full logs stay on the PC and are not in this folder.

| Id | Result | Detail |
|---|---|---|
| X-1 | PASS | Nine commands, 0 failed |
| X-2 | PASS, two limits | No chat was measured, so the event log was made by hand; the second start closed it. A `.workspaces` folder that was opened by hand stayed readable to others until the next workspace was made, as the pages say |
| X-3 | PASS | |
| X-4 | PASS | `key.pem` only through its unit tests |
| X-5, X-6 | PASS | |
| X-7 | PASS | With 32 tokens nothing shows before the end, because the text check holds back about that much |
| X-12 | FAIL, then repaired | `update sign` wrote the file although the free-space floor of `growth-limits` was above the free space. The repair is in the change that adds this record; the repeat on Windows is open (X-16) |
| X-15 | PASS | 28 of 28, and `fqk_ide_start` |
| X-8 to X-11, X-13, X-14, X-16 | NOT RUN when this was written | |
