# NTI-44 porting eval: MOCK-reference (reference)

pass@1: 7/7

| app | function | status | verify (failed/total) | speedup/call | port s |
|---|---|---|---|---|---|
| fuzzy-dedupe | fuzzy.find_duplicates | pass | 0/33 | 226.19x | 37.4 |
| fuzzy-dedupe-ts | fuzzy.findDuplicates | pass | 0/35 | 35.41x | 44.3 |
| fuzzy-dedupe-go | main.findDuplicates | pass | 0/37 | 29.91x | 22.3 |
| fuzzy-dedupe-php | fuzzy.Fuzzy.findDuplicates | pass | 0/36 | 152.30x | 12.9 |
| fuzzy-dedupe-rb | fuzzy.find_duplicates | pass | 0/37 | 1014.69x | 26.2 |
| fuzzy-dedupe-java | - | scan-failed | - | - | - |
| fuzzy-dedupe-cpp | fuzzy.find_duplicates | pass | 0/38 | 4.20x | 25.6 |
| mandelbrot-c | mandelbrot.mandelbrot | pass | 0/53 | 1.85x | 25.7 |
| fuzzy-dedupe-cs | - | skipped | - | - | - |
| fuzzy-dedupe-r | - | skipped | - | - | - |
| fuzzy-dedupe-ps | - | skipped | - | - | - |
| fuzzy-dedupe-kt | - | scan-failed | - | - | - |
| fuzzy-dedupe-java-build | - | scan-failed | - | - | - |
