# NTI-44 porting eval: qwen2.5-coder-7b-instruct-q4_k_m (nexus)

pass@1: 2/5

| app | function | status | verify (failed/total) | speedup/call | port s |
|---|---|---|---|---|---|
| fuzzy-dedupe | fuzzy.find_duplicates | fail | 17/33 | - | 482.7 |
| fuzzy-dedupe-ts | fuzzy.findDuplicates | timeout | - | - | 2400.1 |
| fuzzy-dedupe-go | main.findDuplicates | pass | 0/37 | 2.34x | 1632.1 |
| fuzzy-dedupe-cpp | fuzzy.find_duplicates | fail | 38/38 | - | 1259.2 |
| mandelbrot-c | mandelbrot.mandelbrot | pass | 0/53 | 1.00x | 971.6 |
