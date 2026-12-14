# NTI-44 porting eval: qwen2.5-coder-7b-instruct-q4_k_m (nexus)

pass@1: 1/7

| app | function | status | verify (failed/total) | speedup/call | port s |
|---|---|---|---|---|---|
| fuzzy-dedupe | fuzzy.find_duplicates | fail | 0/0 | - | 800.7 |
| fuzzy-dedupe-ts | fuzzy.findDuplicates | fail | 0/0 | - | 556.9 |
| fuzzy-dedupe-go | main.findDuplicates | fail | 0/0 | - | 692.9 |
| fuzzy-dedupe-php | fuzzy.Fuzzy.findDuplicates | fail | 0/0 | - | 436.4 |
| fuzzy-dedupe-rb | fuzzy.find_duplicates | fail | 33/37 | - | 436.7 |
| fuzzy-dedupe-cpp | fuzzy.find_duplicates | fail | 0/0 | - | 503.3 |
| mandelbrot-c | mandelbrot.mandelbrot | pass | 0/53 | 1.04x | 424.4 |
