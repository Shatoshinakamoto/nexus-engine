# NTI-44 porting eval: qwen2.5-coder-1.5b-instruct-q8_0 (nexus)

pass@1: 0/7

| app | function | status | verify (failed/total) | speedup/call | port s |
|---|---|---|---|---|---|
| fuzzy-dedupe | fuzzy.find_duplicates | fail | 33/33 | - | 132.8 |
| fuzzy-dedupe-ts | fuzzy.findDuplicates | fail | 35/35 | - | 50.5 |
| fuzzy-dedupe-go | main.findDuplicates | fail | 37/37 | - | 45.3 |
| fuzzy-dedupe-php | fuzzy.Fuzzy.findDuplicates | fail | 36/36 | - | 41.3 |
| fuzzy-dedupe-rb | fuzzy.find_duplicates | fail | 37/37 | - | 37.1 |
| fuzzy-dedupe-cpp | fuzzy.find_duplicates | fail | 0/0 | - | 124.5 |
| mandelbrot-c | mandelbrot.mandelbrot | fail | 53/53 | - | 47.2 |
