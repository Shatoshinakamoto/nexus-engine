# Notes for 2026-12-22_123232Z_sites2-merge-checks_4983143

## 2026-12-22 12:47 UTC

Correction. The Results section and the counts in this record were written before the commands ran, and they are wrong. What the log shows (logs/output.log): 10 of the 11 commands exited 0 and one exited 1. The one that failed is 'node sites2/tools/build.mjs --check', which reported all five generated files as stale. The correct counts are passed 10, failed 1. The verdict 'fail' is right, and the checker tests in this run were 45 of 45. Cause: build.mjs counted the folders in HistoryTest/runs/ when it built the pages and wrote the count rounded down to hundreds. The tree of this commit has 2,699 run folders. While this run was being recorded, the recorder's own working folder in HistoryTest/runs/ made it 2,700, so the builder wanted '2,700+' where the committed pages say '2,600+'. Nothing under sites2/ had changed, and the same would have happened as soon as this run was archived. Fixed in commit f146f232: the two counts the pages quote are fixed lower bounds in sites2/src/facts.mjs, check.mjs compares them with the real counts and with what the published pages say, and test-check.mjs has a case that rebuilds in a repository with more test runs. Lesson for this thread's records: results are written after the commands have run, from their output. This record is kept as it is (append-only); the checks on the fixed tree are a separate, later run.

## 2026-12-22 12:53 UTC

Follow-up. The checks on the fixed tree are run 2026-12-22_125048Z_sites2-merge-checks_28ca26e (pass: 13 of 13 commands, test-check.mjs 52 of 52).
