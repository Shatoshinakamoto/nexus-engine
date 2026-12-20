# Notes for 2026-12-19_135143Z_sitelearn-nxdb53_1a07007

## 2026-12-19 13:52 UTC

NXDB-53 (thread Match catdb and .dbrt capabilities in NXDB): whole nexus-sitelearn suite with the new sink module. New tests: site_learning_e2e::learns_a_site_into_an_nxdb_store (crawl into <dir>/web.nxdb, composer answer holds the turbopump page, no secret or noindex text stored, refresh keeps one copy per page, catdb_only refusals for bundle and .dbrt export, forget_site empties the store) and sink::tests (topic mapping, fixed error codes, seed store created and emptied, duplicate teach, reopen). Bench (examples/nxdb53_sink_bench.rs, 541 docs pages, release build): NXDB found 521/541 vs catdb 190/541, write 2.22 vs 4.04 s, 5.9 vs 11.6 MB, query p50 3.65 vs 1.91 ms.
