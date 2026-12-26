# Notes for 2026-12-26_134730Z_library_5d869ac

## 2026-12-26 13:53 UTC

Finding: 'get europe-pmc PMC13888820' without --file stopped with access_denied because europepmc.org answered HTTP 403 to the HTML rendering, so the XML was not fetched and learn/forget had nothing to act on (both exit 1). The run's exit code is 0 only because the scratch script reports each step's exit code instead of stopping; the verdict for the download step is a failure. Fixed in the next commit (download all skips refused files and lists them). Public SQL: port 5306 refused from the cloud (sql_backend), PC check KNOW-PC-1.
