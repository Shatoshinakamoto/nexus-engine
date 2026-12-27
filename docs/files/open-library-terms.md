# `registry/open-library-terms-v1.json`: how programs may reach each public source

What: the terms record of the [open library](../features/open-library.md) (task `KNOW-13`). For each source it says
how a program may reach it (documented API, official export, or not without a key), which hosts it may call, how
often, where the terms are written and when they were read. For each public database service it lists the published
servers and user. Read by `crates/nexus-library/src/terms.rs` (`TermsRegistry::bundled`, compiled into the crate and
the runtime with `include_str!`). Schema `nexus-open-library-terms/v1`.

Not to be mixed up with `registry/open-knowledge-sources-v1.json`, the catalogue of collections (`KNOW-01..12`).

## Format

```json
{
  "schema": "nexus-open-library-terms/v1",
  "updated": "2026-12-26",
  "sources": [
    { "id": "zenodo", "title": "Zenodo", "home": "https://zenodo.org/", "connector": "zenodo", "access": "api",
      "search_endpoint": "https://zenodo.org/api/records", "terms_url": "https://...", "hosts": ["zenodo.org"],
      "rate": { "min_interval_ms": 2000, "per_minute": 30, "single_connection": false },
      "rate_source": "published", "automated": true, "default_licence": "unknown", "notes": "...",
      "checked": "2026-12-26" }
  ],
  "public_sql": [
    { "id": "ensembl-mysql", "engine": "mysql", "servers": [{ "host": "ensembldb.ensembl.org", "port": 5306 }],
      "user": "anonymous", "database_pattern": "^[a-z0-9_]{1,64}$", "automated": true, "min_interval_ms": 2000,
      "max_rows": 1000, "licence": "LicenseRef-Ensembl-open-data", "terms_url": "https://...", "checked": "2026-12-26" }
  ]
}
```

Rules the parser enforces (a file that breaks one is refused as a whole): ids of lowercase letters, digits and
dashes, no duplicates; `connector` from the fixed list (or `none`); `access` one of `api`, `official-export`,
`key-needed`; every link HTTPS; hosts bare names (no path, port or credentials); `min_interval_ms` 1,000..600,000 and
`per_minute` 1..60; `rate_source` `published` or `nexus-default`; dates `YYYY-MM-DD`; SQL `database_pattern` of the
form `^[CLASS]{min,max}$` only; `max_rows` 1..10,000.

## Entries (all added 2026-12-26 by the open library thread, at the owner's Section A-8 request)

| Entry | Why it is there | Pace and rules recorded |
|---|---|---|
| `internet-archive` | Books, texts and data named by the owner | Advanced Search API; no published limit, NEXUS default one call each 2 s, 20 a minute; items without `licenseurl` stay unknown |
| `arxiv` | Open papers | API terms: one call each 3 s, one connection; default licence arXiv non-exclusive (keep for research, no passing on, no teaching); metadata CC0; no endorsement implied |
| `huggingface-datasets` | Open datasets (large labs publish there) | Published anonymous limit 500 Hub calls per 5 minutes per address; NEXUS 60 a minute; gated datasets never downloaded |
| `zenodo` | Research data and papers | Published 30 a minute and 25 per page without a token; only `access_right` open |
| `github-repos` | Repositories named by the owner | Search 10 a minute without a token; README from `raw.githubusercontent.com` only |
| `europe-pmc` | Open access biomedical articles | No published limit; NEXUS one call a second; `OPEN_ACCESS:y` only |
| `project-gutenberg` | Public-domain books | Website is for people; the offline catalogue `pg_catalog.csv.gz` (public domain) is read once a week at most; book files only from a mirror the person sets |
| `openalex` | Scholarly metadata | Needs an API key since 13 February 2026; listed, not reachable (`KNOW-24`) |
| `ensembl-mysql` | Public genome databases named "public SQL servers" by the owner | Published for anonymous use (user `anonymous`, no password); NEXUS one query each 2 s |
| `ucsc-genome-mysql` | Same | User `genome`; UCSC asks for no heavy queries and no program-driven use, so `automated: false` and one query each 10 s |

## Changing entries

Add or change an entry only after reading the source's current terms page and robots.txt yourself; put that page in
`terms_url` and the day in `checked`. Never raise a pace above what the source publishes; where it publishes nothing,
keep the NEXUS default and `rate_source: nexus-default`. A public database server goes in only when its operator
publishes it for public use. Changes are reviewed like code (pull request, owner approval).

Risks of a wrong entry: a pace too high can get the owner's address blocked and break the source's terms; a host list
too wide lets answers point the library at hosts it should not call (the SSRF guard still refuses private
addresses); `automated: true` on a source that forbids program use breaks its terms.
