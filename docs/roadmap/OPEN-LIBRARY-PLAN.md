# Open library: public books, papers, datasets and public databases (KNOW-13..24)

Owner request (2026-12-26, Section A-8 of the big message): a catalogue of public books, repositories, datasets and
public database servers, with keyword search, a preview, hand-picking or a fully automatic mode, and one button that
downloads or trains (including database-style models such as catdb and NXDB). Sources named: EbookFoundation's
free-programming-books and its search, justinhartman's UI/UX design library, the University of Minnesota Open
Textbook Library, the Internet Archive, GitHub, Codeberg, public SQL servers, and datasets from large labs.

Coordinator note kept as a rule here: "free to read" often does not mean free to pass on or to train on. Every source
records its licence and terms, robots rules and rate limits are respected, official exports and APIs come first, and
the person sees what each item allows. Only database servers published for public use are reached.

IDs `KNOW-13` onward continue the catalogue rows `KNOW-01..12` that live in the monorepo plan
(`Nexus-Mono-Repo docs/roadmap/project-plans/A4-A9-RESEARCH-ARCHITECTURE-AND-UI-PLAN.md` section 5). `KNOW-01..12`
built the bundled catalogue (`registry/open-knowledge-sources-v1.json`, `open_knowledge.rs`, the Open-knowledge card);
this plan adds the live library on top. Feature page: [open library](../features/open-library.md).

## 1. What existed and what was missing

| Piece | What it does | Gap it left |
|---|---|---|
| Open-knowledge catalogue (`KNOW-01..12`) | 35 bundled sources with a licence each, search, a JSONL list for one destination, read-only SQL text check | Fetched nothing; licence badges mixed up a code repository's licence with its content's; the card's words promised downloads |
| Site learning (`nexus-sitelearn`) | Polite, SSRF-guarded crawl of one site into catdb | Pages, not items with a licence; no per-source API terms |
| catdb | Category tree, routed context, exact teach | Needs text and a source label; knows nothing of licences |

## 2. Design in one picture

```mermaid
flowchart LR
  T[terms record<br/>registry/open-library-terms-v1.json] --> L[nexus-library]
  L -->|search / lookup| C[7 connectors<br/>IA, arXiv, HF, Zenodo, GitHub, Europe PMC, Gutenberg]
  C -->|polite fetch| F[nexus-sitelearn fetch<br/>HTTPS, public IPs, host list, caps]
  L --> G{licence gate<br/>fails closed}
  G -->|download allowed| S[library store<br/>sha256 files, provenance record, ledger]
  G -->|train allowed| K[catdb teach<br/>source label carries licence]
  R[auto rule] --> L
  Q[public SQL<br/>Ensembl, UCSC] -->|read-only session| L
```

Decisions:
- **Two terms layers.** The catalogue says what a collection is; the terms record says how a program may reach a
  source (API or export, pace, hosts, terms page, date checked, whether automatic use is allowed).
- **Licence per item, fail closed.** Unknown licence: only the source page may be opened. No-derivatives: no
  teaching. Non-commercial: teaching only after the person says their use is non-commercial. Share-alike: teaching
  and passing on only after the person accepts share-alike duties. arXiv's default licence: keep for research, never
  pass on or teach. Gated, restricted, embargoed or not-open-access items: no download.
- **robots.txt vs API terms.** Files are fetched only where robots.txt allows (with its crawl delay). Documented API
  endpoints follow the source's API terms, because several API hosts disallow crawling while inviting API use
  (`export.arxiv.org` robots says `Disallow: /`, its API terms allow one call each 3 s).
- **Downloads start from the source's record.** A caller names a source and an id; the library fetches the source's
  own record (`Library::lookup`) before downloading, so nobody can hand in a better licence or a file link.
- **Runtime without MySQL.** The runtime uses the crate without the `public-sql` feature; public SQL is in the CLI.

## 3. Tasks

| ID | Task | Status | Done when |
|---|---|---|---|
| KNOW-13 | Terms record `registry/open-library-terms-v1.json`: 8 sources + 2 public SQL services, each with access kind, hosts, pace, terms page, date checked, automatic yes/no; validated parser | done 2026-12-26 | Parser refuses bad pace, hosts with paths, unknown connectors, wrong schema (tests) |
| KNOW-14 | Catalogue licence fixes from the safety review: OpenStax repos CC BY-NC-SA 4.0 (LICENSE read 2026-12-26); code licences of corpus repos no longer shown as content licences (`verify-per-file`, `tool_licence`); link lists say the licence covers the list (`licence_scope`); wording says "N sources, M with a licence recorded"; the Open-knowledge card says it makes a list only | done 2026-12-26 | Rust and TS tests pin the new licences and wording |
| KNOW-15 | Connectors for Internet Archive, arXiv, Hugging Face datasets, Zenodo, GitHub, Europe PMC, Project Gutenberg (offline catalogue); pure parsers tested on recorded answers | done 2026-12-26 | Fixture tests; live searches on all 7 recorded in HistoryTest |
| KNOW-15b | arXiv per-paper licence from the OAI-PMH `arXivRaw` record, so CC-licensed papers can be taught | planned | A CC BY paper shows `teach yes`; others keep the default licence |
| KNOW-16 | Polite fetcher: per-source minimum gap and per-minute window, robots.txt for files (404 = no rules, other failures = refuse), `Purpose::Api` and `Purpose::Data` in `nexus-sitelearn` fetch | done 2026-12-26 | Pacing test (two calls at least the gap apart); robots refusal codes |
| KNOW-17 | Library store and downloads: content-addressed files, provenance record per item (licence, terms page and date, who picked it), checksum check (SHA-256/SHA-1/MD5 as the source publishes), JSONL ledger of every action and refusal | done 2026-12-26 | Store tests; live downloads with a verified Zenodo MD5 |
| KNOW-18 | Teach downloaded items into catdb (text, Markdown, HTML, JATS XML, JSON/CSV; PDF/EPUB through the document converter), licence checked again under the current switches | done 2026-12-26 | Test refuses ND; live: Europe PMC XML and GitHub READMEs taught |
| KNOW-19 | Automatic rules: words, sources (automatic ones only), need (download or train), licence and format filters, item and byte caps; plan first, then download (and teach) | done 2026-12-26 | Plan test; live rule run downloaded and taught 2 items |
| KNOW-20 | Public SQL: published Ensembl and UCSC servers only, read-only session, statement gate, row cap, pacing per service, UCSC marked not for automatic use | done 2026-12-26 (live run open: KNOW-PC-1) | Gate tests; live query from the PC |
| KNOW-20b | Public SQL from the desktop (runtime with a MySQL client, or a helper process) | planned | Desktop query of Ensembl with the same gate |
| KNOW-21 | Runtime routes `/v1/nexus/library/*` (off by default, refused in offline mode) and the desktop Library card (switches, live search with licence badges, download, teach, find-and-train rule, items list) | done 2026-12-26 (window check open: KNOW-PC-2) | Route tests, endpoint parity fixtures, UI helper tests |
| KNOW-22 | Command `nexus-library` (sources, search, preview, get, learn, auto, list, forget, sql) | done 2026-12-26 | Live runs recorded |
| KNOW-23 | Docs: this plan, feature page, command page, terms file page, `library.json` page, change and security logs | done 2026-12-26 | `check:docs`-style link check passes |
| KNOW-24 | API keys for sources that need one (OpenAlex since 13 Feb 2026), kept in the OS key store, never in files | planned | OpenAlex search with a stored key |
| KNOW-25 | More connectors: Open Library, DOAB/OAPEN (both refused from the cloud on 2026-12-26), Codeberg, Software Heritage, Kaggle (needs a key) | planned | Each with terms recorded and fixture tests |
| KNOW-26 | Codeberg and GitHub repositories as code-learning items through the site-learning code path, with the repository's licence | planned | A licensed repository taught with its licence in every passage label |
| KNOW-27 | NXDB as a teaching target beside catdb | planned | One item taught into an NXDB store |

PC checks (not tasks): **KNOW-PC-1** public SQL against `ensembldb.ensembl.org` (port 3306 is closed from the cloud);
**KNOW-PC-2** the Library card in the desktop window: switch on (native confirmation), search, download, teach;
**KNOW-PC-3** a Gutenberg mirror template and one book downloaded and taught.

## 4. Sources checked on 2026-12-26

Pace, terms and quirks are in [the terms file page](../files/open-library-terms.md). In short: arXiv one call each
3 s; Zenodo 30 a minute and 25 per page without a token; GitHub search 10 a minute without a token; Hugging Face 500
Hub calls per 5 minutes per address (shared cloud addresses run out: the library reports `rate_limited`); Internet
Archive and Europe PMC publish no limit, so NEXUS uses its own (one call each 2 s and 1 s). Project Gutenberg's site is
for people; programs use its offline catalogue and a mirror. OpenAlex needs a key since 13 February 2026.
