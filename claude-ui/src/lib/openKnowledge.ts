/**
 * File: claude-ui/src/lib/openKnowledge.ts
 * Purpose: Section A-8 / KNOW-04 — pure client-side open-knowledge catalog search, fail-closed license
 *          policy checks, Search-and-Confirm / Auto-Queue plan builder, and one-button JSONL manifest
 *          exporter mirroring `crates/nexus-runtime/src/open_knowledge.rs` and
 *          `registry/open-knowledge-sources-v1.json`.
 * Security & Legal:
 *  - Fails closed on `verify-per-file`, `unknown`, and `NoDerivs` (`-ND`) licenses for training (`NXDB-79`).
 *  - Blocks `CC-BY-NC-*` unless non-commercial use is explicitly opted in.
 *  - Enforces `https://` URLs without whitespace or control characters (`CWE-20`).
 */

export type IngestDestination = "download_only" | "index_knowledge_db" | "prepare_training_jsonl";

export interface LicensePolicy {
  allowNonCommercial: boolean;
  requireVerifiedLicense: boolean;
}

export interface KnowledgeSource {
  id: string;
  title: string;
  url: string;
  format: string;
  category: string;
  keywords: string[];
  license: string;
  license_verified: boolean;
  commercial_ok: boolean;
  /** What `license` covers: "content" (the works) or "list" (only the list of links; see `content_licence`). */
  licence_scope?: "content" | "list";
  /** For "list" entries: the licence of the linked works, usually "verify-per-file". */
  content_licence?: string;
  /** Licence of the code repository or website describing the content; information only, never used by gates. */
  tool_licence?: string;
  /** Date (YYYY-MM-DD) the licence was read from the source; absent when it was not re-checked. */
  licence_recorded?: string;
  notes: string;
}

/** Plain-words count for the catalogue header: how many entries have a licence recorded that gates can rely on. */
export function describeCatalogLicences(catalog: OpenKnowledgeCatalog): string {
  const total = catalog.sources.length;
  const recorded = catalog.sources.filter((s) => s.license_verified && s.license !== "verify-per-file").length;
  return `${total} sources, ${recorded} with a licence recorded, ${total - recorded} to check per file`;
}

/** The badge text for one entry: what the recorded licence covers and when it was read. */
export function licenceBadgeText(s: KnowledgeSource): string {
  if (s.licence_scope === "list") return `${s.license} (list only; each work: ${s.content_licence ?? "verify-per-file"})`;
  if (s.licence_recorded) return `${s.license} (as recorded ${s.licence_recorded})`;
  return s.license;
}

export interface OpenKnowledgeCatalog {
  schema: "nexus-open-knowledge-catalog/v1";
  updated: string;
  sources: KnowledgeSource[];
}

export interface IngestPlan {
  destination: IngestDestination;
  requireConfirmation: boolean;
  maxAutoQueueItems: number;
  acceptedIds: string[];
  refused: { id: string; reason: string }[];
}

export const BUNDLED_OPEN_KNOWLEDGE_CATALOG: OpenKnowledgeCatalog = {
  schema: "nexus-open-knowledge-catalog/v1",
  updated: "2026-12-26",
  sources: [
    {
      id: "ebookfoundation-free-programming-books",
      title: "Free Programming Books — Master Markdown Index (49 book lists, 41 courses, 21 casts, 11 extras)",
      url: "https://github.com/EbookFoundation/free-programming-books",
      format: "markdown-catalog",
      category: "programming",
      keywords: ["programming", "books", "languages", "cs", "algorithms", "systems", "rust", "go", "python", "compilers"],
      license: "CC-BY-4.0",
      license_verified: true,
      commercial_ok: true,
      licence_scope: "list",
      content_licence: "verify-per-file",
      notes: "Master index repository (CC-BY-4.0, 404k+ stars). Linked third-party books carry their own per-book licences and are tagged verify-per-file by import_fpb_markdown until verified individually.",
    },
    {
      id: "ebookfoundation-fpb-search",
      title: "Free Programming Books Search — Nightly Compiled JSON Feed (fpb.json)",
      url: "https://raw.githubusercontent.com/EbookFoundation/free-programming-books-search/main/fpb.json",
      format: "fpb-json",
      category: "programming",
      keywords: ["programming", "search", "catalog", "languages", "subjects", "json-feed", "multilingual"],
      license: "CC-BY-4.0",
      license_verified: true,
      commercial_ok: true,
      licence_scope: "list",
      content_licence: "verify-per-file",
      notes: "Companion nightly-parsed JSON tree (type=root -> books/courses/casts/more -> language -> sections -> entries) backing ebookfoundation.github.io/free-programming-books-search/.",
    },
    {
      id: "ebookfoundation-free-science-books",
      title: "Free Science Books — Library of Congress Classified Index (EbookFoundation)",
      url: "https://raw.githubusercontent.com/EbookFoundation/free-science-books/master/free-science-books.md",
      format: "markdown-catalog",
      category: "natural-sciences",
      keywords: ["science", "neuroscience", "psychology", "philosophy", "physics", "mathematics", "biology", "chemistry", "lcc"],
      license: "CC0-1.0",
      license_verified: true,
      commercial_ok: true,
      licence_scope: "list",
      content_licence: "verify-per-file",
      notes: "CC0-1.0 index organized by Library of Congress Classification (B Philosophy/Psychology, Q Science/Math/Physics/Chemistry/Biology, R Medicine, T Engineering). Linked third-party books are tagged verify-per-file.",
    },
    {
      id: "umn-computer-org-asm-1e",
      title: "Computer Organization and Assembly Language Programming (1st ed., Wang & Rashed, OTL #2110)",
      url: "https://open.umn.edu/opentextbooks/textbooks/2110.json",
      format: "otl-json",
      category: "computer-architecture",
      keywords: ["assembly", "armv7", "computer-organization", "pipeline", "cache", "virtual-memory", "cse-2312"],
      license: "CC-BY-NC-SA-4.0",
      license_verified: true,
      commercial_ok: false,
      licence_scope: "content",
      notes: "Canonical JSON record for open.umn.edu/opentextbooks/textbooks/computer-organization-and-assembly-language-programming-1st-edition (ISBN 9781648160264, Mavs Open Press, WCAG 2.1 AA).",
    },
    {
      id: "umn-open-textbook-library-csv",
      title: "Open Textbook Library — Full Multi-Discipline Catalog Feed (CSV)",
      url: "https://open.umn.edu/opentextbooks/textbooks.csv",
      format: "otl-csv",
      category: "academic-textbooks",
      keywords: ["textbooks", "mathematics", "business", "engineering", "humanities", "law", "medicine", "social-sciences", "education", "csv-feed"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      notes: "30-column whole-catalog CSV (Otl id, Title, Contributors, License, ISBN13, Subject 1..2, Type/URL 1..6). Each row carries its own license (Attribution, Attribution-NC-SA, Attribution-NoDerivs, GFDL) evaluated per book.",
    },
    {
      id: "umn-open-textbook-library-json",
      title: "Open Textbook Library — Structured REST JSON Feed",
      url: "https://open.umn.edu/opentextbooks/textbooks.json",
      format: "otl-json",
      category: "academic-textbooks",
      keywords: ["textbooks", "json-feed", "libretexts", "pressbooks", "open-education", "university"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      notes: "Live JSON API returning structured contributor, subject, ISBN, accessibility, and multi-format download URLs; import_otl_json maps each book's license individually and blocks NoDerivs from training.",
    },
    {
      id: "openstax-calculus-bundle",
      title: "OpenStax Calculus Volumes 1–3 (CNX Source Bundle)",
      url: "https://github.com/openstax/osbooks-calculus-bundle",
      format: "git-cnxml",
      category: "mathematics",
      keywords: ["calculus", "mathematics", "derivatives", "integrals", "multivariable", "vector-calculus", "openstax"],
      license: "CC-BY-NC-SA-4.0",
      license_verified: true,
      commercial_ok: false,
      licence_scope: "content",
      licence_recorded: "2026-12-26",
      notes: "Peer-reviewed OpenStax college textbook content licensed under CC-BY-4.0 (attribution: OpenStax, Rice University). Note: OpenStax CMS software repos are AGPL-3.0 and never used; only CC-BY-4.0 book content repos are indexed. Licence as recorded from the repository's LICENSE file on 2026-12-26: CC BY-NC-SA 4.0 (the book on openstax.org may state its own licence; check it there before commercial use).",
    },
    {
      id: "openstax-college-algebra-bundle",
      title: "OpenStax College Algebra & Trigonometry Bundle",
      url: "https://github.com/openstax/osbooks-college-algebra-bundle",
      format: "git-cnxml",
      category: "mathematics",
      keywords: ["algebra", "trigonometry", "precalculus", "mathematics", "functions", "openstax"],
      license: "CC-BY-NC-SA-4.0",
      license_verified: true,
      commercial_ok: false,
      licence_scope: "content",
      licence_recorded: "2026-12-26",
      notes: "Peer-reviewed OpenStax mathematics textbook bundle under CC-BY-4.0. Licence as recorded from the repository's LICENSE file on 2026-12-26: CC BY-NC-SA 4.0 (the book on openstax.org may state its own licence; check it there before commercial use).",
    },
    {
      id: "openstax-university-physics-bundle",
      title: "OpenStax University Physics Volumes 1–3",
      url: "https://github.com/openstax/osbooks-university-physics-bundle",
      format: "git-cnxml",
      category: "natural-sciences",
      keywords: ["physics", "mechanics", "thermodynamics", "electromagnetism", "optics", "quantum", "openstax"],
      license: "CC-BY-NC-SA-4.0",
      license_verified: true,
      commercial_ok: false,
      licence_scope: "content",
      licence_recorded: "2026-12-26",
      notes: "Calculus-based three-volume physics textbook under CC-BY-4.0. Licence as recorded from the repository's LICENSE file on 2026-12-26: CC BY-NC-SA 4.0 (the book on openstax.org may state its own licence; check it there before commercial use).",
    },
    {
      id: "openstax-chemistry-bundle",
      title: "OpenStax Chemistry 2e & Atoms First Bundle",
      url: "https://github.com/openstax/osbooks-chemistry-bundle",
      format: "git-cnxml",
      category: "natural-sciences",
      keywords: ["chemistry", "stoichiometry", "thermochemistry", "molecular", "organic", "openstax"],
      license: "CC-BY-NC-SA-4.0",
      license_verified: true,
      commercial_ok: false,
      licence_scope: "content",
      licence_recorded: "2026-12-26",
      notes: "Peer-reviewed general chemistry textbook content under CC-BY-4.0. Licence as recorded from the repository's LICENSE file on 2026-12-26: CC BY-NC-SA 4.0 (the book on openstax.org may state its own licence; check it there before commercial use).",
    },
    {
      id: "openstax-biology-bundle",
      title: "OpenStax Biology 2e & Concepts of Biology Bundle",
      url: "https://github.com/openstax/osbooks-biology-bundle",
      format: "git-cnxml",
      category: "life-sciences",
      keywords: ["biology", "genetics", "cell-biology", "ecology", "evolution", "physiology", "openstax"],
      license: "CC-BY-NC-SA-4.0",
      license_verified: true,
      commercial_ok: false,
      licence_scope: "content",
      licence_recorded: "2026-12-26",
      notes: "Peer-reviewed biology textbook content under CC-BY-4.0. Licence as recorded from the repository's LICENSE file on 2026-12-26: CC BY-NC-SA 4.0 (the book on openstax.org may state its own licence; check it there before commercial use).",
    },
    {
      id: "openstax-anatomy-physiology",
      title: "OpenStax Anatomy and Physiology 2e",
      url: "https://github.com/openstax/osbooks-anatomy-physiology",
      format: "git-cnxml",
      category: "life-sciences",
      keywords: ["anatomy", "physiology", "medicine", "health", "neurobiology", "human-body", "openstax"],
      license: "CC-BY-NC-SA-4.0",
      license_verified: true,
      commercial_ok: false,
      licence_scope: "content",
      licence_recorded: "2026-12-26",
      notes: "Two-semester human anatomy and physiology textbook under CC-BY-4.0. Licence as recorded from the repository's LICENSE file on 2026-12-26: CC BY-NC-SA 4.0 (the book on openstax.org may state its own licence; check it there before commercial use).",
    },
    {
      id: "openstax-psychology",
      title: "OpenStax Psychology 2e",
      url: "https://github.com/openstax/osbooks-psychology",
      format: "git-cnxml",
      category: "social-sciences",
      keywords: ["psychology", "cognition", "neuroscience", "behavior", "development", "openstax"],
      license: "CC-BY-NC-SA-4.0",
      license_verified: true,
      commercial_ok: false,
      licence_scope: "content",
      licence_recorded: "2026-12-26",
      notes: "Introductory psychology textbook content under CC-BY-4.0. Licence as recorded from the repository's LICENSE file on 2026-12-26: CC BY-NC-SA 4.0 (the book on openstax.org may state its own licence; check it there before commercial use).",
    },
    {
      id: "openstax-principles-economics",
      title: "OpenStax Principles of Economics 3e (Macro & Micro)",
      url: "https://github.com/openstax/osbooks-principles-economics-bundle",
      format: "git-cnxml",
      category: "social-sciences",
      keywords: ["economics", "microeconomics", "macroeconomics", "markets", "finance", "policy", "openstax"],
      license: "CC-BY-NC-SA-4.0",
      license_verified: true,
      commercial_ok: false,
      licence_scope: "content",
      licence_recorded: "2026-12-26",
      notes: "Peer-reviewed macroeconomics and microeconomics textbook bundle under CC-BY-4.0. Licence as recorded from the repository's LICENSE file on 2026-12-26: CC BY-NC-SA 4.0 (the book on openstax.org may state its own licence; check it there before commercial use).",
    },
    {
      id: "openstax-introduction-sociology",
      title: "OpenStax Introduction to Sociology 3e",
      url: "https://github.com/openstax/osbooks-introduction-sociology",
      format: "git-cnxml",
      category: "social-sciences",
      keywords: ["sociology", "society", "culture", "demographics", "research-methods", "openstax"],
      license: "CC-BY-NC-SA-4.0",
      license_verified: true,
      commercial_ok: false,
      licence_scope: "content",
      licence_recorded: "2026-12-26",
      notes: "Peer-reviewed sociology textbook content under CC-BY-4.0. Licence as recorded from the repository's LICENSE file on 2026-12-26: CC BY-NC-SA 4.0 (the book on openstax.org may state its own licence; check it there before commercial use).",
    },
    {
      id: "project-gutenberg-catalog-csv",
      title: "Project Gutenberg — Official Public-Domain Catalog Feed (70,000+ Books)",
      url: "https://www.gutenberg.org/cache/epub/feeds/pg_catalog.csv.gz",
      format: "gutenberg-csv-gz",
      category: "humanities-literature",
      keywords: ["gutenberg", "public-domain", "literature", "history", "philosophy", "classics", "ebooks", "epub"],
      license: "public-domain",
      license_verified: true,
      commercial_ok: true,
      licence_scope: "content",
      notes: "Official machine-readable Project Gutenberg feed (5.6 MB gzipped CSV) — use official feeds rather than scraping web search pages, honoring gutenberg.org robot rules and US public-domain terms.",
    },
    {
      id: "internet-archive-public-domain",
      title: "Internet Archive — Verified Public-Domain & CC0 Texts JSON API (3.5M+ Texts)",
      url: "https://archive.org/advancedsearch.php?q=mediatype:texts+AND+licenseurl:*publicdomain*&fl[]=identifier,title,creator,licenseurl,subject&rows=50&page=1&output=json",
      format: "ia-json-api",
      category: "general-knowledge",
      keywords: ["ebooks", "archive", "public-domain", "cc0", "textbooks", "science", "history", "json-api"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      notes: "Filtered strictly to licenseurl:*publicdomain* (CC0 / Public Domain Mark). Respects robots.txt and rate limits; import_internet_archive_json re-verifies each item's licenseurl and downgrades ambiguous items to verify-per-file. The query asks for items marked public domain, but each item's own licenseurl decides; nexus-library checks it item by item (recorded 2026-12-26).",
    },
    {
      id: "justinhartman-ui-ux-design-library",
      title: "UI/UX & Interaction Design Library (119 Curated PDFs across 12 Categories)",
      url: "https://github.com/justinhartman/ui-ux-design-library",
      format: "html-anchor-catalog",
      category: "ui-ux-design",
      keywords: ["ui", "ux", "interaction-design", "mobile-design", "typography", "style-guides", "usability", "wireframes"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      notes: "Repository has no root license and mixes third-party copyrighted books (e.g. About Face) using HTML <a href=\"...pdf\"> cards. Blocked fail-closed from automatic training and redistribution until per-file rights are verified.",
    },
    {
      id: "common-pile-open-corpus",
      title: "Common Pile — Openly Licensed Pre-Training Corpus Pipeline (MIT)",
      url: "https://github.com/r-three/common-pile",
      format: "llm-dataset-pipeline",
      category: "llm-datasets",
      keywords: ["llm", "pretraining", "dataset", "open-license", "public-domain", "cc-by", "arxiv", "gutenberg", "caselaw"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      tool_licence: "MIT",
      notes: "MIT-licensed collection & curation toolkit targeting strictly public-domain and openly licensed sources (Gutenberg, arXiv CC, PeS2o, USGPO, Caselaw, LibreTexts, Wikimedia). MIT is the licence of the code repository or website, not of the texts or data it describes; the content's rights vary per source, so it stays verify-per-file (recorded 2026-12-26).",
    },
    {
      id: "allenai-dolma-toolkit",
      title: "AllenAI Dolma — Open Corpus & Curation Toolkit for OLMo (Apache-2.0)",
      url: "https://github.com/allenai/dolma",
      format: "llm-dataset-pipeline",
      category: "llm-datasets",
      keywords: ["llm", "dolma", "olmo", "deduplication", "filtering", "pretraining", "corpus"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      tool_licence: "Apache-2.0",
      notes: "Apache-2.0 data curation, deduplication, and PII/quality filtering pipeline for transparent LLM training corpora. Apache-2.0 is the licence of the code repository or website, not of the texts or data it describes; the content's rights vary per source, so it stays verify-per-file (recorded 2026-12-26).",
    },
    {
      id: "huggingface-fineweb-2",
      title: "FineWeb-2 — Multilingual Educational Web Pre-Training Pipeline (Apache-2.0)",
      url: "https://github.com/huggingface/fineweb-2",
      format: "llm-dataset-pipeline",
      category: "llm-datasets",
      keywords: ["llm", "fineweb", "multilingual", "educational", "dataset", "filtering"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      tool_licence: "Apache-2.0",
      notes: "Apache-2.0 multilingual educational text curation recipes and dataset definitions. Apache-2.0 is the licence of the code repository or website, not of the texts or data it describes; the content's rights vary per source, so it stays verify-per-file (recorded 2026-12-26).",
    },
    {
      id: "awesomedata-public-datasets",
      title: "Awesome Public Datasets — Topic-Centric Open Data Directory (81k+ stars)",
      url: "https://github.com/awesomedata/awesome-public-datasets",
      format: "markdown-catalog",
      category: "open-datasets",
      keywords: ["datasets", "agriculture", "biology", "climate", "economics", "energy", "finance", "geoscience", "healthcare", "physics"],
      license: "MIT",
      license_verified: true,
      commercial_ok: true,
      licence_scope: "list",
      content_licence: "verify-per-file",
      notes: "MIT-licensed directory across 30+ scientific and economic domains; linked external datasets are checked per source before training.",
    },
    {
      id: "bytewax-realtime-datasets",
      title: "Awesome Public Real-Time & Streaming Datasets (CC0-1.0)",
      url: "https://github.com/bytewax/awesome-public-real-time-datasets",
      format: "markdown-catalog",
      category: "open-datasets",
      keywords: ["realtime", "streaming", "telemetry", "weather", "transit", "finance", "iot", "datasets"],
      license: "CC0-1.0",
      license_verified: true,
      commercial_ok: true,
      licence_scope: "list",
      content_licence: "verify-per-file",
      notes: "CC0-1.0 catalog of public live/streaming data feeds for event-driven RAG and database evaluation.",
    },
    {
      id: "ensembl-public-mysql",
      title: "Ensembl Public Read-Only MySQL Server (Vertebrates & BioMart)",
      url: "https://www.ensembl.org/info/data/mysql.html",
      format: "mysql-public-readonly",
      category: "public-sql-databases",
      keywords: ["mysql", "sql", "genomics", "ensembl", "biomart", "anonymous", "read-only"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      tool_licence: "Apache-2.0",
      notes: "Public anonymous read-only MySQL: ensembldb.ensembl.org:5306 (also useastdb/asiadb, user 'anonymous', no password) and martdb.ensembl.org:5316. Enforce SELECT/SHOW/DESCRIBE-only + row/timeout caps (CWE-89, CWE-400). Apache-2.0 is the licence of the code repository or website, not of the texts or data it describes; the content's rights vary per source, so it stays verify-per-file (recorded 2026-12-26).",
    },
    {
      id: "ensembl-genomes-public-mysql",
      title: "Ensembl Genomes Public Read-Only MySQL Server (Plants, Fungi, Metazoa, Protists)",
      url: "https://useast.ensembl.org/info/data/mysql.html",
      format: "mysql-public-readonly",
      category: "public-sql-databases",
      keywords: ["mysql", "sql", "bioinformatics", "plants", "fungi", "metazoa", "anonymous", "read-only"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      tool_licence: "Apache-2.0",
      notes: "Public anonymous read-only MySQL: mysql-eg-publicsql.ebi.ac.uk:4157 (user 'anonymous', no password). SELECT/SHOW/DESCRIBE-only with bounded query limits. Apache-2.0 is the licence of the code repository or website, not of the texts or data it describes; the content's rights vary per source, so it stays verify-per-file (recorded 2026-12-26).",
    },
    {
      id: "ucsc-genome-public-mysql",
      title: "UCSC Genome Browser Public Read-Only MariaDB/MySQL Servers (US & EU)",
      url: "https://genome.ucsc.edu/goldenPath/help/mysql.html",
      format: "mysql-public-readonly",
      category: "public-sql-databases",
      keywords: ["mysql", "mariadb", "sql", "ucsc", "genome", "read-only", "public-server"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      notes: "Public read-only MariaDB: genome-mysql.gi.ucsc.edu:3306 (US West) & genome-euro-mysql.soe.ucsc.edu:3306 (EU), user 'genome', no password. Track-level licenses vary; verify per table before training or commercial reuse.",
    },
    {
      id: "rnacentral-public-postgres",
      title: "RNAcentral Public Read-Only PostgreSQL Database",
      url: "https://rnacentral.org/help/public-database",
      format: "postgres-public-readonly",
      category: "public-sql-databases",
      keywords: ["postgresql", "postgres", "sql", "rna", "bioinformatics", "read-only"],
      license: "CC0-1.0",
      license_verified: true,
      commercial_ok: true,
      licence_scope: "content",
      notes: "Non-coding RNA public relational database accessed via PostgreSQL (NOT MySQL), REST API, and FTP archive.",
    },
    {
      id: "aws-open-data-parquet-httpfs",
      title: "AWS Open Data Registry — Cloud Parquet/CSV/Zarr (DuckDB httpfs Range Queries)",
      url: "https://registry.opendata.aws/",
      format: "parquet-httpfs",
      category: "public-sql-databases",
      keywords: ["parquet", "duckdb", "httpfs", "s3", "noaa", "sentinel", "census", "osm", "blockchain"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      notes: "Hundreds of petabytes queryable directly via DuckDB httpfs HTTP byte-range pushdown without full download. Check per-dataset license inside the registry before training.",
    },
    {
      id: "google-bigquery-public-datasets",
      title: "Google Cloud BigQuery Public Datasets Catalog (SQL, Requires Free GCP Project)",
      url: "https://cloud.google.com/bigquery/public-data",
      format: "bigquery-sql",
      category: "public-sql-databases",
      keywords: ["google", "bigquery", "sql", "public-datasets", "analytics", "gcs", "parquet"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      notes: "Hosted inside GCP (bigquery-public-data.*). Requires a user GCP project/auth for SQL execution (NOT anonymous MySQL); verify per-dataset license & export rights before training.",
    },
    {
      id: "codeberg-public-api-search",
      title: "Codeberg Public Repository Search API (Forgejo/Gitea REST v1)",
      url: "https://codeberg.org/api/v1/repos/search?q=dataset&includeDesc=true&limit=30&page=1",
      format: "codeberg-json-api",
      category: "codeberg-forges",
      keywords: ["codeberg", "forgejo", "gitea", "ebooks", "datasets", "foss", "api", "json"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      notes: "Community FOSS forge REST API v1 (/api/v1/repos/search). Unauthenticated read access is rate-limited; import_codeberg_repos_json keeps per-repo licenses fail-closed unless explicitly permissive.",
    },
    {
      id: "redpajama-open-corpus",
      title: "RedPajama-Data — Open Replication of Meta LLaMA Training Mixture (Apache-2.0)",
      url: "https://github.com/togethercomputer/RedPajama-Data",
      format: "llm-dataset-pipeline",
      category: "llm-datasets",
      keywords: ["llm", "llama", "meta", "redpajama", "pretraining", "wikipedia", "arxiv", "books", "github"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      tool_licence: "Apache-2.0",
      notes: "Apache-2.0 pipeline replicating the LLaMA mixture (web, books, Wikipedia, C4, GitHub, arXiv). Verify downstream source-subset terms before commercial redistribution. Apache-2.0 is the licence of the code repository or website, not of the texts or data it describes; the content's rights vary per source, so it stays verify-per-file (recorded 2026-12-26).",
    },
    {
      id: "dclm-datacomp-lm",
      title: "DCLM — DataComp for Language Models Curation & Filtering Recipes (MIT)",
      url: "https://github.com/mlfoundations/dclm",
      format: "llm-dataset-pipeline",
      category: "llm-datasets",
      keywords: ["llm", "dclm", "datacomp", "filtering", "pretraining", "benchmark", "corpus"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      tool_licence: "MIT",
      notes: "MIT-licensed systematic data-quality filtering recipes and benchmark harnesses for LLM pre-training. MIT is the licence of the code repository or website, not of the texts or data it describes; the content's rights vary per source, so it stays verify-per-file (recorded 2026-12-26).",
    },
    {
      id: "bigcode-the-stack-v2",
      title: "BigCode The Stack v2 — Permissively Licensed Code Corpus Metadata",
      url: "https://huggingface.co/datasets/bigcode/the-stack-v2",
      format: "hf-parquet",
      category: "llm-datasets",
      keywords: ["code", "llm", "software-heritage", "the-stack", "bigcode", "parquet", "programming"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      notes: "Derived from Software Heritage with per-repository permissive license filtering and author opt-out. Honor opt-out flags and verify dataset card terms before training.",
    },
    {
      id: "s2orc-semantic-scholar",
      title: "S2ORC — Semantic Scholar Open Research Corpus Toolkit (Apache-2.0)",
      url: "https://github.com/allenai/s2orc",
      format: "llm-dataset-pipeline",
      category: "llm-datasets",
      keywords: ["science", "papers", "citations", "s2orc", "academic", "semantic-scholar", "llm"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      tool_licence: "Apache-2.0",
      notes: "Apache-2.0 toolkit for machine-readable academic papers and citation graphs; underlying paper rights vary per publisher. Apache-2.0 is the licence of the code repository or website, not of the texts or data it describes; the content's rights vary per source, so it stays verify-per-file (recorded 2026-12-26).",
    },
    {
      id: "common-crawl-open-web",
      title: "Common Crawl — Open Web Archive (WARC/WET Foundation for GPT/Llama/Gemma/FineWeb)",
      url: "https://commoncrawl.org/",
      format: "warc-wet-archive",
      category: "llm-datasets",
      keywords: ["common-crawl", "warc", "wet", "web-archive", "openai", "meta", "google", "gemma", "c4", "fineweb"],
      license: "verify-per-file",
      license_verified: false,
      commercial_ok: false,
      licence_scope: "content",
      notes: "Petabyte-scale open web crawl since 2008 powering C4, FineWeb, Dolma, DCLM, and RedPajama. Individual crawled web pages retain third-party copyright; apply deduplication, PII scrubbing, and robots/opt-out filtering.",
    },
  ],
};

export const KNOWLEDGE_CATEGORIES: { value: string; label: string }[] = [
  { value: "", label: "All categories" },
  { value: "programming", label: "Programming & CS" },
  { value: "computer-architecture", label: "Computer Architecture & Assembly" },
  { value: "academic-textbooks", label: "Academic Textbooks (All Subjects)" },
  { value: "mathematics", label: "Mathematics" },
  { value: "natural-sciences", label: "Natural Sciences (Physics, Chemistry)" },
  { value: "life-sciences", label: "Life Sciences & Medicine" },
  { value: "social-sciences", label: "Social Sciences & Economics" },
  { value: "humanities-literature", label: "Humanities & Public-Domain Literature" },
  { value: "general-knowledge", label: "General Knowledge & Archives" },
  { value: "llm-datasets", label: "LLM Pre-Training Corpora" },
  { value: "open-datasets", label: "Structured & Streaming Datasets" },
  { value: "public-sql-databases", label: "Public Read-Only SQL & Parquet" },
  { value: "codeberg-forges", label: "Codeberg & FOSS Forges" },
  { value: "ui-ux-design", label: "UI/UX & Interaction Design" },
];

export function defaultLicensePolicy(): LicensePolicy {
  return { allowNonCommercial: false, requireVerifiedLicense: true };
}

export function checkKnowledgeLicense(
  src: KnowledgeSource,
  policy: LicensePolicy,
  destination: IngestDestination,
): "no_derivatives" | "list_licence_only" | "license_unverified" | "non_commercial_only" | null {
  const upper = src.license.toUpperCase();
  if (destination === "prepare_training_jsonl" && (upper.includes("-ND") || upper.includes("NODERIVS"))) {
    return "no_derivatives";
  }
  // Same rule as the runtime (open_knowledge.rs check_license): a link list's licence covers the list, not the
  // books or files it points to, so a list never passes the training rule on its own licence.
  if (destination === "prepare_training_jsonl" && src.licence_scope === "list") {
    return "list_licence_only";
  }
  const needsVerified = policy.requireVerifiedLicense || destination === "prepare_training_jsonl";
  if (needsVerified && (!src.license_verified || src.license === "verify-per-file" || src.license === "unknown")) {
    return "license_unverified";
  }
  if (!policy.allowNonCommercial && !src.commercial_ok) {
    return "non_commercial_only";
  }
  return null;
}

export function searchKnowledgeSources(
  catalog: OpenKnowledgeCatalog,
  query: string,
  category = "",
): KnowledgeSource[] {
  const q = query.trim().toLowerCase();
  const cat = category.trim().toLowerCase();
  return catalog.sources.filter((s) => {
    if (cat && s.category.toLowerCase() !== cat) return false;
    if (!q) return true;
    return (
      s.title.toLowerCase().includes(q) ||
      s.id.toLowerCase().includes(q) ||
      s.category.toLowerCase().includes(q) ||
      s.license.toLowerCase().includes(q) ||
      s.keywords.some((k) => k.toLowerCase().includes(q))
    );
  });
}

export function buildKnowledgeIngestPlan(
  catalog: OpenKnowledgeCatalog,
  selectedIds: readonly string[],
  destination: IngestDestination,
  policy: LicensePolicy,
  autoApproved = false,
  maxAutoQueueItems = 25,
): IngestPlan {
  const cap = Math.max(1, Math.min(500, Math.trunc(maxAutoQueueItems) || 25));
  const acceptedIds: string[] = [];
  const refused: { id: string; reason: string }[] = [];
  for (const id of selectedIds) {
    const src = catalog.sources.find((s) => s.id === id);
    if (!src) {
      refused.push({ id, reason: "unknown_source" });
      continue;
    }
    const reason = checkKnowledgeLicense(src, policy, destination);
    if (reason) {
      refused.push({ id, reason });
      continue;
    }
    if (autoApproved && acceptedIds.length >= cap) {
      refused.push({ id, reason: "auto_queue_cap_reached" });
      continue;
    }
    if (!acceptedIds.includes(src.id)) acceptedIds.push(src.id);
  }
  return {
    destination,
    requireConfirmation: !autoApproved,
    maxAutoQueueItems: cap,
    acceptedIds,
    refused,
  };
}

export function exportKnowledgeManifestJsonl(catalog: OpenKnowledgeCatalog, plan: IngestPlan): string {
  const lines: string[] = [];
  for (const id of plan.acceptedIds) {
    const src = catalog.sources.find((s) => s.id === id);
    if (!src) continue;
    lines.push(
      JSON.stringify({
        id: src.id,
        title: src.title,
        url: src.url,
        format: src.format,
        category: src.category,
        license: src.license,
        license_verified: src.license_verified,
        commercial_ok: src.commercial_ok,
        licence_scope: src.licence_scope ?? "content",
        content_licence: src.content_licence ?? null,
        licence_recorded: src.licence_recorded ?? null,
        destination: plan.destination,
        require_confirmation: plan.requireConfirmation,
      }),
    );
  }
  return lines.join("\n");
}

/** Words that may start a read-only query (same list as `nexus_library::sql_gate`). */
const SQL_FIRST = ["SELECT", "WITH", "SHOW", "DESCRIBE", "DESC", "EXPLAIN"];
/** Words a read-only query may not hold (same list as `nexus_library::sql_gate`; ANALYZE because EXPLAIN ANALYZE runs it). */
const SQL_DENIED = new Set([
  "INSERT", "UPDATE", "DELETE", "REPLACE", "DROP", "ALTER", "CREATE", "TRUNCATE", "GRANT", "REVOKE", "SET", "USE",
  "CALL", "DO", "HANDLER", "LOAD", "LOAD_FILE", "OUTFILE", "DUMPFILE", "INTO", "LOCK", "UNLOCK", "SLEEP", "BENCHMARK",
  "GET_LOCK", "KILL", "SHUTDOWN", "PREPARE", "EXECUTE", "DEALLOCATE", "FLUSH", "RESET", "INSTALL", "UNINSTALL",
  "ATTACH", "PRAGMA", "COPY", "RENAME", "OPTIMIZE", "ANALYZE", "REPAIR", "CHECKSUM",
]);

/**
 * The runtime's read-only SQL rule (`validate_readonly_sql_query` -> `nexus_library::sql_gate::check`), ported so
 * the desktop's offline preview gives the same answer as the runtime. One trailing `;` is dropped.
 *
 * SECURITY: lexical and strict (CWE-89, CWE-400): one statement, a read-only first word, no comments or control
 * characters, at most 8 KiB, and no denied word outside string literals. This only previews; the runtime checks
 * again and nothing in the desktop runs a query.
 *
 * @returns the trimmed query, or a refusal code such as `sql_denied_word`.
 */
export function checkReadonlySql(sql: string): { ok: true; query: string } | { ok: false; code: string } {
  let t = sql.trim();
  if (t.endsWith(";")) t = t.slice(0, -1).trim();
  if (!t) return { ok: false, code: "sql_empty" };
  if (new TextEncoder().encode(t).length > 8 * 1024) return { ok: false, code: "sql_too_long" };
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(t)) return { ok: false, code: "sql_control_char" };
  const words: string[] = [];
  let cur = "";
  const flush = () => {
    if (cur) words.push(cur);
    cur = "";
  };
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (c === "'" || c === '"' || c === "`") {
      flush();
      let j = i + 1;
      for (;;) {
        if (j >= t.length) return { ok: false, code: "sql_unterminated_string" };
        if (t[j] === "\\") { j += 2; continue; }
        if (t[j] === c) {
          if (t[j + 1] === c) { j += 2; continue; }
          break;
        }
        j++;
      }
      i = j;
      continue;
    }
    if (c === ";") return { ok: false, code: "sql_multiple_statements" };
    if (c === "#" || (c === "-" && t[i + 1] === "-") || (c === "/" && t[i + 1] === "*")) return { ok: false, code: "sql_comment" };
    if (/[A-Za-z0-9_$]/.test(c)) cur += c.toUpperCase();
    else flush();
  }
  flush();
  if (!words.length || !SQL_FIRST.includes(words[0])) return { ok: false, code: "sql_not_read_only" };
  if (words.some((w) => SQL_DENIED.has(w))) return { ok: false, code: "sql_denied_word" };
  return { ok: true, query: t };
}
