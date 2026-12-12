# Notes for 2026-12-12_215939Z_catalog-nti22_186ebd1

## 2026-12-12 22:00 UTC

Exact MCP licence counts (the results line said 3,7xx for MIT): MIT 3,738, Apache-2.0 625, AGPL-3.0 126, GPL-3.0 68, BUSL-1.1 22, MPL-2.0 18, ISC 12, PolyForm 12, BSD-3-Clause 10, Elastic-2.0 9, CC-BY-4.0 5, NOASSERTION 389.

## 2026-12-12 22:38 UTC

2026-12-12 22:45Z correction: MCP entries carried a category tag with an inline HTML anchor (for example 'a name="aggregators"></a>Aggregators', 5,044 entries). Fixed in catalog.rs (strip_tags on headings, new test heading_html_anchor_is_dropped); mcp-servers.jsonl regenerated (sha256 ad9ad2ab...); gate rerun: entries=7105, missing_licence_or_source=0; selfhosted and awesome-lists files unchanged.
