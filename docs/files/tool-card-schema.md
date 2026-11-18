# Supporting File Specification: ToolCard Schema

- **Document Path**: `docs/files/tool-card-schema.md`
- **Governing Standard**: [`CLAUDE.md`](../../CLAUDE.md) §5 (Supporting Files)

---

## 1. Overview

A `ToolCard` is the compact engram representation of an MCP tool compiled by `packages/mcp-gateway` and stored in SQLite `tool_cards` and `tool_cards_fts`.

---

## 2. JSON Schema Representation

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "ToolCard",
  "type": "object",
  "required": [
    "id",
    "server_name",
    "tool_name",
    "capability_tags",
    "one_line_purpose",
    "compact_signature",
    "full_schema_json",
    "side_effect_level",
    "embedding"
  ],
  "properties": {
    "id": { "type": "string", "description": "<server_name>:<tool_name>" },
    "server_name": { "type": "string" },
    "tool_name": { "type": "string" },
    "capability_tags": { "type": "string", "description": "Comma-separated search tags" },
    "one_line_purpose": { "type": "string", "maxLength": 120, "description": "Concise summary <= 15 words" },
    "compact_signature": { "type": "string", "description": "e.g. read(path: string): object" },
    "full_schema_json": { "type": "string", "description": "Serialized raw JSON schema" },
    "side_effect_level": { "type": "string", "enum": ["readonly", "write", "destructive"] },
    "embedding": { "type": "string", "contentMediaType": "application/octet-stream", "description": "64 float32 L2 normalized embedding (256 bytes)" }
  }
}
```
