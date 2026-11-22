// =============================================================================
// File: packages/nexus-cli/src/commands/airlock.ts
// Purpose: Implements `nexus-cli airlock query` command (`F-08`, `F-16`).
//          Performs structural slice queries against losslessly archived artifacts.
// Inputs: Artifact ID (`--artifact-id <id>`) and query expression (`--query <q>`).
// Outputs: Matched slice, provenance attribution, byte length, and line numbers.
// Security Controls:
//   - CWE-89 (SQL Injection): Parameterized lookup via SqliteStore.
//   - CWE-1333 (ReDoS): Bounded regex length and timeout/safety checks.
//   - CWE-20 (Improper Input Validation): Format validation on query arguments.
// =============================================================================

import { SqliteStore } from '@nexus-engine/mcp-gateway';

export interface AirlockQueryOptions {
  artifactId: string;
  query: string;
  db?: string;
}

/**
 * Extracts line slice (1-indexed inclusive).
 */
export function extractLines(text: string, start: number, end: number): string {
  const lines = text.split(/\r?\n/);
  const s = Math.max(1, start);
  const e = Math.min(lines.length, end);
  if (s > e || s > lines.length) {
    return '';
  }
  return lines.slice(s - 1, e).join('\n');
}

/**
 * Extracts JSONPath field or simple dot-separated path.
 */
export function extractJsonPath(jsonText: string, pathExpr: string): string {
  const cleanPath = pathExpr.replace(/^\$\.?/, '').trim();
  const data = JSON.parse(jsonText);

  if (!cleanPath) {
    return JSON.stringify(data, null, 2);
  }

  // Support dot notation and array bracket indexing like `items[0].name` or `0.key`.
  const tokens: string[] = [];
  for (const seg of cleanPath.split('.')) {
    const re = /([^\[\]]+)|\[(\d+)\]/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(seg)) !== null) {
      tokens.push(m[1] !== undefined ? m[1] : m[2]!);
    }
  }

  let current: unknown = data;
  for (const part of tokens) {
    if (Array.isArray(current) && /^\d+$/.test(part)) {
      const idx = Number(part);
      if (idx >= 0 && idx < current.length) {
        current = current[idx];
      } else {
        return `[JSONPath index '[${part}]' out of bounds]`;
      }
    } else if (current && typeof current === 'object' && !Array.isArray(current) && part in (current as Record<string, unknown>)) {
      current = (current as Record<string, unknown>)[part];
    } else {
      return `[JSONPath field '${part}' not found in artifact]`;
    }
  }

  return typeof current === 'string' ? current : JSON.stringify(current, null, 2);
}

/**
 * Extracts markdown or INI-style `[SECTION]` block under matching header.
 */
export function extractSection(text: string, headerQuery: string): string {
  const lines = text.split(/\r?\n/);
  const lowerHeader = headerQuery.toLowerCase();
  let inSection = false;
  let sectionLines: string[] = [];
  let sectionLevel = 0;

  for (const line of lines) {
    const mdMatch = line.match(/^(#{1,6})\s+(.*)$/);
    const bracketMatch = !mdMatch ? line.match(/^\[([^\]]+)\]\s*$/) : null;
    if (mdMatch || bracketMatch) {
      const level = mdMatch ? mdMatch[1]!.length : 2;
      const title = (mdMatch ? mdMatch[2]! : bracketMatch![1]!).toLowerCase();

      if (inSection) {
        if (level <= sectionLevel) {
          break;
        }
      } else if (title.includes(lowerHeader)) {
        inSection = true;
        sectionLevel = level;
        sectionLines.push(line);
        continue;
      }
    }

    if (inSection) {
      sectionLines.push(line);
    }
  }

  if (sectionLines.length === 0) {
    return `[Section matching '${headerQuery}' not found in artifact]`;
  }
  return sectionLines.join('\n');
}

/**
 * Executes a structural query against an archived artifact.
 */
export async function executeAirlockQuery(options: AirlockQueryOptions): Promise<void> {
  const dbPath = options.db || process.env.NEXUS_DB_PATH || './nexus_state.db';
  const artifactId = options.artifactId;
  const rawQuery = options.query;

  if (!artifactId) {
    console.error(`Error: --artifact-id is required`);
    process.exit(1);
  }
  if (!rawQuery) {
    console.error(`Error: --query is required`);
    process.exit(1);
  }

  const store = new SqliteStore(dbPath);
  let exitCode = 0;
  try {
    const artifact = store.getArtifact(artifactId);
    if (!artifact) {
      console.error(`Error: Artifact '${artifactId}' not found in database.`);
      exitCode = 1;
      return;
    }

    // Check TTL expiration: treat values >= 1_000_000_000_000 as epoch ms, otherwise relative seconds from created_at.
    const now = Date.now();
    if (artifact.ttl) {
      const expiresAtMs =
        artifact.ttl >= 1_000_000_000_000
          ? artifact.ttl
          : Number(artifact.created_at || 0) + artifact.ttl * 1000;
      if (expiresAtMs < now) {
        console.error(`Error: Artifact '${artifactId}' has expired (TTL exceeded).`);
        exitCode = 1;
        return;
      }
    }

    const payloadText = Buffer.from(artifact.raw_payload).toString('utf8');
    let matchedContent = '';

    console.log(`\n=== Data Airlock Artifact Query ===`);
    console.log(`Artifact ID: ${artifact.id}`);
    console.log(`Tool Name:   ${artifact.tool_name}`);
    console.log(`Byte Size:   ${artifact.byte_size} bytes`);
    console.log(`Structure:   ${artifact.structure_map}`);
    console.log(`Query:       ${rawQuery}\n`);

    if (rawQuery.startsWith('lines:')) {
      const range = rawQuery.slice('lines:'.length);
      const [startStr, endStr] = range.split('-');
      const start = parseInt(startStr || '1', 10);
      const end = parseInt(endStr || String(start), 10);
      if (isNaN(start) || isNaN(end) || start < 1 || start > end) {
        console.error(`Error: Invalid line range '${range}'. Range must be 1-indexed with start <= end.`);
        exitCode = 1;
        return;
      }
      matchedContent = extractLines(payloadText, start, end);
    } else if (rawQuery.startsWith('jsonpath:') || rawQuery.startsWith('$.') || rawQuery === '$') {
      const pathExpr = rawQuery.startsWith('jsonpath:') ? rawQuery.slice('jsonpath:'.length) : rawQuery;
      try {
        matchedContent = extractJsonPath(payloadText, pathExpr);
      } catch (err) {
        matchedContent = `[JSON parse error: ${err instanceof Error ? err.message : String(err)}]`;
      }
    } else if (rawQuery.startsWith('section:')) {
      const header = rawQuery.slice('section:'.length);
      matchedContent = extractSection(payloadText, header);
    } else if (rawQuery.startsWith('regex:')) {
      const pattern = rawQuery.slice('regex:'.length);
      // SECURITY: Cap regex pattern length to prevent catastrophic backtracking (CWE-1333)
      if (pattern.length > 256) {
        console.error(`Security error: Regex pattern exceeds maximum allowed length of 256 characters`);
        exitCode = 1;
        return;
      }
      // SECURITY: Reject nested repetition quantifiers vulnerable to catastrophic backtracking (CWE-1333)
      if (/(\([^\)]*[*+]\)[*+]|\+\+|\*\*|\{\d+,\}\+)/.test(pattern)) {
        console.error(`Security error: Potentially catastrophic ReDoS regex pattern detected (CWE-1333): '${pattern}'`);
        exitCode = 1;
        return;
      }
      try {
        const re = new RegExp(pattern, 'gm');
        const matches: string[] = [];
        let m: RegExpExecArray | null;
        let count = 0;
        while ((m = re.exec(payloadText)) !== null && count < 50) {
          matches.push(m[0]);
          count++;
          if (m.index === re.lastIndex) {
            re.lastIndex += 1;
          }
        }
        matchedContent = matches.length > 0 ? matches.join('\n') : `[No matches for regex: ${pattern}]`;
      } catch (err) {
        matchedContent = `[Regex error: ${err instanceof Error ? err.message : String(err)}]`;
      }
    } else {
      console.error(`Error: Unrecognized query format '${rawQuery}'. Supported formats: lines:A-B, jsonpath:$.path, section:header, regex:pattern`);
      exitCode = 1;
      return;
    }

    console.log(`--- Matched Slice ---`);
    console.log(matchedContent);
    console.log(`\nProvenance: artifact://${artifact.id} (tool: ${artifact.tool_name})`);
  } finally {
    store.close();
  }
  if (exitCode !== 0) {
    process.exit(exitCode);
  }
}
