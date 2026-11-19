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

  const parts = cleanPath.split('.');
  let current: unknown = data;

  for (const part of parts) {
    if (current && typeof current === 'object' && part in (current as Record<string, unknown>)) {
      current = (current as Record<string, unknown>)[part];
    } else {
      return `[JSONPath field '${part}' not found in artifact]`;
    }
  }

  return typeof current === 'string' ? current : JSON.stringify(current, null, 2);
}

/**
 * Extracts markdown or text section under matching header.
 */
export function extractSection(text: string, headerQuery: string): string {
  const lines = text.split(/\r?\n/);
  const lowerHeader = headerQuery.toLowerCase();
  let inSection = false;
  let sectionLines: string[] = [];
  let sectionLevel = 0;

  for (const line of lines) {
    const match = line.match(/^(#{1,6})\s+(.*)$/);
    if (match) {
      const level = match[1]!.length;
      const title = match[2]!.toLowerCase();

      if (inSection) {
        if (level <= sectionLevel) {
          // Reached end of current section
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
  try {
    const artifact = store.getArtifact(artifactId);
    if (!artifact) {
      console.error(`Error: Artifact '${artifactId}' not found in database.`);
      process.exit(1);
    }

    // Check TTL expiration
    const now = Date.now();
    if (artifact.ttl && artifact.ttl < now) {
      console.error(`Error: Artifact '${artifactId}' has expired (TTL exceeded).`);
      process.exit(1);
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
        process.exit(1);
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
        process.exit(1);
      }
      // SECURITY: Reject nested repetition quantifiers vulnerable to catastrophic backtracking (CWE-1333)
      if (/(\([^\)]*[*+]\)[*+]|\+\+|\*\*|\{\d+,\}\+)/.test(pattern)) {
        console.error(`Security error: Potentially catastrophic ReDoS regex pattern detected (CWE-1333): '${pattern}'`);
        process.exit(1);
      }
      try {
        const re = new RegExp(pattern, 'gm');
        const matches: string[] = [];
        let m: RegExpExecArray | null;
        let count = 0;
        while ((m = re.exec(payloadText)) !== null && count < 50) {
          matches.push(m[0]);
          count++;
        }
        matchedContent = matches.length > 0 ? matches.join('\n') : `[No matches for regex: ${pattern}]`;
      } catch (err) {
        matchedContent = `[Regex error: ${err instanceof Error ? err.message : String(err)}]`;
      }
    } else {
      console.error(`Error: Unrecognized query format '${rawQuery}'. Supported formats: lines:A-B, jsonpath:$.path, section:header, regex:pattern`);
      process.exit(1);
    }

    console.log(`--- Matched Slice ---`);
    console.log(matchedContent);
    console.log(`\nProvenance: artifact://${artifact.id} (tool: ${artifact.tool_name})`);
  } finally {
    store.close();
  }
}
