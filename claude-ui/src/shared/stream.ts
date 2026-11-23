/**
 * File: claude-ui/src/shared/stream.ts
 * Purpose: Helpers for the streaming chat path: an incremental NDJSON decoder for Ollama-style `/api/chat`
 *          streams, the per-turn "context receipt" parsed from `x-nexus-*` response headers, and a filter that
 *          keeps only those headers.
 * Inputs: raw bytes/text from the loopback proxy (trusted service, but still bounded), response headers.
 * Outputs: parsed JSON objects, a Receipt, a filtered header map.
 * Security:
 *  - Each NDJSON line is capped (MAX_LINE_BYTES) and the decoder refuses to buffer beyond it (CWE-400).
 *  - Lines that are not JSON objects are skipped, never evaluated (CWE-94).
 *  - Header values are length-capped and only `x-nexus-*` names pass, so no cookies or auth headers ever
 *    reach the renderer (CWE-200).
 * Dependencies: none.
 */

/** Longest single NDJSON line accepted from the proxy. */
export const MAX_LINE_BYTES = 1024 * 1024;

export class NdjsonDecoder {
  private buffer = "";

  /**
   * Adds a chunk of text and returns the complete JSON objects it finished.
   * @throws Error when one line grows past MAX_LINE_BYTES.
   */
  push(chunk: string): Record<string, unknown>[] {
    this.buffer += chunk;
    const out: Record<string, unknown>[] = [];
    let newline = this.buffer.indexOf("\n");
    while (newline !== -1) {
      const line = this.buffer.slice(0, newline).trim();
      this.buffer = this.buffer.slice(newline + 1);
      const parsed = parseLine(line);
      if (parsed) out.push(parsed);
      newline = this.buffer.indexOf("\n");
    }
    // SECURITY: refuse an unbounded partial line instead of growing memory forever (CWE-400).
    if (this.buffer.length > MAX_LINE_BYTES) {
      this.buffer = "";
      throw new Error("Stream line exceeded 1 MiB");
    }
    return out;
  }

  /** Returns the last object when the stream ends without a trailing newline. */
  flush(): Record<string, unknown>[] {
    const parsed = parseLine(this.buffer.trim());
    this.buffer = "";
    return parsed ? [parsed] : [];
  }
}

function parseLine(line: string): Record<string, unknown> | null {
  if (line.length === 0) return null;
  // Server-sent-events framing ("data: {...}") is accepted too, for the OpenAI route.
  const body = line.startsWith("data:") ? line.slice(5).trim() : line;
  if (body === "[DONE]") return { done: true };
  try {
    const value: unknown = JSON.parse(body);
    return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** Keeps only `x-nexus-*` headers, lower-cased and capped at 256 characters each. */
export function filterNexusHeaders(entries: Iterable<[string, string]>): Record<string, string> {
  const out: Record<string, string> = {};
  let count = 0;
  for (const [rawName, rawValue] of entries) {
    const name = rawName.toLowerCase();
    if (!name.startsWith("x-nexus-") || name.length > 64) continue;
    out[name] = String(rawValue).slice(0, 256);
    if (++count >= 32) break;
  }
  return out;
}

/** What the engine did to one request, from the proxy's response headers. */
export interface Receipt {
  originalTokens: number | null;
  packedTokens: number | null;
  tokensSaved: number | null;
  savedPercent: number | null;
  prefixHash: string | null;
  executionMode: string | null;
  imagesDeduped: number | null;
}

function intHeader(headers: Record<string, string>, name: string): number | null {
  const raw = headers[name];
  if (raw === undefined || !/^\d{1,12}$/.test(raw.trim())) return null;
  return Number(raw.trim());
}

/** Builds a Receipt; any missing header becomes null rather than a guessed number. */
export function parseReceipt(headers: Record<string, string>): Receipt {
  const originalTokens = intHeader(headers, "x-nexus-original-tokens");
  const packedTokens = intHeader(headers, "x-nexus-packed-tokens");
  let tokensSaved = intHeader(headers, "x-nexus-tokens-saved");
  if (tokensSaved === null && originalTokens !== null && packedTokens !== null) {
    tokensSaved = Math.max(0, originalTokens - packedTokens);
  }
  const savedPercent =
    originalTokens && tokensSaved !== null ? Math.round((tokensSaved / originalTokens) * 1000) / 10 : null;
  const hash = headers["x-nexus-prefix-hash"];
  const mode = headers["x-nexus-execution-mode"];
  return {
    originalTokens,
    packedTokens,
    tokensSaved,
    savedPercent,
    prefixHash: hash && /^[A-Za-z0-9]{1,128}$/.test(hash) ? hash : null,
    executionMode: mode && /^[A-Za-z0-9 _.:-]{1,64}$/.test(mode) ? mode : null,
    imagesDeduped: intHeader(headers, "x-nexus-vision-images-deduped"),
  };
}

/** Pulls the assistant text out of one Ollama `/api/chat` or OpenAI chunk. */
export function chunkText(chunk: Record<string, unknown>): string {
  const message = chunk.message;
  if (message && typeof message === "object" && typeof (message as { content?: unknown }).content === "string") {
    return (message as { content: string }).content;
  }
  const choices = chunk.choices;
  if (Array.isArray(choices) && choices[0] && typeof choices[0] === "object") {
    const delta = (choices[0] as { delta?: { content?: unknown } }).delta;
    if (delta && typeof delta.content === "string") return delta.content;
  }
  return typeof chunk.response === "string" ? chunk.response : "";
}

/** Token and timing counters from the final Ollama chunk (nanoseconds → milliseconds). */
export function chunkStats(chunk: Record<string, unknown>): {
  promptTokens: number | null;
  completionTokens: number | null;
  totalMs: number | null;
} {
  const n = (v: unknown) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : null);
  const total = n(chunk.total_duration);
  return {
    promptTokens: n(chunk.prompt_eval_count),
    completionTokens: n(chunk.eval_count),
    totalMs: total === null ? null : Math.round(total / 1e6),
  };
}
