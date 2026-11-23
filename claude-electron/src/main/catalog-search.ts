/**
 * File: claude-electron/src/main/catalog-search.ts
 * Purpose: `catalog.search`: searches the Hugging Face model catalog from the privileged side and returns
 *          normalised rows (claude-ui shared/catalog.ts). This is the only call the app makes to the internet on
 *          its own, and only when the person searches.
 * Inputs: a source id and a query from the renderer (untrusted); the catalog's JSON answer (untrusted).
 * Outputs: `{ ok, items, error? }` with at most 50 validated rows.
 * Security:
 *  - Refused while catalog search is turned off in Settings › Privacy (privacy lock, plan section 4.6).
 *  - Fixed https host per source, checked again right before the request; redirects are refused, so the answer
 *    always comes from the expected host (CWE-918, CWE-601).
 *  - 10 s timeout and a 2 MiB cap on the answer, read incrementally (CWE-400).
 *  - The request carries no cookies, credentials or personal data; the user agent is a generic product name.
 *  - Rows are type-checked and links rebuilt from validated ids (CWE-20, CWE-601).
 * Dependencies: claude-ui shared/catalog.ts; the HTTP function is injected (Electron net.fetch in the app, which
 *               uses the system's proxy settings and certificate store).
 */

import type { CatalogItem, CatalogSource } from "../../../claude-ui/src/bridge/types.ts";
import { assertCatalogUrl, catalogRequest, normalizeCatalog } from "../../../claude-ui/src/shared/catalog.ts";
import { CATALOG_TIMEOUT_MS, MAX_CATALOG_QUERY_CHARS, MAX_CATALOG_REPLY_BYTES } from "./limits.ts";

export type Fetcher = (url: string, init: { signal: AbortSignal; redirect: "error"; headers: Record<string, string>; credentials: "omit" }) => Promise<Response>;

export interface CatalogDeps {
  allowed: () => boolean;
  fetcher: Fetcher;
  timeoutMs?: number;
  maxBytes?: number;
}

type Result = { ok: boolean; items: CatalogItem[]; error?: string };

/** Reads a response body up to `max` bytes; returns null when it is larger. */
export async function readCapped(res: Response, max: number): Promise<string | null> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

export async function searchCatalog(source: unknown, query: unknown, deps: CatalogDeps): Promise<Result> {
  if (!deps.allowed()) return { ok: false, items: [], error: "Catalog search is turned off in Settings › Privacy." };
  if (source !== "huggingface" && source !== "ollama") return { ok: false, items: [], error: "Unknown catalog." };
  if (typeof query !== "string" || query.length > MAX_CATALOG_QUERY_CHARS) return { ok: false, items: [], error: `Search text can be at most ${MAX_CATALOG_QUERY_CHARS} characters.` };
  let url: string;
  try {
    url = catalogRequest(source, query).url;
    // SECURITY: re-check the final URL against the source's fixed host (CWE-918).
    assertCatalogUrl(source as CatalogSource, url);
  } catch (error) {
    return { ok: false, items: [], error: (error as Error).message };
  }
  const signal = AbortSignal.timeout(deps.timeoutMs ?? CATALOG_TIMEOUT_MS);
  try {
    const res = await deps.fetcher(url, { signal, redirect: "error", credentials: "omit", headers: { accept: "application/json", "user-agent": "NEXUS-Desktop" } });
    if (!res.ok) return { ok: false, items: [], error: `The catalog answered with status ${res.status}. Try again later.` };
    const text = await readCapped(res, deps.maxBytes ?? MAX_CATALOG_REPLY_BYTES);
    if (text === null) return { ok: false, items: [], error: "The catalog's answer was too large." };
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      return { ok: false, items: [], error: "The catalog sent an answer that could not be read." };
    }
    return { ok: true, items: normalizeCatalog(source as CatalogSource, body) };
  } catch {
    return { ok: false, items: [], error: signal.aborted ? "The catalog did not answer within 10 seconds." : "The catalog could not be reached. Check your internet connection." };
  }
}
