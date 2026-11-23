/**
 * File: claude-ui/src/shared/catalog.ts
 * Purpose: Builds model-catalog search requests (Ollama library, Hugging Face Hub) and normalises their answers
 *          into CatalogItem rows. The privileged shell performs the fetch; the renderer only sees normalised rows.
 * Inputs: a source id and a search string typed by the person (untrusted); JSON from the catalog (untrusted).
 * Outputs: a request descriptor with a fixed host, and CatalogItem[].
 * Security:
 *  - Hosts are fixed per source and checked again before fetching (CWE-918 SSRF).
 *  - The query is trimmed, capped at 100 characters and URL-encoded (CWE-74).
 *  - Normalised fields are type-checked and length-capped; links are rebuilt from the id on the expected host
 *    rather than trusted from the response (CWE-601 open redirect).
 * Dependencies: none.
 */

import type { CatalogItem, CatalogSource } from "../bridge/types";

export const CATALOG_HOSTS: Record<CatalogSource, readonly string[]> = {
  ollama: ["ollama.com"],
  huggingface: ["huggingface.co"],
};

export interface CatalogRequest {
  url: string;
  host: string;
}

/** Hugging Face model id: `owner/name` with the characters the Hub allows. */
const HF_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}\/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/;
/** Ollama library name, optionally `namespace/name`. */
const OLLAMA_ID = /^[a-z0-9][a-z0-9._-]{0,63}(?:\/[a-z0-9][a-z0-9._-]{0,63})?$/;

export function catalogRequest(source: unknown, query: unknown): CatalogRequest {
  const q = typeof query === "string" ? query.trim().slice(0, 100) : "";
  if (source === "huggingface") {
    const params = new URLSearchParams({ search: q, limit: "30", sort: "downloads", direction: "-1" });
    return { url: `https://huggingface.co/api/models?${params.toString()}`, host: "huggingface.co" };
  }
  if (source === "ollama") {
    // Ollama publishes no JSON search API (checked 2026-11-23: /api/search returns 404), so the app offers
    // "open ollama.com/search" in the browser plus pull-by-name through the local Ollama daemon instead.
    throw new Error("Ollama has no public search API; enter a model name to pull it");
  }
  throw new Error("Unknown catalog source");
}

/** Throws unless `url` is https on one of the source's fixed hosts. */
export function assertCatalogUrl(source: CatalogSource, url: string): void {
  const parsed = new URL(url);
  // SECURITY: https only, exact host match, no credentials or custom ports (CWE-918, CWE-319).
  if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.port) {
    throw new Error("Catalog URL must be plain https");
  }
  if (!CATALOG_HOSTS[source].includes(parsed.hostname)) throw new Error(`Host ${parsed.hostname} is not allowed`);
}

const text = (v: unknown, max: number) => (typeof v === "string" ? v.slice(0, max) : "");
const count = (v: unknown) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? Math.trunc(v) : null);

/** Converts a catalog response into at most 50 rows; malformed rows are dropped. */
export function normalizeCatalog(source: CatalogSource, body: unknown): CatalogItem[] {
  const rows: unknown[] = Array.isArray(body)
    ? body
    : body && typeof body === "object" && Array.isArray((body as { models?: unknown }).models)
      ? (body as { models: unknown[] }).models
      : [];
  const out: CatalogItem[] = [];
  for (const row of rows.slice(0, 50)) {
    if (!row || typeof row !== "object") continue;
    const r = row as Record<string, unknown>;
    if (source === "huggingface") {
      const id = text(r.id ?? r.modelId, 200);
      if (!HF_ID.test(id)) continue;
      const tags = Array.isArray(r.tags) ? r.tags.filter((t): t is string => typeof t === "string").slice(0, 6) : [];
      out.push({
        source,
        id,
        title: id,
        description: [text(r.pipeline_tag, 40), ...tags].filter(Boolean).join(" · ").slice(0, 300),
        downloads: count(r.downloads),
        updatedAt: text(r.lastModified, 40) || null,
        url: `https://huggingface.co/${id}`,
      });
    } else {
      const id = text(r.name ?? r.id, 130).toLowerCase();
      if (!OLLAMA_ID.test(id)) continue;
      out.push({
        source,
        id,
        title: id,
        description: text(r.description, 300),
        downloads: count(r.pulls ?? r.downloads),
        updatedAt: text(r.updated_at ?? r.updatedAt, 40) || null,
        // Official models live under /library/; community models are published as namespace/name.
        url: id.includes("/") ? `https://ollama.com/${id}` : `https://ollama.com/library/${id}`,
      });
    }
  }
  return out;
}

/** Ollama model reference accepted for a pull: `name`, `name:tag` or `namespace/name:tag`. */
export const OLLAMA_PULL_REF = /^[a-z0-9][a-z0-9._-]{0,63}(?:\/[a-z0-9][a-z0-9._-]{0,63})?(?::[A-Za-z0-9._-]{1,64})?$/;

/** Ollama tags in `/api/tags` responses; used to show which catalog models are already installed. */
export function installedNames(tags: unknown): Set<string> {
  const out = new Set<string>();
  const models = tags && typeof tags === "object" ? (tags as { models?: unknown }).models : null;
  if (Array.isArray(models)) {
    for (const m of models) {
      const name = m && typeof m === "object" ? (m as { name?: unknown }).name : null;
      if (typeof name === "string") out.add(name.split(":")[0]);
    }
  }
  return out;
}
