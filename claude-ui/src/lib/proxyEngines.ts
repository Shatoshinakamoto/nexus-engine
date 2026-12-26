/**
 * File: claude-ui/src/lib/proxyEngines.ts
 * Purpose: the proxy's own start options that Settings offers. Read, validate and rewrite `--registered-engines` in
 *          `config.services.proxy.args`, so external
 *          loopback inference engines can be managed from Settings › Services › NEXUS Proxy instead of editing
 *          options by hand. The option is the only way from the desktop: the shell starts the proxy without any
 *          inherited NEXUS_* variable (claude-rust/core/src/netenv.rs), so NEXUS_REGISTERED_ENGINES never arrives.
 * Security:
 *  - Loopback HTTP(S) only (`127.0.0.1`, `localhost`, `[::1]` / `::1`) without credentials, query or fragment (CWE-918).
 *  - Labels follow `^[A-Za-z0-9._-]{1,64}$`, deduplicated (CWE-20).
 *  - Never stores bearer tokens inside CLI args (CWE-214): an engine added here has no token.
 *  - Serialised JSON must fit within `config.ts`'s 512-char single-argument limit (excluding flag prefix).
 */

export const REGISTERED_ENGINES_FLAG = "--registered-engines";
/** Serves the 9router endpoint under /r9 (Settings › Services › NEXUS Proxy); off by default (NIST CM-7). */
export const ROUTER9_FLAG = "--router9";
const MAX_ARG_LEN = 512;
const LABEL_RE = /^[A-Za-z0-9._-]{1,64}$/;

export interface RegisteredEngineSpec {
  label: string;
  url: string;
  models: string[];
}

export function validateRegisteredEngine(spec: RegisteredEngineSpec): { ok: true; value: RegisteredEngineSpec } | { ok: false; error: string } {
  const label = spec.label.trim();
  if (!LABEL_RE.test(label)) {
    return { ok: false, error: "Label must be 1–64 characters using letters, digits, ., _, or -." };
  }
  const rawUrl = spec.url.trim();
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, error: "Engine URL must be a valid http:// or https:// loopback URL." };
  }
  if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || parsed.username || parsed.password || parsed.search || parsed.hash) {
    return { ok: false, error: "Engine URL must be HTTP(S) without credentials, query, or fragment." };
  }
  const host = parsed.hostname.toLowerCase();
  if (host !== "127.0.0.1" && host !== "localhost" && host !== "::1" && host !== "[::1]") {
    return { ok: false, error: "Engine URL must target loopback (127.0.0.1, localhost, or [::1])." };
  }
  const models: string[] = [];
  const seen = new Set<string>();
  for (const m of spec.models) {
    const trimmed = m.trim();
    if (!trimmed || seen.has(trimmed) || trimmed.length > 128) continue;
    seen.add(trimmed);
    models.push(trimmed);
    if (models.length >= 32) break;
  }
  return { ok: true, value: { label, url: rawUrl, models } };
}

export function registeredEnginesFromArgs(args: readonly string[]): { entries: RegisteredEngineSpec[]; error?: string } {
  let raw: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? "";
    if (a === REGISTERED_ENGINES_FLAG) {
      raw = args[i + 1];
      break;
    }
    if (a.startsWith(`${REGISTERED_ENGINES_FLAG}=`)) {
      raw = a.slice(REGISTERED_ENGINES_FLAG.length + 1);
      break;
    }
  }
  if (raw === undefined || !raw.trim()) return { entries: [] };
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return { entries: [], error: "--registered-engines must be a JSON array." };
    const entries: RegisteredEngineSpec[] = [];
    const labels = new Set<string>();
    for (const item of parsed) {
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const rec = item as Record<string, unknown>;
      if (typeof rec.label !== "string" || typeof rec.url !== "string") continue;
      const models = Array.isArray(rec.models) ? rec.models.filter((m): m is string => typeof m === "string") : [];
      const checked = validateRegisteredEngine({ label: rec.label, url: rec.url, models });
      if (!checked.ok) return { entries: [], error: checked.error };
      if (labels.has(checked.value.label)) return { entries: [], error: `Duplicate engine label: ${checked.value.label}` };
      labels.add(checked.value.label);
      entries.push(checked.value);
    }
    return { entries };
  } catch {
    return { entries: [], error: "--registered-engines contains invalid JSON." };
  }
}

export function withRegisteredEngines(args: readonly string[], entries: readonly RegisteredEngineSpec[]): { ok: true; args: string[] } | { ok: false; error: string } {
  const clean: RegisteredEngineSpec[] = [];
  const labels = new Set<string>();
  for (const e of entries) {
    const checked = validateRegisteredEngine(e);
    if (!checked.ok) return checked;
    if (labels.has(checked.value.label)) {
      return { ok: false, error: `Duplicate engine label: ${checked.value.label}` };
    }
    labels.add(checked.value.label);
    clean.push(checked.value);
  }
  const base: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? "";
    if (a === REGISTERED_ENGINES_FLAG) {
      i += 1;
      continue;
    }
    if (a.startsWith(`${REGISTERED_ENGINES_FLAG}=`)) continue;
    base.push(a);
  }
  if (clean.length === 0) return { ok: true, args: base };
  const serialized = JSON.stringify(clean);
  if (serialized.length > MAX_ARG_LEN) {
    return { ok: false, error: `The list of engines is too long: ${serialized.length} of at most ${MAX_ARG_LEN} characters. Remove an engine or some of its models.` };
  }
  base.push(REGISTERED_ENGINES_FLAG, serialized);
  return { ok: true, args: base };
}
