/**
 * File: claude-ui/src/lib/providerCapacity.ts
 * Purpose: Builds the text of a provider capacity offer in the shape nexus-provider-capacity/v1, which the
 *          repositories nexus-p2p-private and nexus-p2p-network also use. Prices are optional quotes; without one the
 *          offer is free. The desktop only shows the result (ProviderCapacityCard): nothing here enforces a quota,
 *          pauses a job or contacts an address. `low_priority_background` is always true in the offer because the
 *          format asks for it; no code in this repository acts on it.
 * Security: refuses private/loopback/metadata hosts, userinfo, query, fragment, and plain http:// endpoints
 *           (CWE-918); holds no wallet and no secret.
 */

export const PROVIDER_CAPACITY_SCHEMA = "nexus-provider-capacity/v1" as const;
export const PROVIDER_CREDIT_ASSET = "nexus-credit" as const;

export interface ProviderCapacityDraft {
  providerId: string;
  storageGiB: number;
  workspaceGiB: number;
  cpuCores: number;
  gpuCount: number;
  gpuVramGiB: number;
  egressMbps: number;
  maxJobs: number;
  maxSandboxes: number;
  ttlMinutes: number;
  directUrl: string;
  rendezvousUrl: string;
  relayUrl: string;
  paidQuotesEnabled: boolean;
  computeMicroPerMin: number;
  storageMicroPerGiBDay: number;
  egressMicroPerGiB: number;
}

export interface ProviderCapacityOfferV1 {
  schema: typeof PROVIDER_CAPACITY_SCHEMA;
  provider_id: string;
  issued_at: number;
  expires_at: number;
  storage_bytes: number;
  workspace_bytes: number;
  cpu_millis: number;
  gpu_count: number;
  gpu_vram_bytes: number;
  network_egress_mbps: number;
  max_concurrent_jobs: number;
  max_sandboxes: number;
  low_priority_background: true;
  pricing?: {
    asset: typeof PROVIDER_CREDIT_ASSET;
    compute_micro_per_minute: number;
    storage_micro_per_gib_day: number;
    egress_micro_per_gib: number;
    quote_ttl_seconds: number;
  };
  reachability: {
    direct_urls: string[];
    rendezvous_urls: string[];
    relay_urls: string[];
  };
}

export type ReachDecision =
  | { path: "direct" | "rendezvous" | "relay"; endpoint: string }
  | { path: "unavailable"; endpoint: "" };

const GIB = 1024 * 1024 * 1024;
const PROVIDER_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;

function isPrivateIPv4(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4 || !parts.every((p) => /^\d+$/.test(p))) return false;
  const o = parts.map(Number);
  if (o.some((n) => n < 0 || n > 255)) return false;
  return o[0] === 0 || o[0] === 10 || o[0] === 127 || (o[0] === 169 && o[1] === 254) || (o[0] === 192 && o[1] === 168) || (o[0] === 172 && o[1] >= 16 && o[1] <= 31);
}

export function isPublicEndpointUrl(raw: string, allowWss: boolean): boolean {
  const t = raw.trim();
  if (!t || t.length > 512) return false;
  let u: URL;
  try {
    u = new URL(t);
  } catch {
    return false;
  }
  const okScheme = u.protocol === "https:" || (allowWss && u.protocol === "wss:");
  if (!okScheme || u.username || u.password || u.search || u.hash) return false;
  const host = u.hostname.toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".local") || host === "metadata.google.internal") return false;
  if (isPrivateIPv4(host)) return false;
  const bare = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  if (bare === "::1" || bare.startsWith("fe80:") || bare.startsWith("fc") || bare.startsWith("fd")) return false;
  return true;
}

/** The first address that is filled in, in the order direct, rendezvous, relay. It says nothing about reachability. */
export function chooseReachPath(r: ProviderCapacityOfferV1["reachability"]): ReachDecision {
  if (r.direct_urls.length > 0) return { path: "direct", endpoint: r.direct_urls[0] };
  if (r.rendezvous_urls.length > 0) return { path: "rendezvous", endpoint: r.rendezvous_urls[0] };
  if (r.relay_urls.length > 0) return { path: "relay", endpoint: r.relay_urls[0] };
  return { path: "unavailable", endpoint: "" };
}

export function buildProviderCapacityOffer(
  draft: ProviderCapacityDraft,
  nowUnix: number = Math.floor(Date.now() / 1000),
): { ok: true; offer: ProviderCapacityOfferV1; reach: ReachDecision } | { ok: false; error: string } {
  const id = draft.providerId.trim();
  if (!PROVIDER_ID_RE.test(id)) return { ok: false, error: "Provider ID must be 1-128 of letters, digits, ., _, or -." };
  if (!Number.isFinite(draft.storageGiB) || draft.storageGiB < 0 || draft.workspaceGiB < 0 || draft.workspaceGiB > draft.storageGiB) {
    return { ok: false, error: "Workspace quota must be between 0 and total shared storage." };
  }
  if (!Number.isInteger(draft.cpuCores) || draft.cpuCores < 1 || draft.cpuCores > 1024) {
    return { ok: false, error: "CPU cores must be an integer in 1..1024." };
  }
  if (!Number.isInteger(draft.maxJobs) || draft.maxJobs < 1 || draft.maxJobs > 1024) {
    return { ok: false, error: "Max concurrent jobs must be in 1..1024." };
  }
  const ttlSec = Math.round(draft.ttlMinutes * 60);
  if (!Number.isInteger(ttlSec) || ttlSec < 60 || ttlSec > 86_400) {
    return { ok: false, error: "Offer TTL must be between 1 and 1440 minutes." };
  }
  const direct = draft.directUrl.trim() ? [draft.directUrl.trim()] : [];
  const rendezvous = draft.rendezvousUrl.trim() ? [draft.rendezvousUrl.trim()] : [];
  const relay = draft.relayUrl.trim() ? [draft.relayUrl.trim()] : [];
  if (direct.some((u) => !isPublicEndpointUrl(u, true))) return { ok: false, error: "Direct URL must be public https:// or wss://." };
  if (rendezvous.some((u) => !isPublicEndpointUrl(u, false))) return { ok: false, error: "Rendezvous URL must be public https://." };
  if (relay.some((u) => !isPublicEndpointUrl(u, true))) return { ok: false, error: "Relay URL must be public https:// or wss://." };
  if (direct.length === 0 && rendezvous.length === 0 && relay.length === 0) {
    return { ok: false, error: "At least one public direct, rendezvous, or relay URL is required." };
  }
  const reachability = { direct_urls: direct, rendezvous_urls: rendezvous, relay_urls: relay };
  return {
    ok: true,
    reach: chooseReachPath(reachability),
    offer: {
      schema: PROVIDER_CAPACITY_SCHEMA,
      provider_id: id,
      issued_at: nowUnix,
      expires_at: nowUnix + ttlSec,
      storage_bytes: Math.round(draft.storageGiB * GIB),
      workspace_bytes: Math.round(draft.workspaceGiB * GIB),
      cpu_millis: draft.cpuCores * 1000,
      gpu_count: Math.max(0, Math.trunc(draft.gpuCount)),
      gpu_vram_bytes: Math.round(Math.max(0, draft.gpuVramGiB) * GIB),
      network_egress_mbps: Math.max(0, Math.round(draft.egressMbps)),
      max_concurrent_jobs: draft.maxJobs,
      max_sandboxes: Math.max(0, Math.trunc(draft.maxSandboxes)),
      low_priority_background: true,
      ...(draft.paidQuotesEnabled
        ? {
            pricing: {
              asset: PROVIDER_CREDIT_ASSET,
              compute_micro_per_minute: Math.max(0, Math.round(draft.computeMicroPerMin)),
              storage_micro_per_gib_day: Math.max(0, Math.round(draft.storageMicroPerGiBDay)),
              egress_micro_per_gib: Math.max(0, Math.round(draft.egressMicroPerGiB)),
              quote_ttl_seconds: Math.min(ttlSec, 3600),
            },
          }
        : {}),
      reachability,
    },
  };
}
