/**
 * File: claude-ui/src/lib/binaries.ts
 * Purpose: Live inventory of the bundled NEXUS programs, derived from what the shell reports (service status and
 *          the saved config) instead of a hard-coded list, so versions, paths and health are never invented.
 */
import type { DesktopConfig, ServiceId, ServiceState, ServiceStatus } from "../bridge/types";

export interface BinaryInfo {
  id: ServiceId;
  name: string;
  /** Program the shell launches (config value); null for services the app does not launch itself. */
  program: string | null;
  version: string | null;
  state: ServiceState | "unknown";
  port: number | null;
  pid: number | null;
  managed: boolean;
  role: "proxy" | "runtime" | "gateway" | "helper";
}

const ORDER: ServiceId[] = ["proxy", "runtime", "gateway", "ollama"];
const ROLE: Record<ServiceId, BinaryInfo["role"]> = { proxy: "proxy", runtime: "runtime", gateway: "gateway", ollama: "helper" };

export function binaryInventory(services: ServiceStatus[], config: DesktopConfig | null): BinaryInfo[] {
  return ORDER.map((id) => {
    const s = services.find((x) => x.id === id);
    const cfg = config?.services?.[id] as { binary?: string; port?: number } | undefined;
    return {
      id,
      name: s?.label ?? id,
      program: cfg?.binary ?? null,
      version: s?.version ?? null,
      state: s?.state ?? "unknown",
      port: s?.port ?? cfg?.port ?? null,
      pid: s?.pid ?? null,
      managed: s?.managed ?? false,
      role: ROLE[id],
    };
  });
}

/** Tone for a service state, shared by every table that shows the inventory. */
export function stateTone(state: BinaryInfo["state"]): "ok" | "warn" | "danger" | "neutral" {
  if (state === "running" || state === "external") return "ok";
  if (state === "starting" || state === "unhealthy" || state === "unknown") return "warn";
  if (state === "crashed" || state === "unavailable") return "danger";
  return "neutral";
}
