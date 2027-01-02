/**
 * File: claude-ui/src/bridge/mockBundle.ts
 * Purpose: the one combined model of the browser preview (UIX-38), in the shape a real nexus-runtime answered on
 *          2026-12-26. Changes only change this example in memory.
 * Security: demo data; no file is read or written.
 */
import type { CallResult } from "./types";

export const DEMO_BUNDLE = "vision-helper.nxm";

interface DemoPart { id: string; name: string; role: string; sha: string; bytes: number; mode: "linked" | "packed"; licence: string }
let parts: DemoPart[] = [
  { id: "backbone", name: "qwen2.5-0.5b-instruct-q4_k_m.gguf", role: "backbone", sha: "a".repeat(64), bytes: 491_400_032, mode: "linked", licence: "Apache-2.0" },
  { id: "part-1", name: "friendly-tone.gguf", role: "adapter", sha: "b".repeat(64), bytes: 21_300_000, mode: "packed", licence: "" },
];
let history: { parts: DemoPart[]; summary: string }[] = [];
let summary = "Created composite with 2 component(s)";

/** The bundle as `composites/verify` describes it. */
export function demoBundle(): Record<string, unknown> {
  return {
    active_slot: "A",
    signature: null,
    directory: {
      identity: {
        blobs: parts.map((p) => ({ sha256: p.sha, byte_len: String(p.bytes) })),
        components: parts.map((p) => ({ id: p.id, name: p.name, role: p.role, format: "gguf", blob_sha256: p.sha })),
        licenses: parts.filter((p) => p.licence).map((p) => ({ component_id: p.id, spdx_or_family: p.licence, flags: [] })),
      },
      location: { blob_locations: parts.map((p) => ({ sha256: p.sha, storage_mode: p.mode })) },
      ledger: { entries: [{ summary, ...(history.length ? { prev_directory_offset: "8192" } : {}) }] },
    },
  };
}

/** Applies one change to the example. */
export function demoBundleChange(action: string, body: Record<string, unknown>): CallResult<unknown> {
  const refuse = (error: string): CallResult<unknown> => ({ ok: false, code: "E_UPSTREAM", error });
  if (body.container_name !== DEMO_BUNDLE) return refuse("The preview has only one combined model.");
  const before = { parts, summary };
  if (action === "compositeAdd") {
    const a = (body.add ?? {}) as Record<string, string>;
    parts = [...parts, { id: a.id, name: a.name, role: a.role, sha: String(parts.length).repeat(64).slice(0, 64), bytes: 40_000_000, mode: a.storage_mode === "packed" ? "packed" : "linked", licence: a.spdx_license ?? "" }];
    summary = `Added component '${a.id}'`;
    history.push(before);
  } else if (action === "compositeRemove") {
    parts = parts.filter((p) => p.id !== body.component_id);
    summary = `Removed component '${String(body.component_id)}'`;
    history.push(before);
  } else if (action === "compositeUndo") {
    const last = history.pop();
    if (!last) return refuse("invalid format: no previous generation available to roll back to");
    parts = last.parts;
    summary = "Rolled back to previous directory snapshot";
  } else if (action === "compositeCompact") {
    history = [];
  } else {
    return refuse("The preview has no files to compare.");
  }
  return { ok: true, data: { ok: true, composite: demoBundle() }, headers: {} };
}
