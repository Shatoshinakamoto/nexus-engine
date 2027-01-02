/**
 * File: claude-ui/src/lib/chatAddons.ts
 * Purpose: Reads the add-ons (LoRA adapters) that the runtime keeps for each model in memory, and finds the ones a chat can
 *          choose (roadmap UIX-23; components/ChatAddons.tsx, views/Chat.tsx).
 * Inputs: an `adapterLibrary` answer (crates/nexus-runtime/src/server/desktop_routes.rs). Outputs: plain values.
 * Security: an id has 64 hexadecimal digits or the entry is left out; names are cut and shown as React text (CWE-20, CWE-79);
 *           lists are capped (CWE-400).
 * Dependencies: none.
 */

export interface Addon {
  /** The digest of the signed update, 64 hexadecimal digits. */
  id: string;
  name: string;
  bytes: number;
}
export interface ModelAddons {
  model: string;
  addons: Addon[];
}

const obj = (v: unknown): Record<string, unknown> => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const rows = (v: unknown): Record<string, unknown>[] => (Array.isArray(v) ? v.slice(0, 64).map(obj) : []);

/** The models in memory with their add-ons; anything odd is left out. */
export function readAddons(v: unknown): ModelAddons[] {
  return rows(obj(v).models).flatMap((m) => {
    if (typeof m.model !== "string" || m.model === "") return [];
    const addons = rows(m.adapters).flatMap((a): Addon[] =>
      typeof a.update_id === "string" && /^[0-9a-f]{64}$/.test(a.update_id)
        ? [{ id: a.update_id, name: (typeof a.name === "string" && a.name.trim().slice(0, 64)) || `Add-on ${a.update_id.slice(0, 8)}`, bytes: typeof a.bytes === "number" && a.bytes > 0 ? a.bytes : 0 }]
        : [],
    );
    return [{ model: m.model.slice(0, 200), addons }];
  });
}

/** Model names differ by the ending of the file: the runtime's list has none, a chat may have one. */
const bare = (name: string) => name.trim().toLowerCase().replace(/\.(?:nexus|nxm|gguf)$/, "");

/** The add-ons a chat with `model` can choose. */
export function addonsFor(list: readonly ModelAddons[], model: string): Addon[] {
  return list.filter((m) => bare(m.model) === bare(model)).flatMap((m) => m.addons);
}
