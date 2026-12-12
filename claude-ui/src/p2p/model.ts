/**
 * File: claude-ui/src/p2p/model.ts
 * Purpose: Pure logic of the "P2P-AI Network" workspace in NEXUS Desktop (nexus-engine roadmap E6/E7, choices X3 and
 *          X5, both decided 2026-12-12 under the owner's auto-decide rule, recommended options): the role switch
 *          (node / both / gateway), the 15 pages and which roles see them, how a role change picks the page to show,
 *          and the palette entries. No DOM, no React, so it runs under `node --test`.
 *          The page list and role rule mirror P2P-AI's desktop app (`P2P-AI-Desktop/app/src/view.ts`), so help pages
 *          and screenshots match; the pages are backed by the owner-local runtime routes `/v1/nexus/p2p/control/*`.
 * Inputs: role and page ids (untrusted when they come from a stored value or a shell event).
 * Outputs: allow-listed ids, page definitions, the page list for a role.
 * Security: every id is read through an allow-list (CWE-20), so a damaged stored value or a hostile deep link can only
 *          select a known page; nothing here builds HTML or calls the network (CWE-79).
 * Dependencies: none.
 */

/** What this computer does: the same three values as `setup.sh --role` and the P2P-AI app's switch. */
export type P2pRole = "node" | "both" | "gateway";
export const P2P_ROLES: readonly P2pRole[] = ["node", "both", "gateway"];

/** The 15 pages (nexus-network-runtime-plan section 5, same order as the P2P-AI desktop app). */
export type P2pPageId =
  | "setup" | "models" | "split" | "nodes" | "keys" | "gateway" | "network" | "connectivity"
  | "containers" | "activity" | "insight" | "files" | "security" | "account" | "other";

export interface P2pPageDef {
  id: P2pPageId;
  label: string;
  /** Shown only where a gateway runs (roles both and gateway). */
  gatewayOnly: boolean;
  /** True when the page works against the existing local routes; false: a planned page that says what it will hold. */
  built: boolean;
  /** One sentence under the page title. */
  sub: string;
  /** For a planned page: what it waits for (shown to the person, and the BUILD item that closes it). */
  needs?: string;
}

export const P2P_PAGES: readonly P2pPageDef[] = [
  { id: "setup", label: "Setup", gatewayOnly: false, built: true, sub: "Pick a role and see the exact setup command, built from P2P-AI's own options list." },
  { id: "models", label: "Models", gatewayOnly: false, built: true, sub: "The models this computer's node serves and what it has loaded now." },
  { id: "split", label: "Split", gatewayOnly: true, built: false, sub: "Split one big model over two computers.", needs: "A gateway route for signed split plans (P2P-AI E5 gateway engine choice) in the owner-local control routes." },
  { id: "nodes", label: "Nodes", gatewayOnly: true, built: true, sub: "Approve or revoke the nodes that attached to your gateway." },
  { id: "keys", label: "Keys", gatewayOnly: true, built: true, sub: "API keys for the people who send prompts to your gateway, and join files." },
  { id: "gateway", label: "Gateway", gatewayOnly: true, built: true, sub: "Your gateway's state and certificate expiry." },
  { id: "network", label: "Network", gatewayOnly: false, built: true, sub: "Check a join file, join a gateway with this computer, start and stop the node." },
  { id: "connectivity", label: "Connectivity", gatewayOnly: false, built: true, sub: "How this computer's node reaches its gateway: address, relays and the node's own readings." },
  { id: "containers", label: "Containers", gatewayOnly: false, built: true, sub: "How the node is isolated here. The bundled node is a supervised native process, not a container." },
  { id: "activity", label: "Activity", gatewayOnly: false, built: true, sub: "Every P2P-AI action you confirmed in this app: what it was and how it ended." },
  { id: "insight", label: "Insight", gatewayOnly: true, built: true, sub: "Tokens and requests per API key this month." },
  { id: "files", label: "Files", gatewayOnly: false, built: false, sub: "The node's folder and the files written for it.", needs: "A read-only folder listing route in the owner-local control routes (names and sizes only, never contents)." },
  { id: "security", label: "Security", gatewayOnly: false, built: true, sub: "Whether the control routes are on, the options list pin, and certificate warnings." },
  { id: "account", label: "Account", gatewayOnly: false, built: false, sub: "Sign in with a P2P-AI account.", needs: "Account routes in the owner-local control routes (the core's account module is copied but not served yet)." },
  { id: "other", label: "Other", gatewayOnly: false, built: true, sub: "Share this computer's tools with a gateway project (tool share)." },
];

const PAGE_IDS: ReadonlySet<string> = new Set(P2P_PAGES.map((p) => p.id));

/** The role for a stored or received value; anything outside the allow-list is "node" (node role first, plan E6). */
export function readRole(raw: unknown): P2pRole {
  return raw === "both" || raw === "gateway" || raw === "node" ? raw : "node";
}

/** True when `raw` is one of the 15 page ids (allow-list, CWE-20). */
export function isP2pPage(raw: unknown): raw is P2pPageId {
  return typeof raw === "string" && PAGE_IDS.has(raw);
}

/** The page definition (unknown ids give Setup). */
export function p2pPage(id: unknown): P2pPageDef {
  return P2P_PAGES.find((p) => p.id === id) ?? P2P_PAGES[0];
}

/** The pages a role sees, in order: gateway-only pages are hidden for the node role. */
export function pagesForRole(role: P2pRole): P2pPageDef[] {
  return P2P_PAGES.filter((p) => role !== "node" || !p.gatewayOnly);
}

/** The page to show after a role change: the same page when the new role still has it, otherwise Setup. */
export function resolveP2pPage(role: P2pRole, page: unknown): P2pPageId {
  return isP2pPage(page) && pagesForRole(role).some((p) => p.id === page) ? page : "setup";
}

/** The label of the role, for the switch and the status pill. */
export function roleLabel(role: P2pRole): string {
  return role === "node" ? "Node" : role === "gateway" ? "Gateway" : "Both";
}

/** Palette entries ("Go to") for the P2P-AI Network pages the role has, so Ctrl/Cmd K searches both menus. */
export function p2pPaletteEntries(role: P2pRole): { id: string; label: string; page: P2pPageId }[] {
  return pagesForRole(role).map((p) => ({ id: `p2p-${p.id}`, label: `P2P-AI Network: ${p.label}`, page: p.id }));
}

/** The status-bar text for the P2P-AI role and whether the node runs ("" when nothing is set up to show). */
export function statusPillText(role: P2pRole, nodeState: string | null): string {
  const running = nodeState === "running" ? "node running" : nodeState === "starting" ? "node starting" : "node stopped";
  return role === "gateway" ? `P2P-AI: gateway` : `P2P-AI: ${roleLabel(role).toLowerCase()}, ${running}`;
}

/** Number of pages that work against the local routes (the rest say what they wait for). */
export function builtCount(): number {
  return P2P_PAGES.filter((p) => p.built).length;
}
