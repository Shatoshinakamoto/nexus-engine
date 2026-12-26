/**
 * File: claude-ui/src/shared/config-diff.ts
 * Purpose: Lists what changes between two desktop configs, in plain English, and marks the changes that need the
 *          person's native confirmation before the shell saves them (plan §4.6 "sensitive config"). The Settings
 *          view uses it for "Check a change"; claude-electron's main process uses the same function to decide when
 *          to show the approval dialog; claude-rust mirrors it in `core/src/config_diff.rs` with a parity test.
 * Inputs: two configs that already passed validateConfig.
 * Outputs: a list of changes `{ path, label, sensitive }`.
 * Security:
 *  - A change is sensitive when it alters what program runs or with which arguments or environment: a service's
 *    `binary` or `args`, and any added or edited MCP server (command, args, env, url). Those changes can run
 *    arbitrary code as the person, so a compromised renderer must not be able to make them silently
 *    (CWE-78, CWE-829, NIST CM-5 access restrictions for change, AC-3).
 *  - Allowing a new tool, and lowering an allowed tool's risk level (for example destructive to read-only), are
 *    sensitive too, because they give the model a capability or weaken the proxy's workflow policy and approval
 *    prompts (CWE-269 improper privilege management).
 *  - New engine system instructions, and switching off one of the proxy's guards (schema validation, failure-loop
 *    guard, fact provenance), are sensitive because the shell re-applies saved tuning at every proxy start.
 *  - Choosing an engine state file other than the app's own is sensitive: the proxy keeps its memories and tool
 *    cards there (CWE-73).
 *  - Removals and stricter settings are not sensitive: they only take capability away.
 * Dependencies: ./canonical.
 */

import type { DesktopConfig, McpContain, McpServerConfig, ToolRisk } from "../bridge/types";
import { canonicalJson } from "./canonical";

export interface ConfigChange {
  /** Dotted path of the changed key, for example `services.proxy.args` or `mcp.servers.git`. */
  path: string;
  /** Plain-English description shown to the person and in the approval dialog. */
  label: string;
  /** True when the shell must confirm the change in a native dialog first. */
  sensitive: boolean;
}

const SERVICE_NAMES = { proxy: "Proxy", runtime: "Runtime", gateway: "MCP Gateway" } as const;
const RISK_RANK: Record<ToolRisk, number> = { readonly: 0, write: 1, destructive: 2 };
const RISK_LABEL: Record<ToolRisk, string> = { readonly: "read-only", write: "writes", destructive: "destructive" };
/** Proxy tuning switches that protect the person; turning one off is a sensitive change. */
const GUARD_KEYS = ["failure_loop_guard", "strict_schema_validation", "require_fact_provenance"] as const;

const same = (a: unknown, b: unknown) => canonicalJson(a) === canonicalJson(b);

function describeServer(s: McpServerConfig): string {
  if (s.type !== "stdio") return s.url;
  const line = `${s.command} ${s.args.join(" ")}`.trim();
  return s.contain ? `${line} (${describeContain(s.contain)})` : line;
}

/** What walls a tool server gets, in words a person can judge: every hole in them is named (CWE-451). */
export function describeContain(c: McpContain): string {
  const parts = [`contained with ${c.with}${c.image ? `, image ${c.image}` : ""}${c.runtime ? `, runtime ${c.runtime}` : ""}`];
  parts.push(c.network ? "may use the network" : "no network");
  if (!c.folders) parts.push("no folders of this computer");
  for (const f of c.folders ?? []) parts.push(`${f.write ? "may change" : "may read"} ${f.path}`);
  return parts.join("; ");
}

/** SECURITY: said whenever a change takes the walls away, or a wall's loss would read like any other edit. */
function wallLost(old: McpServerConfig, s: McpServerConfig): string {
  return old.type === "stdio" && old.contain && !(s.type === "stdio" && s.contain) ? " (no longer contained: runs directly on this computer)" : "";
}

/**
 * @param prev the config currently saved.
 * @param next the config about to be saved.
 * @returns every difference, sensitive ones first.
 */
export function configChanges(prev: DesktopConfig, next: DesktopConfig): ConfigChange[] {
  const out: ConfigChange[] = [];
  const add = (path: string, label: string, sensitive = false) => out.push({ path, label, sensitive });

  for (const id of Object.keys(SERVICE_NAMES) as (keyof typeof SERVICE_NAMES)[]) {
    const a = prev.services[id];
    const b = next.services[id];
    const name = SERVICE_NAMES[id];
    if (a.binary !== b.binary) add(`services.${id}.binary`, `${name} program: ${b.binary}`, true);
    if (!same(a.args, b.args)) add(`services.${id}.args`, `${name} arguments: ${b.args.length ? b.args.join(" ") : "(none)"}`, true);
    if (a.port !== b.port) add(`services.${id}.port`, `${name} port: ${a.port} → ${b.port}`);
    if (a.enabled !== b.enabled) add(`services.${id}.enabled`, `${name} ${b.enabled ? "turned on" : "turned off"}`);
    if (a.autoStart !== b.autoStart) add(`services.${id}.autoStart`, `${name} ${b.autoStart ? "starts" : "no longer starts"} with the app`);
  }
  if (prev.services.ollama.port !== next.services.ollama.port) add("services.ollama.port", `Ollama port: ${prev.services.ollama.port} → ${next.services.ollama.port}`);
  if (prev.mockUpstream !== next.mockUpstream) add("mockUpstream", next.mockUpstream ? "Offline demo replies turned on" : "Offline demo replies turned off (uses your Ollama models)");
  // SECURITY: a new engine state file decides where the proxy reads and writes memories, tool cards and artifacts, so
  // choosing one is confirmed like a program change; going back to the app's own file only takes that away
  // (CWE-73 external control of file name, NIST CM-5).
  if (prev.engineStatePath !== next.engineStatePath) {
    if (next.engineStatePath === null) add("engineStatePath", "Engine state: back to this app's own file");
    else add("engineStatePath", `Engine state file: ${next.engineStatePath}`, true);
  }
  if ((prev.modelLibraryDir ?? null) !== (next.modelLibraryDir ?? null)) {
    if (!next.modelLibraryDir) add("modelLibraryDir", "Model downloads: back to the default folder");
    else add("modelLibraryDir", `Model downloads folder: ${next.modelLibraryDir}`, true);
  }
  if ((prev.hfMirror ?? null) !== (next.hfMirror ?? null)) {
    if (!next.hfMirror) add("hfMirror", "Hugging Face mirror: cleared (use huggingface.co)");
    else add("hfMirror", `Hugging Face mirror: ${next.hfMirror}`, true);
  }
  if (Boolean(prev.hfMirrorTrustHashes) !== Boolean(next.hfMirrorTrustHashes)) {
    add(
      "hfMirrorTrustHashes",
      next.hfMirrorTrustHashes
        ? "Trust the Hugging Face mirror's SHA-256 hashes (instead of huggingface.co)"
        : "Verify Hugging Face mirror downloads against huggingface.co hashes",
      Boolean(next.hfMirrorTrustHashes),
    );
  }
  if (prev.setupDone !== next.setupDone) add("setupDone", next.setupDone ? "First-run setup finished" : "First-run setup shows again at the next start");

  // MCP servers are compared by name; an added or edited server can run a new program.
  const before = new Map(prev.mcp.servers.map((s) => [s.name.toLowerCase(), s]));
  const after = new Map(next.mcp.servers.map((s) => [s.name.toLowerCase(), s]));
  for (const [key, s] of after) {
    const old = before.get(key);
    if (!old) add(`mcp.servers.${s.name}`, `New tool server ${s.name}: ${describeServer(s)}`, true);
    else if (!same(old, s)) add(`mcp.servers.${s.name}`, `Tool server ${s.name} changed: ${describeServer(s)}${wallLost(old, s)}`, true);
  }
  for (const [key, s] of before) if (!after.has(key)) add(`mcp.servers.${s.name}`, `Tool server ${s.name} removed`);

  const toolsBefore = new Set(prev.mcp.allowedTools);
  const toolsAfter = new Set(next.mcp.allowedTools);
  const addedTools = next.mcp.allowedTools.filter((t) => !toolsBefore.has(t));
  const removedTools = prev.mcp.allowedTools.filter((t) => !toolsAfter.has(t));
  // SECURITY: allowing a tool gives the model a new capability, so it is confirmed like a new server, whatever risk
  // level it comes with (deny by default; CWE-269, NIST AC-6). Risk-level changes of tools that stay allowed are
  // handled below.
  if (addedTools.length) add("mcp.allowedTools", `Tools allowed: ${addedTools.map((t) => `${t} (${RISK_LABEL[next.mcp.toolPolicies[t] ?? "destructive"]})`).join(", ")}`, true);
  if (removedTools.length) add("mcp.allowedTools", `Tools no longer allowed: ${removedTools.join(", ")}`);
  for (const tool of next.mcp.allowedTools) {
    const a = prev.mcp.toolPolicies[tool];
    const b = next.mcp.toolPolicies[tool];
    if (a === undefined || a === b) continue;
    // SECURITY: lowering a risk level weakens approvals and workflow pauses (CWE-269).
    add(`mcp.toolPolicies.${tool}`, `Risk level of ${tool}: ${RISK_LABEL[a]} → ${RISK_LABEL[b]}`, RISK_RANK[b] < RISK_RANK[a]);
  }
  // NTI-86: "Ask me first". Turning it on adds a per-call native approval; turning it off for a tool that stays
  // allowed lets that tool run without one, so it is confirmed (CWE-269, NIST AC-3).
  const askBefore = prev.mcp.approvalTools ?? [];
  const askAfter = next.mcp.approvalTools ?? [];
  const asks = askAfter.filter((t) => !askBefore.includes(t));
  const stops = askBefore.filter((t) => next.mcp.allowedTools.includes(t) && !askAfter.includes(t));
  if (asks.length) add("mcp.approvalTools", `Ask before each call: ${asks.join(", ")}`);
  if (stops.length) add("mcp.approvalTools", `No longer asks before each call: ${stops.join(", ")}`, true);

  if (!same(prev.modelRoots, next.modelRoots)) add("modelRoots", `Model folders: ${next.modelRoots.length ? next.modelRoots.join(", ") : "(none)"}`);
  for (const k of ["defaultModel", "temperature", "showReceipts", "keepHistory"] as const) {
    if (prev.chat[k] !== next.chat[k]) add(`chat.${k}`, `Chat ${k === "defaultModel" ? "default model" : k === "showReceipts" ? "savings receipts" : k === "keepHistory" ? "history" : "temperature"}: ${String(next.chat[k]) || "(none)"}`);
  }
  for (const k of ["allowCatalogSearch", "allowUpdateChecks"] as const) {
    if (prev.privacy[k] !== next.privacy[k]) add(`privacy.${k}`, `${k === "allowCatalogSearch" ? "Catalog search" : "Update checks"} ${next.privacy[k] ? "allowed" : "turned off"}`);
  }
  if (prev.privacy.allowMatureModels !== next.privacy.allowMatureModels) add("privacy.allowMatureModels", `Mature (18+) models ${next.privacy.allowMatureModels ? "shown" : "hidden"}`);
  for (const k of ["theme", "density", "reduceMotion"] as const) {
    if (prev.appearance[k] !== next.appearance[k]) add(`appearance.${k}`, `Appearance ${k === "reduceMotion" ? "reduced motion" : k}: ${String(next.appearance[k])}`);
  }
  if (prev.shortcuts.quickAsk !== next.shortcuts.quickAsk) add("shortcuts.quickAsk", `Global shortcut: ${next.shortcuts.quickAsk ?? "(none)"}`);
  const tuningKeys = new Set([...Object.keys(prev.tuning), ...Object.keys(next.tuning)]);
  for (const k of tuningKeys) {
    const a = (prev.tuning as Record<string, unknown>)[k];
    const b = (next.tuning as Record<string, unknown>)[k];
    if (same(a, b)) continue;
    // SECURITY: new system instructions change every prompt the engine sends, and switching a guard off weakens the
    // proxy's own protections; the shell applies saved tuning at every proxy start, so both are confirmed when saved
    // (CWE-15 external control of configuration, NIST CM-5).
    const sensitive = (k === "system_instructions_override" && typeof b === "string") || ((GUARD_KEYS as readonly string[]).includes(k) && b === false);
    // New system instructions are shown whole, because they are confirmed (CWE-451); other text values are shortened
    // for the settings list.
    add(`tuning.${k}`, b === undefined ? `Engine tuning ${k}: back to the proxy default` : `Engine tuning ${k}: ${typeof b === "string" ? (sensitive ? b : `${b.slice(0, 40)}${b.length > 40 ? "…" : ""}`) : String(b)}`, sensitive);
  }
  return out.sort((a, b) => Number(b.sensitive) - Number(a.sensitive));
}

/** True when saving `next` over `prev` needs the native confirmation. */
export function needsConfirmation(prev: DesktopConfig, next: DesktopConfig): boolean {
  return configChanges(prev, next).some((c) => c.sensitive);
}
