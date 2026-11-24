/**
 * File: claude-electron/src/main/describe.ts
 * Purpose: The wording of every native confirmation the shell shows (plan sections 4.3 and 4.6): one question and a
 *          few plain-English detail lines per sensitive action, built by the shell from the validated request, so
 *          the person sees what will really happen and not what the renderer claims.
 * Inputs: the resolved request (action name, the body that will be sent), the saved config (tool risk levels),
 *         config changes from claude-ui shared/config-diff.ts.
 * Outputs: ApprovalRequest objects for ./approvals.
 * Security:
 *  - The digest is taken over the exact HTTP call the shell will send (method, path, body), so an allowed decision
 *    cannot be reused for a different request (NIST AU-10 non-repudiation, CWE-345).
 *  - Values from the renderer are only quoted, shortened and stripped of control characters (./approvals `quote`),
 *    never interpreted, so a crafted tool name cannot fake extra lines or buttons (CWE-451, CWE-117).
 *  - Unknown tools are described as destructive, the same fail-closed rule the Tools view uses (CWE-636).
 *  - Config changes that alter what runs list the old and new command line (plan §4.6, CWE-78, NIST CM-5).
 *  - Running a program found by the first-run wizard names the exact path and the one argument (`--version`), and
 *    warns to allow it only for a program the person knows (plan section 5.5, CWE-427, CWE-829).
 * Dependencies: claude-ui shared/config-diff.ts, shared/endpoints.ts types, shared/setup.ts (program names, model
 *               sizes); ./approvals (quote).
 */

import type { DesktopConfig, ProxyAction, RuntimeAction, ToolRisk } from "../../../claude-ui/src/bridge/types.ts";
import type { ConfigChange } from "../../../claude-ui/src/shared/config-diff.ts";
import type { EndpointCall } from "../../../claude-ui/src/shared/endpoints.ts";
import { approxSize, downloadBytes, MAX_PROGRAM_PATH_CHARS, PROGRAM_NAMES, type SetupService } from "../../../claude-ui/src/shared/setup.ts";
import { quote, type ApprovalRequest } from "./approvals.ts";

const RISK_WORDS: Record<ToolRisk, string> = { readonly: "read-only", write: "writes data", destructive: "can delete or overwrite data" };
// TODO(security): a save with more than MAX_LISTED sensitive changes, or with a line longer than the dialog's
// 300-character line limit (./approvals), is only partly shown; the digest and the Activity entry still cover the
// whole request. Show every change that decides what runs, or refuse what cannot be shown (planned for PR 4c with
// the approvals inbox; docs/features/claude-desktop.md section 6).
const MAX_LISTED = 8;

function o(body: unknown): Record<string, unknown> {
  return body !== null && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : {};
}

/** Risk level of a tool from the saved policies; unknown tools count as destructive (fail closed). */
export function toolRisk(config: DesktopConfig, tool: string): ToolRisk {
  const r = Object.hasOwn(config.mcp.toolPolicies, tool) ? config.mcp.toolPolicies[tool] : undefined;
  return r === "readonly" || r === "write" || r === "destructive" ? r : "destructive";
}

/** Short JSON for a dialog line (never the full value). */
function brief(value: unknown, max = 160): string {
  let text: string;
  try {
    text = JSON.stringify(value) ?? "null";
  } catch {
    text = "(not shown)";
  }
  return quote(text, max);
}

/**
 * Builds the confirmation for a sensitive proxy action.
 * @param call the resolved endpoint call that will be sent if the person allows it.
 */
export function describeProxy(action: ProxyAction, call: EndpointCall, config: DesktopConfig): ApprovalRequest {
  const b = o(call.body);
  const base = { action: `proxy.${action}`, body: call };
  switch (action) {
    case "statePrune":
      return { ...base, target: "engine store", title: "Remove expired artifacts from the engine's store?", detail: ["Artifacts whose time to live has passed are deleted from the proxy's database.", "This cannot be undone."], allowLabel: "Remove" };
    case "memoriesDelete": {
      const id = quote(b.id ?? "", 80);
      return { ...base, target: id || "memory", title: "Delete this memory?", detail: [`Memory: ${id}`, `Session: ${quote(b.session_id ?? "default-session", 80)}`, "The engine stops recalling it. This cannot be undone."], allowLabel: "Delete" };
    }
    case "failuresClear":
      return { ...base, target: b.session_id ? quote(b.session_id, 80) : "all sessions", title: "Clear the failure memory?", detail: ["The engine forgets which tool calls failed before, so it may try them again.", b.session_id ? `Session: ${quote(b.session_id, 80)}` : "Applies to every session."], allowLabel: "Clear" };
    case "toolsExecute": {
      const tool = quote(b.tool_name ?? "", 120);
      const risk = toolRisk(config, String(b.tool_name ?? ""));
      return {
        ...base,
        target: tool || "tool",
        title: `Run the tool ${tool}?`,
        detail: [`Risk: ${RISK_WORDS[risk]}${Object.hasOwn(config.mcp.toolPolicies, String(b.tool_name ?? "")) ? "" : " (no policy set, so it is treated as destructive)"}`, `Arguments: ${brief(b.args ?? {})}`, "The proxy runs it through the MCP gateway with your tool policies."],
        allowLabel: "Run once",
      };
    }
    case "workflowsExecute": {
      const steps = Array.isArray(b.steps) ? (b.steps as unknown[]) : [];
      const lines = steps.slice(0, MAX_LISTED).map((s, i) => {
        const name = String(o(s).tool_name ?? "");
        return `${i + 1}. ${quote(name, 100)} (${RISK_WORDS[toolRisk(config, name)]})`;
      });
      if (steps.length > MAX_LISTED) lines.push(`…and ${steps.length - MAX_LISTED} more steps`);
      return {
        ...base,
        target: `${steps.length} steps`,
        title: `Run a workflow with ${steps.length} ${steps.length === 1 ? "step" : "steps"}?`,
        detail: [...lines, "Steps that write or delete still pause unless the proxy was allowed to run them."],
        allowLabel: "Run once",
      };
    }
    case "configSet": {
      const lines: string[] = [];
      for (const [k, v] of Object.entries(b).slice(0, MAX_LISTED)) {
        if (k === "system_instructions_override") lines.push(typeof v === "string" ? `New system instructions: ${quote(v, 120)}` : "System instructions: back to the default");
        else if (v === false && ["failure_loop_guard", "strict_schema_validation", "require_fact_provenance"].includes(k)) lines.push(`Turns off the guard ${k}`);
        else lines.push(`${quote(k, 60)}: ${brief(v, 80)}`);
      }
      if (Object.keys(b).length > MAX_LISTED) lines.push(`…and ${Object.keys(b).length - MAX_LISTED} more keys`);
      return { ...base, target: "proxy tuning", title: "Change the engine's live tuning?", detail: [...lines, "The running proxy uses these values until it stops."], allowLabel: "Apply" };
    }
    case "configReset":
      return { ...base, target: "proxy tuning", title: "Reset the engine's live tuning to its defaults?", detail: ["The running proxy goes back to its built-in budgets, caches and guards.", "Tuning saved in Settings is not changed."], allowLabel: "Reset" };
    default:
      // Only the actions in SENSITIVE_PROXY_ACTIONS reach this function; anything else is described generically.
      return { ...base, target: action, title: `Allow the proxy action ${action}?`, detail: [`Request: ${call.method} ${quote(call.path, 120)}`], allowLabel: "Allow once" };
  }
}

/** Builds the confirmation for a sensitive runtime action. */
export function describeRuntime(action: RuntimeAction, call: EndpointCall): ApprovalRequest {
  const b = o(call.body);
  const base = { action: `runtime.${action}`, body: call };
  switch (action) {
    case "safeguardsToggle": {
      const on = b.enabled === true;
      const id = quote(b.id ?? "", 80);
      return { ...base, target: id || "safeguard", title: `Turn ${on ? "on" : "off"} the safeguard ${id}?`, detail: [on ? "The runtime adds this check to its answers again." : "The runtime stops making this check on its answers."], allowLabel: on ? "Turn on" : "Turn off" };
    }
    case "safeguardsProfile": {
      const id = quote(b.profile_id ?? "", 80);
      return { ...base, target: id || "profile", title: `Apply the safeguard profile ${id}?`, detail: ["A profile switches several safeguards on or off at once."], allowLabel: "Apply" };
    }
    case "governorSet":
      return {
        ...base,
        target: quote(b.model_id ?? "governor", 80),
        title: "Save the governor settings?",
        detail: [
          `Model: ${quote(b.model_id ?? "", 80)} · ${b.enabled === false ? "governor off" : "governor on"}`,
          `Targets: CPU ${brief(b.target_cpu_pct, 12)} %, GPU ${brief(b.target_gpu_pct, 12)} %, memory ${brief(b.target_ram_mb, 16)} MB`,
          b.allow_p2p_sweep_offload === true ? "Work may be offloaded to sweep peers." : "No work is offloaded to peers.",
        ],
        allowLabel: "Save",
      };
    case "sweepPeersAdd": {
      const url = quote(b.endpoint_url ?? "", 200);
      const plain = /^http:/i.test(String(b.endpoint_url ?? ""));
      return {
        ...base,
        target: quote(b.peer_id ?? "peer", 80),
        title: `Add the peer ${quote(b.display_name ?? b.peer_id ?? "", 80)}?`,
        detail: [`Address: ${url}`, `Trust: ${quote(b.trust_tier ?? "", 20)}`, "The runtime may send model work to this address.", ...(plain ? ["The address uses http, so that traffic is not encrypted."] : [])],
        allowLabel: "Add peer",
      };
    }
    case "sweepPeersRemove": {
      // The id was checked against [A-Za-z0-9._-]{1,64} when the path was built, so it needs no decoding.
      const id = call.path.split("/").pop() ?? "";
      return { ...base, target: quote(id, 80), title: `Remove the peer ${quote(id, 80)}?`, detail: ["The runtime stops sending work to it."], allowLabel: "Remove" };
    }
    case "tuneForDeviceApply":
      return { ...base, target: "runtime settings", title: "Apply the recommended settings for this device?", detail: ["The runtime changes its own settings to the recommendation you saw.", `Request: ${brief(b, 160)}`], allowLabel: "Apply" };
    default:
      return { ...base, target: action, title: `Allow the runtime action ${action}?`, detail: [`Request: ${call.method} ${quote(call.path, 120)}`], allowLabel: "Allow once" };
  }
}

/** The command line a service will run with, for the config approval (never includes environment values). */
export function commandLine(config: DesktopConfig, id: "proxy" | "runtime" | "gateway"): string {
  const s = config.services[id];
  return [s.binary, ...s.args].join(" ");
}

/**
 * Builds the confirmation for saving settings with sensitive changes (plan §4.6).
 * @param changes every difference, from configChanges(prev, next).
 */
export function describeConfigSave(prev: DesktopConfig, next: DesktopConfig, changes: readonly ConfigChange[], action: "config.set" | "config.importJson"): ApprovalRequest {
  const sensitive = changes.filter((c) => c.sensitive);
  const lines = sensitive.slice(0, MAX_LISTED).map((c) => c.label);
  if (sensitive.length > MAX_LISTED) lines.push(`…and ${sensitive.length - MAX_LISTED} more changes like these`);
  for (const id of ["proxy", "runtime", "gateway"] as const) {
    const before = commandLine(prev, id);
    const after = commandLine(next, id);
    if (before !== after) lines.push(`${id === "gateway" ? "MCP Gateway" : id === "proxy" ? "Proxy" : "Runtime"} now runs: ${after}`, `  (before: ${before})`);
  }
  if (next.engineStatePath !== null && prev.engineStatePath !== next.engineStatePath) lines.push("The proxy will read and write its memories, tool cards and artifacts in that file.");
  const others = changes.length - sensitive.length;
  if (others > 0) lines.push(`${others} other ${others === 1 ? "change" : "changes"} (appearance, chat and similar).`);
  const importing = action === "config.importJson";
  return {
    action,
    target: importing ? "settings file" : "settings",
    title: importing ? "Import settings that change what NEXUS Desktop runs?" : "Save settings that change what NEXUS Desktop runs?",
    detail: [...lines, "Programs, arguments and MCP servers run as you, with your files."],
    body: { changes: changes.map((c) => c.path), next },
    allowLabel: importing ? "Import" : "Save",
  };
}

/** Confirmation for an import without sensitive changes (an import is always confirmed, plan §4.6). */
export function describeImport(changes: readonly ConfigChange[], next: DesktopConfig): ApprovalRequest {
  const lines = changes.slice(0, MAX_LISTED).map((c) => c.label);
  if (changes.length > MAX_LISTED) lines.push(`…and ${changes.length - MAX_LISTED} more changes`);
  return { action: "config.importJson", target: "settings file", title: "Import these settings?", detail: lines.length ? lines : ["The file matches your current settings."], body: { changes: changes.map((c) => c.path), next }, allowLabel: "Import" };
}

export function describeReset(): ApprovalRequest {
  return {
    action: "config.reset",
    target: "settings",
    title: "Reset every setting to its default?",
    detail: ["Services, model folders, MCP servers, tool policies and saved tuning go back to their defaults.", "Keys in the keychain and your conversations are kept.", "The current settings stay in the settings history."],
    body: { reset: true },
    allowLabel: "Reset",
  };
}

export function describeSecretRemove(name: string): ApprovalRequest {
  return { action: "secrets.remove", target: name, title: `Remove the key ${quote(name, 64)} from the keychain?`, detail: [`MCP servers that use \${secret:${quote(name, 64)}} will not start until you add it again.`], body: { name }, allowLabel: "Remove" };
}

export function describePull(model: string): ApprovalRequest {
  // The size is shown when the app knows it (the model the wizard suggests, plan section 5.5).
  const bytes = downloadBytes(model);
  return {
    action: "models.pull",
    target: model,
    title: `Download ${quote(model, 120)} with Ollama?`,
    detail: ["Ollama downloads the model from its registry into its own models folder.", bytes !== null ? `About ${approxSize(bytes)} to download.` : "Large models can be many gigabytes."],
    body: { model },
    allowLabel: "Download",
  };
}

/**
 * Confirmation before the first-run wizard runs a program it found (plan section 5.5).
 * @param service which NEXUS program the file should be.
 * @param path the absolute path that will run (already checked by the shared checkProgramPath: named like the
 *             program, at most MAX_PROGRAM_PATH_CHARS characters, a regular file).
 * Security: the path is shown whole: checkProgramPath refuses longer paths, so quote() never cuts it here, and the
 *           "Program: " line stays under the dialog's 300-character line limit (CWE-451, CWE-829).
 */
export function describeCheckProgram(service: SetupService, path: string): ApprovalRequest {
  return {
    action: "setup.checkProgram",
    target: path,
    title: `Run ${PROGRAM_NAMES[service]} once to check its version?`,
    detail: [`Program: ${quote(path, MAX_PROGRAM_PATH_CHARS)}`, "It runs with only --version, without a shell, and is stopped after 3 seconds.", "Allow this only if you know where this program came from."],
    body: { service, path },
    allowLabel: "Run --version",
  };
}
