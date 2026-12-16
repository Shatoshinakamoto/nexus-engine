/**
 * File: claude-ui/src/shared/playground.ts
 * Purpose: Helpers of the API playground (desktop plan P30, phase 7): the list of allow-listed proxy and runtime
 *          actions with the method and path each one resolves to, sample bodies, the body parser, and a copyable
 *          curl command for the same request.
 * Inputs: an action name from the allow-lists in bridge/types.ts, a JSON body the person typed (untrusted), and the
 *         service port from the app's own settings.
 * Outputs: display rows, a parsed body or an error text, and a curl command string.
 * Security:
 *  - Only actions in PROXY_ACTIONS / RUNTIME_ACTIONS are listed, and the route comes from the same builders the
 *    shell uses (shared/endpoints.ts), so the playground cannot reach a route the shell would refuse (CWE-749).
 *  - Running a call goes through bridge.proxy.call / bridge.runtime.call; sensitive actions are confirmed by the
 *    shell in a native dialog and audited there. Nothing here sends a request by itself.
 *  - The body is capped at MAX_PLAYGROUND_BODY bytes and must be a JSON object or empty (CWE-20, CWE-400).
 *  - curl commands always use http://127.0.0.1 (loopback, NIST SC-7) and quote the body for a POSIX shell with
 *    single quotes, escaping embedded quotes, so a pasted body cannot run extra shell commands (CWE-78).
 *  - No token or key is ever placed in a command: the loopback services need none (CWE-532).
 * Dependencies: shared/endpoints.ts and bridge/types.ts only.
 */

import { PROXY_ACTIONS, RUNTIME_ACTIONS, SENSITIVE_PROXY_ACTIONS, SENSITIVE_RUNTIME_ACTIONS, type ProxyAction, type RuntimeAction } from "../bridge/types";
import { PROXY_ENDPOINTS, RUNTIME_ENDPOINTS, resolveEndpoint, type EndpointCall } from "./endpoints";

/** Largest body the playground sends, in UTF-8 bytes (the bridge's own cap for proxy calls is larger). */
export const MAX_PLAYGROUND_BODY = 64 * 1024;

export type PlaygroundTable = "proxy" | "runtime";

export interface PlaygroundAction {
  table: PlaygroundTable;
  action: ProxyAction | RuntimeAction;
  method: EndpointCall["method"];
  /** Path with an empty body; actions that read a body show their default query here. */
  path: string;
  /** True when the shell asks in a native dialog before the call goes out. */
  sensitive: boolean;
}

/** Example bodies for actions whose route reads a body; all other actions start with `{}`. */
const SAMPLES: Partial<Record<string, Record<string, unknown>>> = {
  "proxy.memoriesList": { session_id: "default-session", limit: 20 },
  "proxy.metricsTokens": { session_id: "default-session" },
  "proxy.sessionRootGet": { session_id: "default-session" },
  "proxy.sessionRootSet": { session_id: "default-session", root: "/path/to/a/folder" },
  "proxy.toolsExecute": { tool_name: "virtual:capability.find", args: { description: "read a file" } },
  "proxy.workflowsExecute": { session_id: "default-session", steps: [{ tool_name: "virtual:capability.find", args: { description: "list files" } }] },
  "runtime.quorumsDelete": { quorum_id: "custom-quorum-1" },
  "runtime.sweepPeersRemove": { peer_id: "peer-1" },
  "runtime.safeguardsEvaluate": { safeguard_id: "pentesting_offensive_security", action_summary: "Verify local test harness on 127.0.0.1:8080", target_scope: "127.0.0.1/8", confirmed: false },
  "runtime.autoConfigure": { model_mode: "native_nexus", quality_tier: "high", model_size_b: 8 },
  "runtime.autoPlan": { quality: 0.6, speed: 0.7, memory: 0.5 },
};

/**
 * Every allow-listed action with its method and path.
 * @returns rows for both tables, proxy first, in allow-list order.
 * Security: a builder that throws on an empty body is listed with its path left as "(needs a body)" instead of
 * guessing one, so the list never shows a route the shell would not use.
 */
export function playgroundActions(): PlaygroundAction[] {
  const rows: PlaygroundAction[] = [];
  const add = (table: PlaygroundTable, action: ProxyAction | RuntimeAction, sensitive: boolean) => {
    let method: EndpointCall["method"] = "GET";
    let path = "(needs a body)";
    try {
      const call = table === "proxy" ? resolveEndpoint(PROXY_ENDPOINTS, action, null) : resolveEndpoint(RUNTIME_ENDPOINTS, action, null);
      method = call.method;
      path = call.path;
    } catch {
      // Keep the placeholder: the builder needs a body to choose its path.
    }
    rows.push({ table, action, method, path, sensitive });
  };
  for (const a of PROXY_ACTIONS) add("proxy", a, SENSITIVE_PROXY_ACTIONS.includes(a));
  for (const a of RUNTIME_ACTIONS) add("runtime", a, SENSITIVE_RUNTIME_ACTIONS.includes(a));
  return rows;
}

/** The example body text for an action, pretty-printed. */
export function sampleBody(table: PlaygroundTable, action: string): string {
  return JSON.stringify(SAMPLES[`${table}.${action}`] ?? {}, null, 2);
}

/**
 * Parses the body the person typed.
 * @param text the editor text; empty or whitespace means no body.
 * @returns `{ ok: true, body }` with an object or null, or `{ ok: false, error }` with a fixed message.
 * Security: size cap before parsing (CWE-400); only a plain object is accepted (CWE-20).
 */
export function parseBody(text: string): { ok: true; body: Record<string, unknown> | null } | { ok: false; error: string } {
  if (new TextEncoder().encode(text).length > MAX_PLAYGROUND_BODY) return { ok: false, error: `The body is larger than ${MAX_PLAYGROUND_BODY / 1024} KiB.` };
  if (text.trim() === "") return { ok: true, body: null };
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { ok: false, error: "The body is not valid JSON." };
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) return { ok: false, error: "The body must be a JSON object, like {}." };
  return { ok: true, body: value as Record<string, unknown> };
}

/** Quotes text for a POSIX shell: wraps it in single quotes and closes, escapes and reopens around each quote. */
export function shellQuote(text: string): string {
  // SECURITY: inside single quotes a POSIX shell expands nothing, so $(...), backticks and ; stay text (CWE-78).
  return `'${text.replace(/'/g, "'\\''")}'`;
}

/**
 * A curl command for the request the shell would send.
 * @param table which service. @param action an allow-listed action. @param body the parsed body or null.
 * @param port the service port from the app's settings (1 to 65535; anything else falls back to the default).
 * @returns the command, or an error text when the builder refuses the body.
 * Security: loopback host only (NIST SC-7); the path comes from the shell's own builder, so query values are
 * already percent-encoded (CWE-74); the body is shell-quoted (CWE-78).
 */
export function curlCommand(table: PlaygroundTable, action: string, body: Record<string, unknown> | null, port: number): { ok: true; command: string } | { ok: false; error: string } {
  const safePort = Number.isInteger(port) && port >= 1 && port <= 65535 ? port : table === "proxy" ? 11435 : 11436;
  let call: EndpointCall;
  try {
    call = table === "proxy" ? resolveEndpoint(PROXY_ENDPOINTS, action, body) : resolveEndpoint(RUNTIME_ENDPOINTS, action, body);
  } catch (e) {
    return { ok: false, error: (e as Error).message };
  }
  const url = `http://127.0.0.1:${safePort}${call.path}`;
  if (call.method === "GET") return { ok: true, command: `curl -s ${shellQuote(url)}` };
  const parts = [`curl -s -X ${call.method} ${shellQuote(url)}`];
  if (call.body !== undefined) parts.push(`-H 'Content-Type: application/json'`, `-d ${shellQuote(JSON.stringify(call.body))}`);
  return { ok: true, command: parts.join(" \\\n  ") };
}
