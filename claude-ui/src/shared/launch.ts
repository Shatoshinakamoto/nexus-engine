/**
 * File: claude-ui/src/shared/launch.ts
 * Purpose: Builds the exact program, arguments and environment each supervised service is started with, from the
 *          validated desktop config. claude-electron's supervisor uses it to spawn services; the Settings view
 *          uses the same function for the "what the next start will use" preview (plan idea 36), with secrets
 *          masked. claude-rust mirrors it in `core/src/launch.rs` with a parity test.
 * Inputs: a DesktopConfig that already passed validateConfig, the app's data folder, and (for real launches)
 *         a fresh gateway token and a keychain lookup callback.
 * Outputs: a LaunchPlan or a plain-English error.
 * Security:
 *  - Services always bind 127.0.0.1; flags that would change the bind address, port, database or models folder are
 *    reserved and refused in user-supplied args, so a settings change cannot expose a service on the network
 *    (NIST SC-7, CWE-15).
 *  - Arguments are an array for spawn without a shell (CWE-78); nothing here is joined into a command line.
 *  - The gateway token and `${secret:NAME}` values are only filled in by the shell at spawn time; previews show
 *    "••••" plus the keychain name (CWE-532, CWE-798).
 * Dependencies: none.
 */

import type { DesktopConfig, ServiceId } from "../bridge/types";
import { RESERVED_FLAGS, SECRET_REF } from "./config";

export { RESERVED_FLAGS };

export interface LaunchEnv {
  name: string;
  value: string;
  /** True when the value is a credential: never logged, previewed as a mask. */
  secret: boolean;
}

export interface LaunchPlan {
  service: Exclude<ServiceId, "ollama">;
  program: string;
  args: string[];
  env: LaunchEnv[];
  /** Working directory: the app data folder, so relative paths never land somewhere unexpected. */
  cwd: string;
  port: number;
  healthUrl: string;
}

export interface LaunchPaths {
  /** The app data root (plan section 4.2), already created with owner-only permissions. */
  dataDir: string;
  /** Path separator of the host OS ("/" or "\\"). */
  sep?: "/" | "\\";
  /** Bundled gateway script (Electron: run with utilityProcess; Tauri: run with Node). */
  gatewayScript?: string;
  /** Absolute path of a Node.js 22.13+ binary for the gateway; overrides `services.gateway.binary` when set. */
  nodePath?: string;
}

export interface LaunchSecrets {
  /** Fresh 32-byte gateway token, hex or base64url; created by the shell from a CSPRNG for each start. */
  gatewayToken?: string;
  /** Resolves a keychain entry; returns null when missing. Only the shell can provide this. */
  resolveSecret?: (name: string) => string | null;
}

export type LaunchResult = { ok: true; plan: LaunchPlan } | { ok: false; error: string };

const MASK = "••••";

function join(paths: LaunchPaths, ...parts: string[]): string {
  const sep = paths.sep ?? "/";
  return [paths.dataDir.replace(/[\\/]+$/, ""), ...parts].join(sep);
}

/** Returns the first reserved flag found in `args` (also catches `--flag=value`), or null. */
export function reservedFlagIn(service: keyof typeof RESERVED_FLAGS, args: readonly string[]): string | null {
  for (const a of args) {
    const flag = a.split("=", 1)[0];
    if (RESERVED_FLAGS[service].includes(flag)) return flag;
  }
  return null;
}

/** Gateway environment shared by the gateway itself and, partly, the proxy. */
function gatewayEnv(config: DesktopConfig, secrets: LaunchSecrets, preview: boolean): { env: LaunchEnv[]; error?: string } {
  const env: LaunchEnv[] = [];
  const servers = [];
  for (const s of config.mcp.servers) {
    if (s.type === "sse") {
      servers.push({ name: s.name, options: { type: "sse", url: s.url } });
      continue;
    }
    const resolved: Record<string, string> = {};
    for (const [k, v] of Object.entries(s.env)) {
      const ref = SECRET_REF.exec(v);
      if (!ref) {
        resolved[k] = v;
        continue;
      }
      if (preview) {
        resolved[k] = `${MASK} (keychain: ${ref[1]})`;
        continue;
      }
      const value = secrets.resolveSecret?.(ref[1]) ?? null;
      // SECURITY: a missing credential stops the launch instead of starting a server with an empty secret.
      if (value === null) return { env, error: `The key ${ref[1]} used by ${s.name} is not in the keychain. Add it in Settings › Keys.` };
      resolved[k] = value;
    }
    servers.push({ name: s.name, options: { type: "stdio", command: s.command, args: s.args, env: resolved } });
  }
  const hasSecretEnv = config.mcp.servers.some((s) => s.type === "stdio" && Object.values(s.env).some((v) => SECRET_REF.test(v)));
  env.push({ name: "NEXUS_MCP_SERVERS", value: JSON.stringify(servers), secret: hasSecretEnv && !preview });
  env.push({ name: "NEXUS_MCP_ALLOWED_TOOLS", value: config.mcp.allowedTools.join(","), secret: false });
  env.push({ name: "NEXUS_MCP_TOOL_POLICIES", value: JSON.stringify(config.mcp.toolPolicies), secret: false });
  return { env };
}

function tokenEnv(name: string, secrets: LaunchSecrets, preview: boolean): LaunchEnv | string {
  if (preview) return { name, value: `${MASK} (new random token each start)`, secret: true };
  const token = secrets.gatewayToken ?? "";
  // SECURITY: the gateway and proxy both refuse tokens under 32 bytes; check here so the error is clear.
  if (new TextEncoder().encode(token).length < 32) return "The gateway token must be at least 32 bytes.";
  return { name, value: token, secret: true };
}

/**
 * Builds the launch plan for one service.
 * @param config validated desktop config.
 * @param service which service to start.
 * @param paths the app data folder and bundled helper locations.
 * @param secrets real values for a launch; leave empty for a preview (secrets are then masked).
 * @param preview when true, never needs secrets and masks them.
 */
export function buildLaunchPlan(
  config: DesktopConfig,
  service: Exclude<ServiceId, "ollama">,
  paths: LaunchPaths,
  secrets: LaunchSecrets = {},
  preview = false,
): LaunchResult {
  const svc = config.services[service];
  const reserved = reservedFlagIn(service, svc.args);
  if (reserved) return { ok: false, error: `${reserved} is set by NEXUS Desktop itself and cannot be added as an argument.` };
  const port = svc.port;
  const healthUrl = `http://127.0.0.1:${port}/health`;

  if (service === "proxy") {
    // The engine state file is the app's own unless the person chose to keep NEXUS Studio's (plan section 5.6); the
    // shell checks a chosen file before every start (it must be a SQLite database of the person's).
    const dbPath = config.engineStatePath ?? join(paths, "services", "nexus_state.db");
    const args = ["--host", "127.0.0.1", "--port", String(port), "--db-path", dbPath, "--ollama-url", `http://127.0.0.1:${config.services.ollama.port}`];
    // Two upstreams (owner request 2026-11-30): with the native runtime enabled, chat for its models goes there.
    // SECURITY: a loopback URL built from the app's own validated port; the flag is reserved (SC-7).
    if (config.services.runtime.enabled) args.push("--runtime-url", `http://127.0.0.1:${config.services.runtime.port}`);
    if (config.mockUpstream) args.push("--mock-ollama");
    args.push(...svc.args);
    const env: LaunchEnv[] = [];
    if (config.services.gateway.enabled) {
      const token = tokenEnv("NEXUS_MCP_GATEWAY_TOKEN", secrets, preview);
      if (typeof token === "string") return { ok: false, error: token };
      env.push({ name: "NEXUS_MCP_GATEWAY_URL", value: `http://127.0.0.1:${config.services.gateway.port}`, secret: false }, token);
      env.push({ name: "NEXUS_MCP_TOOL_POLICIES", value: JSON.stringify(config.mcp.toolPolicies), secret: false });
    }
    return { ok: true, plan: { service, program: svc.binary, args, env, cwd: paths.dataDir, port, healthUrl } };
  }

  if (service === "runtime") {
    const modelsDir = config.modelRoots[0] ?? join(paths, "models");
    const args = ["serve", "--models-dir", modelsDir, "--host", "127.0.0.1", "--port", String(port), ...svc.args];
    return { ok: true, plan: { service, program: svc.binary, args, env: [], cwd: paths.dataDir, port, healthUrl } };
  }

  // Gateway: it needs at least one server and one allowed tool, or it refuses to start.
  if (config.mcp.servers.length === 0 || config.mcp.allowedTools.length === 0) {
    return { ok: false, error: "Add at least one MCP server and tool (Tools › Toolkits) before starting the gateway." };
  }
  const token = tokenEnv("NEXUS_MCP_GATEWAY_TOKEN", secrets, preview);
  if (typeof token === "string") return { ok: false, error: token };
  const gw = gatewayEnv(config, secrets, preview);
  if (gw.error) return { ok: false, error: gw.error };
  const env: LaunchEnv[] = [
    { name: "NEXUS_MCP_GATEWAY_HOST", value: "127.0.0.1", secret: false },
    { name: "NEXUS_MCP_GATEWAY_PORT", value: String(port), secret: false },
    token,
    { name: "NEXUS_DB_PATH", value: join(paths, "services", "gateway_state.db"), secret: false },
    ...gw.env,
  ];
  // The gateway is a Node.js program. `args[0]` is always its script: claude-electron forks it with
  // utilityProcess (Electron's own Node, `program` unused); claude-rust runs `program` (a Node.js 22.13+ binary,
  // `services.gateway.binary`, default "node", or an explicit `nodePath`) with these args.
  const script = paths.gatewayScript ?? join(paths, "gateway", "gateway.js");
  const program = paths.nodePath ?? svc.binary;
  const args = [script, ...svc.args];
  return { ok: true, plan: { service, program, args, env, cwd: paths.dataDir, port, healthUrl } };
}

/** The preview shown in Settings: same plan, secrets masked, nothing resolved. */
export function launchPreview(config: DesktopConfig, service: Exclude<ServiceId, "ollama">, paths: LaunchPaths): LaunchResult {
  return buildLaunchPlan(config, service, paths, {}, true);
}
