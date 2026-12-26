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
 *  - NTI-86 "Ask me first": the gateway gets the hold list and its own approver token (a second CSPRNG secret, never
 *    the proxy's gateway token, NIST AC-5); the proxy gets a destructive-level grant only for tools in that list, so
 *    a destructive call runs only after the person's yes in the native dialog (NIST AC-3, CWE-269).
 * Dependencies: none.
 */

import type { DesktopConfig, ServiceId } from "../bridge/types";
import { RESERVED_FLAGS, SECRET_REF } from "./config";
import { extraEnvironment, lockEnvironment } from "./extras";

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
  /**
   * True when the data folder was chosen with `--nexus-data-dir` (a portable copy or a test copy). The runtime of
   * such a copy keeps the community hub's publisher keys and its peer swarm (settings, node identity, hub settings,
   * shared packages) in the data folder, not in `~/.nexus/share-keys` and the usual swarm folder.
   */
  separateDataDir?: boolean;
}

export interface LaunchSecrets {
  /** Fresh 32-byte gateway token, hex or base64url; created by the shell from a CSPRNG for each start. */
  gatewayToken?: string;
  /** Resolves a keychain entry; returns null when missing. Only the shell can provide this. */
  resolveSecret?: (name: string) => string | null;
  /**
   * NTI-86: fresh 32-byte approver token for the gateway's owner approvals, new for each app session and different
   * from the gateway token. Only the shell holds it; the window never sees it.
   */
  approverToken?: string;
}

export type LaunchResult = { ok: true; plan: LaunchPlan } | { ok: false; error: string };

const MASK = "••••";

/** Folder of the community hub's publisher keys inside a separate data folder (`LaunchPaths.separateDataDir`). */
export const SHARE_KEYS_DIR = "share-keys";

/** Folder of the peer swarm inside a separate data folder: `swarm.json`, and beside it the runtime's `swarm` folder. */
export const PEER_SWARM_DIR = "peer-swarm";

function join(paths: LaunchPaths, ...parts: string[]): string {
  const sep = paths.sep ?? "/";
  return [paths.dataDir.replace(/[\\/]+$/, ""), ...parts].join(sep);
}

/**
 * Options an earlier Settings page wrote into the runtime's extra arguments although no `nexus-runtime` ever had them
 * (PR #568, 2026-12-24). The runtime stops at the start with "unexpected argument" when it sees one.
 */
export const NEVER_RUNTIME_OPTIONS: readonly string[] = ["--gpu-share-pct", "--max-concurrent-models"];

/**
 * The runtime's extra arguments without {@link NEVER_RUNTIME_OPTIONS} and their values, so a settings file that holds
 * one starts again. Every other argument keeps its place.
 * SECURITY: only removes text; nothing is added or rewritten (CWE-88). Mirrors `runtime_args` in claude-rust launch.rs.
 */
export function runtimeArgs(args: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? "";
    const name = a.split("=")[0] ?? a;
    if (!NEVER_RUNTIME_OPTIONS.includes(name)) out.push(a);
    // The value is the next item, unless that is another option.
    else if (name === a && args[i + 1] !== undefined && !args[i + 1]!.startsWith("--")) i += 1;
  }
  return out;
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

/** Exact names without separators, so one name can never become two grants (CWE-74). */
const plainName = (t: string) => t !== "" && !t.includes(",") && !/\s/u.test(t);

/** NTI-86: allowed tools set to "Ask me first": the gateway holds every call of them for the person's approval. */
export function approvalNames(mcp: DesktopConfig["mcp"]): string[] {
  return (mcp.approvalTools ?? []).filter((t) => mcp.allowedTools.includes(t) && plainName(t));
}

/** Allowed tools saved with the "write" risk level: the proxy may run them. */
export function writeGrants(mcp: DesktopConfig["mcp"]): string[] {
  return mcp.allowedTools.filter((t) => mcp.toolPolicies[t] === "write" && plainName(t));
}

/** NTI-86: destructive tools the proxy may forward: only those held for the person's approval at the gateway. */
export function destructiveGrants(mcp: DesktopConfig["mcp"]): string[] {
  return approvalNames(mcp).filter((t) => mcp.toolPolicies[t] === "destructive");
}

/** NTI-86: the gateway's owner-approval settings; empty when no tool is set to "Ask me first". */
function approvalEnv(config: DesktopConfig, secrets: LaunchSecrets, preview: boolean): LaunchEnv[] | string {
  const names = approvalNames(config.mcp);
  if (names.length === 0) return [];
  let token = `${MASK} (new random token each start)`;
  if (!preview) {
    token = secrets.approverToken ?? "";
    // SECURITY: separation of duties (NIST AC-5): the gateway refuses a short approver token or one equal to the
    // gateway token; checked here so the error is clear.
    if (new TextEncoder().encode(token).length < 32 || token === secrets.gatewayToken) {
      return "The approver token must be at least 32 bytes and differ from the gateway token.";
    }
  }
  return [
    { name: "NEXUS_MCP_APPROVAL_TOOLS", value: names.join(","), secret: false },
    { name: "NEXUS_MCP_APPROVER_TOKEN", value: token, secret: true },
  ];
}

function tokenEnv(name: string, secrets: LaunchSecrets, preview: boolean): LaunchEnv | string {
  if (preview) return { name, value: `${MASK} (new random token each start)`, secret: true };
  const token = secrets.gatewayToken ?? "";
  // SECURITY: the gateway and proxy both refuse tokens under 32 bytes; check here so the error is clear.
  if (new TextEncoder().encode(token).length < 32) return "The gateway token must be at least 32 bytes.";
  return { name, value: token, secret: true };
}

/** The lock against other accounts (UIX-21), and the variables of the optional features that are on (UIX-11). SECURITY: tokens come from the key store and are masked in a preview. */
function extraEnv(config: DesktopConfig, service: string, secrets: LaunchSecrets, preview: boolean): LaunchEnv[] {
  return [...lockEnvironment(config.extras), ...extraEnvironment(config.extras, service, (name) => (preview ? `${MASK} (keychain: ${name})` : (secrets.resolveSecret?.(name) ?? null)))];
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
      // SECURITY: the proxy runs a write-level tool only for names listed here (allowed and saved as "write"); a
      // destructive one only when it is set to "Ask me first", so the gateway holds each call for the person's
      // yes in the native dialog (NTI-86, NIST AC-3, CWE-269).
      const writable = writeGrants(config.mcp);
      if (writable.length > 0) env.push({ name: "NEXUS_ALLOW_WRITE_TOOLS", value: writable.join(","), secret: false });
      const held = destructiveGrants(config.mcp);
      if (held.length > 0) env.push({ name: "NEXUS_ALLOW_DESTRUCTIVE_TOOLS", value: held.join(","), secret: false });
    }
    const extras = extraEnv(config, service, secrets, preview);
    // SECURITY: written to a file only with a seal key; without one its rows could not be proven after a restart.
    if (extras.some((e) => e.name === "NEXUS_SQLITE_NX_SEAL_KEY")) env.push({ name: "NEXUS_SQLITE_NX_PATH", value: join(paths, "services", "sqlite_nx.db"), secret: false });
    env.push(...extras);
    return { ok: true, plan: { service, program: svc.binary, args, env, cwd: paths.dataDir, port, healthUrl } };
  }

  if (service === "runtime") {
    const modelsDir = config.modelRoots[0] ?? join(paths, "models");
    const args = ["serve", "--models-dir", modelsDir, "--host", "127.0.0.1", "--port", String(port), ...runtimeArgs(svc.args)];
    // PC finding 2026-12-13: the runtime lists the model library from the folder chosen in Settings (validated
    // absolute path, CWE-22); set only when chosen.
    const env: LaunchEnv[] = config.modelLibraryDir ? [{ name: "NEXUS_LIBRARY_DIR", value: config.modelLibraryDir, secret: false }] : [];
    // PC finding 2026-12-22 (PRC-27): ask the runtime to load a model's signed speed profile from the file next to
    // the model. SECURITY: a fixed value; the runtime verifies the signature against this installation's own key
    // and leaves the gate off until the person sets it (CWE-345, CWE-347). Same as claude-rust/core/src/launch.rs.
    env.push({ name: "NEXUS_NNS_NXN", value: "auto", secret: false });
    // PC finding 2026-12-22 (CSH-PC-3b): a copy started with `--nexus-data-dir` keeps its own publisher keys; the
    // usual data folder sets nothing, so the keys in `~/.nexus/share-keys` are still used. SECURITY: built from the
    // data folder, never from window input (CWE-73); a path, not a credential. Same as claude-rust/core/src/launch.rs.
    if (paths.separateDataDir) {
      env.push({ name: "NEXUS_SHARE_KEY_DIR", value: join(paths, SHARE_KEYS_DIR), secret: false });
      // PEER-SWARM-PLAN SWM-20: such a copy also gets its own peer swarm folder, which starts like a fresh install
      // (off until someone accepts it there). The usual folder is not moved, copied or deleted.
      env.push({ name: "NEXUS_SWARM_SETTINGS", value: join(paths, PEER_SWARM_DIR, "swarm.json"), secret: false });
    }
    env.push(...extraEnv(config, service, secrets, preview));
    return { ok: true, plan: { service, program: svc.binary, args, env, cwd: paths.dataDir, port, healthUrl } };
  }

  // Gateway: it needs at least one server and one allowed tool, or it refuses to start.
  if (config.mcp.servers.length === 0 || config.mcp.allowedTools.length === 0) {
    return { ok: false, error: "Add at least one MCP server and tool (Tools › Toolkits) before starting the gateway." };
  }
  const token = tokenEnv("NEXUS_MCP_GATEWAY_TOKEN", secrets, preview);
  if (typeof token === "string") return { ok: false, error: token };
  const gw = gatewayEnv(config, secrets, preview);
  if (gw.error) return { ok: false, error: gw.error };
  const approvals = approvalEnv(config, secrets, preview);
  if (typeof approvals === "string") return { ok: false, error: approvals };
  const env: LaunchEnv[] = [
    { name: "NEXUS_MCP_GATEWAY_HOST", value: "127.0.0.1", secret: false },
    { name: "NEXUS_MCP_GATEWAY_PORT", value: String(port), secret: false },
    token,
    { name: "NEXUS_DB_PATH", value: join(paths, "services", "gateway_state.db"), secret: false },
    ...gw.env,
    ...approvals,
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
