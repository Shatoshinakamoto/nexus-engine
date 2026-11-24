/**
 * File: claude-electron/src/main/bridge.ts
 * Purpose: The privileged side of every bridge method (claude-ui/src/bridge/types.ts `Bridge`). Each handler takes
 *          the renderer's payload (already a plain JSON value, see ./ipc.ts), validates it again, asks the person
 *          when the action is sensitive, does the work with the modules in this folder and returns the value the
 *          contract promises. Plan sections 4.3 and 4.6.
 * Inputs: untrusted payloads from the app window; the saved config; replies from the local services.
 * Outputs: plain JSON-compatible values for the renderer; audit entries; side effects through the injected deps.
 * Security:
 *  - Deny by default: proxy and runtime actions must be in PROXY_ACTIONS / RUNTIME_ACTIONS and are turned into
 *    HTTP calls only by the shared endpoint table, so the renderer never picks a host, port, method or raw path
 *    (CWE-749, CWE-918, CWE-22, OWASP API5:2023 broken function level authorization).
 *  - Sensitive actions (SENSITIVE_PROXY_ACTIONS, SENSITIVE_RUNTIME_ACTIONS, models.pull, config changes that alter
 *    what runs, config.reset, config.importJson, secrets.remove) run only after a native confirmation bound to the
 *    SHA-256 digest of the exact request; declines and failures after an approval are audited too (CWE-862,
 *    NIST AC-3, AU-2, AU-3, AU-12).
 *  - Request bodies are re-checked for size and depth (256 KiB, depth 32) and replies are capped and time-limited
 *    in ./http (CWE-400). Error text from services is cleaned and redacted (CWE-209, CWE-532).
 *  - Secrets are write-only: no handler returns a stored value (CWE-200, CWE-522). The vault refuses chat history
 *    writes while "Keep chat history" is off, so the privacy switch holds even if the renderer ignores it.
 *  - External links: https on the allow-listed hosts only, 5 per minute, logged without query strings (CWE-601,
 *    CWE-532).
 *  - First-run wizard (plan section 5.5): a program is run with `--version` only when its path passes the shared
 *    checks, is a regular executable file, and the person allowed that exact path in a native dialog (the copy
 *    bundled with the app excepted); failures after the check are audited. An engine state file is checked on disk
 *    before the settings dialog, so nobody is asked about a file the proxy would refuse (CWE-73, CWE-427, CWE-862).
 * Dependencies: claude-ui shared modules (endpoints, config, config-diff, links, stream, audit, setup); ./approvals,
 *               ./describe, ./http, ./models, ./catalog-search, ./setup and the stores, all injected so tests can
 *               run without Electron.
 */

import type { BridgeMethod } from "../../../claude-ui/src/bridge/methods.ts";
import type { AppInfo, AuditEntry, CallResult, DesktopConfig, LogEntry, PendingApproval, ProxyAction, RuntimeAction, SecretMeta, ServiceId, ServiceStatus } from "../../../claude-ui/src/bridge/types.ts";
import { PROXY_ACTIONS, RUNTIME_ACTIONS, SENSITIVE_PROXY_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../../../claude-ui/src/bridge/types.ts";
import { requestDigest, type NewAuditEntry } from "../../../claude-ui/src/shared/audit.ts";
import { defaultConfig, MAX_CONFIG_BYTES, parseConfigJson, validateConfig } from "../../../claude-ui/src/shared/config.ts";
import { configChanges } from "../../../claude-ui/src/shared/config-diff.ts";
import { PROXY_ENDPOINTS, resolveEndpoint, RUNTIME_ENDPOINTS, type EndpointCall } from "../../../claude-ui/src/shared/endpoints.ts";
import { isAllowedExternal } from "../../../claude-ui/src/shared/links.ts";
import { redact } from "../../../claude-ui/src/shared/redact.ts";
import { checkProgramPath, joinPath, parseVersionOutput, programFileName, type SetupService } from "../../../claude-ui/src/shared/setup.ts";
import { filterNexusHeaders } from "../../../claude-ui/src/shared/stream.ts";
import type { ApprovalRequest, Decision } from "./approvals.ts";
import { nodeSha256Hex } from "./audit-log.ts";
import { searchCatalog, type Fetcher } from "./catalog-search.ts";
import { describeCheckProgram, describeConfigSave, describeImport, describeProxy, describePull, describeReset, describeRuntime, describeSecretRemove } from "./describe.ts";
import { BridgeError, cleanText, fail, INTERNAL_MESSAGE, toBridgeError } from "./errors.ts";
import { encodeBody, replyData, replyError, request as httpRequest, type HttpReply, type HttpRequest } from "./http.ts";
import { CALL_TIMEOUT_MS, LONG_CALL_TIMEOUT_MS, MAX_AUDIT_LIST, MAX_BODY_BYTES, MAX_LOG_LINES, OPEN_EXTERNAL_PER_MINUTE, SECRET_NAME } from "./limits.ts";
import { Pulls, scanModels } from "./models.ts";
import type { SetupHost } from "./setup.ts";

const NO_DIGEST = "0".repeat(64);
/** Proxy/runtime actions that may run longer than the normal 30 s (tool and workflow runs, model file checks). */
const LONG_ACTIONS = new Set(["proxy.toolsExecute", "proxy.workflowsExecute", "runtime.formatVerify"]);
const UP_STATES = new Set(["running", "unhealthy", "external"]);

/** What the handlers need from the rest of the shell; everything is injected so tests can use fakes. */
export interface BridgeDeps {
  info: () => AppInfo;
  config: {
    get(): DesktopConfig;
    save(next: unknown): Promise<DesktopConfig>;
    exportJson(): string;
  };
  supervisor: {
    list(): ServiceStatus[];
    logs(id: unknown, limit: number): LogEntry[];
    start(id: unknown): Promise<ServiceStatus>;
    stop(id: unknown): Promise<ServiceStatus>;
    restart(id: unknown): Promise<ServiceStatus>;
    keep(id: unknown): Promise<ServiceStatus>;
  };
  audit: {
    append(fields: NewAuditEntry): Promise<unknown>;
    list(limit: number): Promise<AuditEntry[]>;
    verify(): Promise<{ ok: boolean; entries: number; brokenAt: number | null }>;
  };
  approvals: {
    request(req: ApprovalRequest): Promise<{ decision: Decision; digest: string }>;
    pending(): PendingApproval[];
    decline(id: string): boolean;
  };
  secrets: {
    list(): Promise<SecretMeta[]>;
    set(name: unknown, value: unknown): Promise<void>;
    remove(name: unknown): Promise<boolean>;
    has(name: string): Promise<boolean>;
  };
  vault: { read(name: unknown): Promise<unknown>; write(name: unknown, value: unknown): Promise<void> };
  chat: {
    start(input: unknown): { ok: true; streamId: string } | { ok: false; error: string };
    cancel(streamId: unknown): void;
  };
  pulls: { start(model: string): Promise<string> };
  catalogFetcher: Fetcher;
  /** Opens an already-checked https URL in the system browser (Electron shell.openExternal). */
  openExternal: (url: string) => Promise<void>;
  /** Writes the redacted support bundle and returns its path. */
  writeDiagnostics: () => Promise<string>;
  /** The first-run wizard's disk and network helpers (./setup createSetupHost). */
  setup: SetupHost;
  /** HTTP client for the local services (./http request); replaced by a fake in tests. */
  http?: (req: HttpRequest) => Promise<HttpReply>;
  /** Folder home for `~/` in model roots (tests). */
  home?: string;
  now?: () => number;
  /** Writes an unexpected error to the app's own log (already redacted there). */
  logError?: (where: string, error: unknown) => void;
}

export type Handler = (payload: unknown) => Promise<unknown>;

/** The payload as an object; anything else becomes an empty object (fields are then reported as missing). */
function obj(payload: unknown): Record<string, unknown> {
  return payload !== null && typeof payload === "object" && !Array.isArray(payload) ? (payload as Record<string, unknown>) : {};
}

/** A bounded integer option (log and audit limits). */
function intOption(value: unknown, fallback: number, max: number): number {
  if (value === undefined || value === null) return fallback;
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1) fail("E_BAD_REQUEST", "The limit must be a whole number of at least 1.");
  if (value > max) fail("E_TOO_LARGE", `The limit can be at most ${max.toLocaleString("en")}.`);
  return value;
}

/** Envelope for the "ok/error" style results of the contract. */
function failure(error: unknown): { ok: false; error: string; code: BridgeError["code"] } {
  const e = toBridgeError(error);
  return { ok: false, error: e.message, code: e.code };
}

function declined(decision: Decision, what = "Nothing was changed."): { ok: false; error: string; code: "E_DECLINED"; declined: true } {
  return { ok: false, error: decision === "expired" ? `No answer within 120 seconds. ${what}` : `Cancelled. ${what}`, code: "E_DECLINED", declined: true };
}

/** Text for an audit target from an untrusted URL: scheme, host and path only (no query, fragment or user info). */
function linkTarget(raw: unknown): string {
  if (typeof raw !== "string") return "(not a link)";
  try {
    const u = new URL(raw);
    return `${u.protocol}//${u.hostname}${u.pathname}`.slice(0, 200);
  } catch {
    return "(not a valid link)";
  }
}

/**
 * Builds every bridge handler.
 * @returns a map from each BRIDGE_METHODS name to its handler (the IPC layer refuses every other name).
 */
export function createHandlers(deps: BridgeDeps): Record<BridgeMethod, Handler> {
  const http = deps.http ?? httpRequest;
  const now = deps.now ?? Date.now;
  const opened: number[] = [];
  // Config changes run one at a time, so an approval always applies to the settings it was shown for.
  let configQueue: Promise<unknown> = Promise.resolve();
  const serialConfig = <T>(task: () => Promise<T>): Promise<T> => {
    const run = configQueue.then(task, task);
    configQueue = run.catch(() => undefined);
    return run;
  };

  const audit = async (fields: NewAuditEntry) => {
    try {
      await deps.audit.append(fields);
    } catch (error) {
      // An audit write that fails is reported in the app log; the action itself already happened or was refused.
      deps.logError?.("audit", error);
    }
  };

  const status = (id: ServiceId) => deps.supervisor.list().find((s) => s.id === id)!;

  /** One proxy or runtime call: allow-list, size checks, approval when sensitive, bounded HTTP, error mapping. */
  async function upstream(kind: "proxy" | "runtime", payload: unknown): Promise<CallResult> {
    const p = obj(payload);
    const action = p.action;
    const allowed: readonly string[] = kind === "proxy" ? PROXY_ACTIONS : RUNTIME_ACTIONS;
    if (typeof action !== "string" || !allowed.includes(action)) {
      deps.logError?.(`${kind}.call`, new Error(`Refused action ${cleanText(String(action), 64)}`));
      return { ok: false, error: `That ${kind} action is not allowed.`, code: "E_NOT_ALLOWED" };
    }
    let call: EndpointCall;
    try {
      call = kind === "proxy" ? resolveEndpoint(PROXY_ENDPOINTS, action, p.body ?? null) : resolveEndpoint(RUNTIME_ENDPOINTS, action, p.body ?? null);
      // SECURITY: the body that will be sent is checked for size and depth before anything else (CWE-400).
      if (call.body !== undefined) encodeBody(call.body, MAX_BODY_BYTES);
    } catch (error) {
      return error instanceof BridgeError ? failure(error) : { ok: false, error: cleanText((error as Error).message) || "The request is malformed.", code: "E_BAD_REQUEST" };
    }
    const svc = status(kind);
    const sensitive = kind === "proxy" ? SENSITIVE_PROXY_ACTIONS.includes(action as ProxyAction) : SENSITIVE_RUNTIME_ACTIONS.includes(action as RuntimeAction);
    let digest = NO_DIGEST;
    if (sensitive) {
      // No dialog for a service that is not running: the person could not get a result anyway.
      if (!UP_STATES.has(svc.state)) return { ok: false, error: `${svc.label} is not running. Start it on Home first.`, code: "E_UNAVAILABLE" };
      const req = kind === "proxy" ? describeProxy(action as ProxyAction, call, deps.config.get()) : describeRuntime(action as RuntimeAction, call);
      const answer = await deps.approvals.request(req);
      digest = answer.digest;
      if (answer.decision !== "allowed") return declined(answer.decision, "Nothing was done.");
    }
    const fullAction = `${kind}.${action}`;
    const failed = async (message: string) => {
      if (sensitive) await audit({ action: fullAction, target: action, decision: "failed", detail: `Allowed, but the service did not finish: ${message}`.slice(0, 300), digest });
    };
    try {
      const reply = await http({ port: svc.port, method: call.method, path: call.path, body: call.body, timeoutMs: LONG_ACTIONS.has(fullAction) ? LONG_CALL_TIMEOUT_MS : CALL_TIMEOUT_MS });
      if (reply.status < 200 || reply.status >= 300) {
        const err = replyError(reply);
        await failed(err.message);
        return { ok: false, error: err.message, code: err.code, status: reply.status };
      }
      return { ok: true, data: replyData(reply), headers: filterNexusHeaders(reply.headers) };
    } catch (error) {
      const err = toBridgeError(error);
      if (err.code === "E_INTERNAL") deps.logError?.(fullAction, error);
      await failed(err.message);
      return { ok: false, error: err.message, code: err.code };
    }
  }

  /** Saves a checked config after the right confirmation; shared by set, reset and import. */
  async function saveConfig(next: DesktopConfig, action: "config.set" | "config.importJson" | "config.reset"): Promise<{ ok: true; config: DesktopConfig } | { ok: false; error: string; code: BridgeError["code"]; declined?: true }> {
    return serialConfig(async () => {
      const prev = deps.config.get();
      const changes = configChanges(prev, next);
      const sensitive = changes.some((c) => c.sensitive);
      // Nothing to change: no dialog and no write (an import of the current settings, a reset of defaults).
      if (changes.length === 0) return { ok: true as const, config: prev };
      // SECURITY: a new engine state file is checked on disk before the dialog, so the person is never asked about a
      // file the proxy start would refuse (owner, permissions, SQLite header; CWE-73, CWE-732).
      if (next.engineStatePath !== null && next.engineStatePath !== prev.engineStatePath) {
        const problem = await deps.setup.engineStateProblem(next.engineStatePath);
        if (problem !== null) return { ok: false as const, error: `That engine state file cannot be used. ${problem}`, code: "E_BAD_REQUEST" as const };
      }
      let approval: ApprovalRequest | null = null;
      if (action === "config.reset") approval = describeReset();
      else if (sensitive) approval = describeConfigSave(prev, next, changes, action);
      else if (action === "config.importJson") approval = describeImport(changes, next);
      let digest = NO_DIGEST;
      if (approval) {
        const answer = await deps.approvals.request(approval);
        digest = answer.digest;
        if (answer.decision !== "allowed") return declined(answer.decision, "Your settings were not changed.");
      }
      try {
        const saved = await deps.config.save(next);
        if (!approval) {
          // Non-sensitive saves are recorded too (NIST CM-3 change control), with labels only, never values of keys.
          await audit({ action, target: "settings", decision: "auto", detail: redact(changes.map((c) => c.label).join("; ")).slice(0, 300) || "Saved", digest: await requestDigest(action, next, nodeSha256Hex) });
        }
        return { ok: true as const, config: saved };
      } catch (error) {
        if (approval) await audit({ action, target: "settings", decision: "failed", detail: `Allowed, but saving failed: ${toBridgeError(error).message}`.slice(0, 300), digest });
        return failure(error);
      }
    });
  }

  const handlers: Record<BridgeMethod, Handler> = {
    "app.info": async () => deps.info(),

    "app.openExternal": async (payload) => {
      const url = obj(payload).url;
      if (!isAllowedExternal(url)) {
        await audit({ action: "app.openExternal", target: linkTarget(url), decision: "failed", detail: "Refused: only https links to the allow-listed sites open from the app", digest: NO_DIGEST });
        return { ok: false, error: "That link is not on the list of sites NEXUS Desktop opens." };
      }
      // SECURITY: at most 5 links a minute, so a compromised page cannot flood the browser (CWE-400, CWE-601).
      const t = now();
      while (opened.length && t - opened[0] > 60_000) opened.shift();
      if (opened.length >= OPEN_EXTERNAL_PER_MINUTE) return { ok: false, error: "Too many links were opened in the last minute. Wait a moment, then try again." };
      opened.push(t);
      const href = new URL(url as string).href;
      try {
        await deps.openExternal(href);
      } catch {
        return { ok: false, error: "The system browser could not be opened." };
      }
      await audit({ action: "app.openExternal", target: linkTarget(href), decision: "auto", detail: "Opened in the system browser", digest: await requestDigest("app.openExternal", { url: href }, nodeSha256Hex) });
      return { ok: true };
    },

    "app.diagnostics": async () => {
      try {
        const path = await deps.writeDiagnostics();
        await audit({ action: "app.diagnostics", target: "support bundle", decision: "auto", detail: "Support bundle written (redacted; no prompts, chats or keys)", digest: NO_DIGEST });
        return { ok: true, path };
      } catch (error) {
        deps.logError?.("app.diagnostics", error);
        return { ok: false, error: "The support bundle could not be written. Check that the app data folder is writable." };
      }
    },

    "services.list": async () => deps.supervisor.list(),
    "services.start": async (payload) => deps.supervisor.start(obj(payload).id),
    "services.stop": async (payload) => deps.supervisor.stop(obj(payload).id),
    "services.restart": async (payload) => deps.supervisor.restart(obj(payload).id),
    "services.keep": async (payload) => deps.supervisor.keep(obj(payload).id),
    "services.logs": async (payload) => {
      const p = obj(payload);
      return deps.supervisor.logs(p.id, intOption(p.limit, 500, MAX_LOG_LINES));
    },

    "proxy.call": (payload) => upstream("proxy", payload),
    "runtime.call": (payload) => upstream("runtime", payload),

    "chat.start": async (payload) => deps.chat.start(payload),
    "chat.cancel": async (payload) => {
      deps.chat.cancel(obj(payload).streamId);
      return null;
    },

    "models.scan": async (payload) => scanModels(obj(payload).roots ?? null, deps.config.get().modelRoots, undefined, deps.home),
    "models.pull": async (payload) => {
      let model: string;
      try {
        model = Pulls.check(obj(payload).model);
      } catch (error) {
        return failure(error);
      }
      if (status("ollama").state !== "external") return { ok: false, error: "Ollama is not running. Start Ollama, then try again.", code: "E_UNAVAILABLE" };
      const answer = await deps.approvals.request(describePull(model));
      if (answer.decision !== "allowed") return declined(answer.decision, "Nothing was downloaded.");
      try {
        return { ok: true, pullId: await deps.pulls.start(model) };
      } catch (error) {
        return failure(error);
      }
    },

    "catalog.search": async (payload) => {
      const p = obj(payload);
      return searchCatalog(p.source, p.query, { allowed: () => deps.config.get().privacy.allowCatalogSearch, fetcher: deps.catalogFetcher });
    },

    "config.get": async () => deps.config.get(),
    "config.set": async (payload) => {
      const checked = validateConfig(obj(payload).config);
      if (!checked.ok) return { ok: false, error: checked.error, code: "E_BAD_REQUEST" };
      return saveConfig(checked.config, "config.set");
    },
    "config.reset": async () => saveConfig(defaultConfig(), "config.reset"),
    "config.exportJson": async () => deps.config.exportJson(),
    "config.importJson": async (payload) => {
      const json = obj(payload).json;
      if (typeof json !== "string") return { ok: false, error: "Choose a settings file to import.", code: "E_BAD_REQUEST" };
      if (Buffer.byteLength(json) > MAX_CONFIG_BYTES) return { ok: false, error: "Settings files can be at most 64 KiB.", code: "E_TOO_LARGE" };
      const parsed = parseConfigJson(json);
      if (!parsed.ok) return { ok: false, error: parsed.error, code: "E_BAD_REQUEST" };
      return saveConfig(parsed.config, "config.importJson");
    },

    "secrets.list": async () => deps.secrets.list(),
    "secrets.set": async (payload) => {
      const p = obj(payload);
      try {
        await deps.secrets.set(p.name, p.value);
      } catch (error) {
        return failure(error);
      }
      // SECURITY: the audit entry names the key, never its value (CWE-532).
      await audit({ action: "secrets.set", target: String(p.name), decision: "auto", detail: "Key saved in the keychain (value not recorded)", digest: NO_DIGEST });
      return { ok: true };
    },
    "secrets.remove": async (payload) => {
      const name = obj(payload).name;
      if (typeof name !== "string" || !SECRET_NAME.test(name)) return { ok: false, error: "Unknown key name.", code: "E_BAD_REQUEST" };
      try {
        if (!(await deps.secrets.has(name))) return { ok: false, error: "No key with that name is stored." };
      } catch (error) {
        return failure(error);
      }
      const answer = await deps.approvals.request(describeSecretRemove(name));
      if (answer.decision !== "allowed") return declined(answer.decision, "The key was kept.");
      try {
        await deps.secrets.remove(name);
        return { ok: true };
      } catch (error) {
        return failure(error);
      }
    },

    // The approvals inbox (PR 4c): the window may list and decline waiting confirmations, never allow one.
    "approvals.pending": async () => deps.approvals.pending(),
    "approvals.decline": async (payload) => {
      const id = obj(payload).id;
      // SECURITY: an id is a UUID the shell made; anything else is refused before it is looked up (CWE-20).
      if (typeof id !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id)) fail("E_BAD_REQUEST", "Unknown confirmation.");
      return { ok: deps.approvals.decline(id) };
    },
    "audit.list": async (payload) => deps.audit.list(intOption(obj(payload).limit, 200, MAX_AUDIT_LIST)),
    "audit.verify": async () => {
      const r = await deps.audit.verify();
      return { ok: r.ok, entries: r.entries, brokenAt: r.brokenAt };
    },

    "vault.read": async (payload) => {
      try {
        return { ok: true, value: (await deps.vault.read(obj(payload).name)) ?? null };
      } catch (error) {
        return failure(error);
      }
    },
    "vault.write": async (payload) => {
      const p = obj(payload);
      // SECURITY: "Keep chat history" off means nothing is written, even if the renderer asks (privacy by default).
      if (p.name === "conversations" && deps.config.get().chat.keepHistory === false) return { ok: false, error: "Chat history is turned off in Settings › Chat." };
      try {
        await deps.vault.write(p.name, p.value);
        return { ok: true };
      } catch (error) {
        return failure(error);
      }
    },

    "setup.find": async (payload) => {
      try {
        return await deps.setup.find(obj(payload).checkout);
      } catch (error) {
        deps.logError?.("setup.find", error);
        return failure(error);
      }
    },
    "setup.checkProgram": async (payload) => {
      const p = obj(payload);
      if (p.service !== "proxy" && p.service !== "runtime") return { ok: false, error: "Only nexus-proxy and nexus-runtime can be checked here.", code: "E_BAD_REQUEST" };
      const service: SetupService = p.service;
      const windows = deps.setup.windows;
      // SECURITY: absolute, plain, named exactly like the program, at most 200 characters, no network (UNC) path
      // (CWE-73, CWE-427, CWE-451).
      const checked = checkProgramPath(p.path, service, windows);
      if (!checked.ok) return { ok: false, error: checked.error, code: "E_BAD_REQUEST" };
      const path = checked.path;
      if (!(await deps.setup.isProgramFile(path))) return { ok: false, error: "No program file was found at that path, or it cannot be run.", code: "E_UNAVAILABLE" };
      // The copy bundled with the app ships inside it (signed with it in release builds), so it needs no dialog.
      const bundledPath = deps.setup.bundledDir === null ? null : joinPath(deps.setup.bundledDir, programFileName(service, windows), windows);
      const bundled = bundledPath !== null && (windows ? bundledPath.toLowerCase() === path.toLowerCase() : bundledPath === path);
      let digest = NO_DIGEST;
      if (!bundled) {
        // SECURITY: nothing runs without an "allowed" decision bound to this exact path (CWE-862, CWE-829).
        const answer = await deps.approvals.request(describeCheckProgram(service, path));
        digest = answer.digest;
        if (answer.decision !== "allowed") return declined(answer.decision, "Nothing was run.");
      } else {
        digest = await requestDigest("setup.checkProgram", { service, path }, nodeSha256Hex);
      }
      const target = path.slice(0, 200);
      const failed = async (message: string) => {
        await audit({ action: "setup.checkProgram", target, decision: "failed", detail: `${bundled ? "Bundled program" : "Allowed"}, but the check failed: ${message}`.slice(0, 300), digest });
        return { ok: false as const, error: message };
      };
      const run = await deps.setup.runVersion(path);
      if (!run.ok) return failed(run.error);
      // SECURITY: the answer must name the expected program (CWE-345); it is shown only after this check.
      const parsed = parseVersionOutput(run.stdout, service);
      if (!parsed.ok) return failed(parsed.error);
      if (bundled) await audit({ action: "setup.checkProgram", target, decision: "auto", detail: `Checked the copy bundled with the app: version ${parsed.version}`, digest });
      return { ok: true, version: parsed.version };
    },
    "setup.importPreview": async (payload) => {
      try {
        return await deps.setup.importPreview(obj(payload).source, deps.config.get());
      } catch (error) {
        deps.logError?.("setup.importPreview", error);
        return failure(error);
      }
    },
    "setup.ollama": async () => deps.setup.ollama(deps.config.get().services.ollama.port),
  };
  return handlers;
}

/** The message shown for unexpected failures (re-exported for the IPC layer). */
export { INTERNAL_MESSAGE };
