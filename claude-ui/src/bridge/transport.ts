/**
 * File: claude-ui/src/bridge/transport.ts
 * Purpose: Builds the typed `Bridge` from a minimal transport (`call(method, payload)` + `subscribe(handler)`)
 *          that the shell provides: claude-rust (the NEXUS Desktop app) via one Tauri command (`bridge_call`) and
 *          one event (`nexus://event`). Also selects the right transport at start. The Electron shell's preload
 *          transport (`window.nexusTransport`) was removed with that shell on 2026-11-24 (plan section 11.2 step N5),
 *          so a page script that sets that global gets nothing (NIST SP 800-53 CM-7, least functionality).
 * Inputs: method names from this file only; payloads from views.
 * Outputs: Promise results from the shell; BridgeEvent callbacks.
 * Security:
 *  - BRIDGE_METHODS (methods.ts) is the complete allow-list. The shell rejects any other name (deny by default,
 *    CWE-749).
 *  - Events from the shell are shape-checked before reaching views (CWE-20).
 *  - In the browser preview (no shell), the mock bridge is used and the UI shows a permanent "Demo data" banner.
 * Dependencies: @tauri-apps/api (loaded only inside the Tauri shell).
 */

import { demoState } from "../lib/demoMode";
import type { Bridge, BridgeEvent } from "./types";
import type { HubSearchOpts } from "./hub-types";
import { BRIDGE_METHODS, type BridgeMethod } from "./methods";

// Re-exported so existing imports keep working; the list itself lives in methods.ts.
export { BRIDGE_METHODS, type BridgeMethod };

/**
 * NTI-127: the extra Discover filters as `hub.search` fields; unset filters are left out (the shell treats a
 * missing field as "no filter" and checks every value it gets).
 */
function searchFilters(o?: HubSearchOpts): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (!o) return out;
  if (o.licences?.length) out.licences = o.licences;
  if (o.commercial) out.commercial = true;
  if (o.ungated) out.ungated = true;
  if (typeof o.paramsMin === "number") out.paramsMin = o.paramsMin;
  if (typeof o.paramsMax === "number") out.paramsMax = o.paramsMax;
  if (o.fits) out.fits = o.fits;
  if (o.openWeight) out.openWeight = true;
  if (o.free) out.free = true;
  return out;
}

export interface Transport {
  call(method: BridgeMethod, payload: unknown): Promise<unknown>;
  subscribe(handler: (event: unknown) => void): () => void;
}

const EVENT_TYPES = new Set(["service", "log", "chat", "audit", "navigate", "pull", "approvals", "drop", "drag", "link"]);

function isEvent(value: unknown): value is BridgeEvent {
  return !!value && typeof value === "object" && EVENT_TYPES.has((value as { type?: unknown }).type as string);
}

/** Wraps a transport in the typed Bridge interface. */
export function createBridge(transport: Transport, kind: Bridge["kind"]): Bridge {
  const c = <T>(method: BridgeMethod, payload: unknown = null) => transport.call(method, payload) as Promise<T>;
  return {
    kind,
    app: {
      info: () => c("app.info"),
      openExternal: (url) => c("app.openExternal", { url }),
      diagnostics: () => c("app.diagnostics"),
    },
    services: {
      list: () => c("services.list"),
      start: (id) => c("services.start", { id }),
      stop: (id) => c("services.stop", { id }),
      restart: (id) => c("services.restart", { id }),
      logs: (id, limit) => c("services.logs", { id, limit: limit ?? 500 }),
      keep: (id) => c("services.keep", { id }),
    },
    proxy: { call: (action, body) => c("proxy.call", { action, body: body ?? null }) },
    runtime: { call: (action, body) => c("runtime.call", { action, body: body ?? null }) },
    chat: {
      start: (request) => c("chat.start", request),
      cancel: (streamId) => c("chat.cancel", { streamId }),
      inject: (streamId, content, options) => c("chat.inject", options ? { streamId, content, options } : { streamId, content }),
      undo: (streamId) => c("chat.undo", { streamId }),
    },
    models: {
      scan: (roots) => c("models.scan", { roots: roots ?? null }),
      pull: (model) => c("models.pull", { model }),
      pick: (mode) => c("models.pick", { mode }),
    },
    dialog: {
      pickFile: () => c("dialog.pickFile", {}),
      pickFolder: () => c("dialog.pickFolder", {}),
    },
    catalog: { search: (source, query) => c("catalog.search", { source, query }) },
    updates: {
      check: () => c("updates.check"),
      install: (version) => c("updates.install", { version }),
    },
    config: {
      get: () => c("config.get"),
      set: (next) => c("config.set", { config: next }),
      reset: () => c("config.reset"),
      exportJson: () => c("config.exportJson"),
      importJson: (json) => c("config.importJson", { json }),
    },
    secrets: {
      list: () => c("secrets.list"),
      set: (name, value) => c("secrets.set", { name, value }),
      remove: (name) => c("secrets.remove", { name }),
    },
    approvals: {
      pending: () => c("approvals.pending"),
      decline: (id) => c("approvals.decline", { id }),
    },
    gatewayApprovals: {
      list: () => c("gatewayApprovals.list"),
      decide: (id, decision) => c("gatewayApprovals.decide", { id, decision }),
    },
    audit: {
      list: (limit) => c("audit.list", { limit: limit ?? 200 }),
      verify: () => c("audit.verify"),
    },
    vault: {
      read: (name) => c("vault.read", { name }),
      write: (name, value) => c("vault.write", { name, value }),
    },
    setup: {
      find: (checkout) => c("setup.find", { checkout: checkout ?? null }),
      checkProgram: (service, path) => c("setup.checkProgram", { service, path }),
      importPreview: (source) => c("setup.importPreview", { source }),
      ollama: () => c("setup.ollama"),
    },
    workspace: {
      list: () => c("workspace.list"),
      attach: (path) => c("workspace.attach", { path }),
      detach: (id) => c("workspace.detach", { id }),
      files: (id) => c("workspace.files", { id }),
      read: (id, path) => c("workspace.read", { id, path }),
      search: (id, query) => c("workspace.search", { id, query }),
      diff: (id, path, content) => c("workspace.diff", { id, path, content }),
      apply: (id, path, content, expectedSha256) => c("workspace.apply", { id, path, content, expectedSha256 }),
      pack: (id, opts) => c("workspace.pack", { id, ...opts }),
      savePack: (id, opts) => c("workspace.pack", { id, ...opts, save: true }),
    },
    connections: {
      list: () => c("connections.list"),
      save: (connection) => c("connections.save", { connection }),
      remove: (id) => c("connections.remove", { id }),
      setEnabled: (enabled) => c("connections.setEnabled", { enabled }),
      test: (id) => c("connections.test", { id }),
      complete: (id, model, messages, options) => c("connections.complete", options ? { id, model, messages, options } : { id, model, messages }),
    },
    github: {
      repo: (repo) => c("github.repo", { repo }),
      tree: (repo, ref) => c("github.tree", ref ? { repo, ref } : { repo }),
      file: (repo, path, ref) => c("github.file", ref ? { repo, path, ref } : { repo, path }),
    },
    mcp: {
      tools: (id) => c("mcp.tools", { id }),
      call: (id, tool, args) => c("mcp.call", { id, tool, arguments: args }),
      signIn: (id) => c("mcp.signIn", { id }),
      signOut: (id) => c("mcp.signOut", { id }),
    },
    voice: {
      arm: (on) => c("voice.arm", { on }),
      transcribe: (audio) => c("voice.transcribe", { audio }),
      speak: (text) => c("voice.speak", { text }),
    },
    catdb: {
      teachFile: (req) => c("catdb.teachFile", req),
    },
    localMcp: {
      list: () => c("localMcp.list"),
      save: (connector) => c("localMcp.save", { connector }),
      remove: (id) => c("localMcp.remove", { id }),
      stop: (id) => c("localMcp.stop", { id }),
      fromLink: (link) => c("localMcp.fromLink", { link }),
    },
    // LM Studio-style model management (plan NTI-31..37).
    hub: {
      search: (text, format, sort, opts) =>
        c("hub.search", { text, format: format ?? "", sort: sort ?? "", author: opts?.author ?? "", capability: opts?.capability ?? "", source: opts?.source ?? "huggingface", ...searchFilters(opts) }),
      publishers: () => c("hub.publishers"),
      licences: () => c("hub.licences"),
      modelYaml: (text) => c("hub.modelYaml", { text }),
      repo: (repo, revision, source) => c("hub.repo", { repo, revision: revision ?? "main", source: source ?? "huggingface" }),
      card: (repo, revision, source) => c("hub.card", { repo, revision: revision ?? "main", source: source ?? "huggingface" }),
      download: (req) => c("hub.download", req),
      downloads: () => c("hub.downloads"),
      control: (id, action) => c("hub.control", { id, action }),
      shelf: () => c("hub.shelf"),
      fit: (repo, revision, variant, contextLength, source) => c("hub.fit", { repo, revision, variant, contextLength, source: source ?? "huggingface" }),
    },
    modelPrefs: {
      get: () => c("modelPrefs.get"),
      set: (model, settings) => c("modelPrefs.set", { model, settings }),
    },
    runtimeModels: {
      load: (model) => c("models.load", { model }),
      eject: (model, source) => c("models.eject", source ? { model, source } : { model }),
      loaded: () => c("models.loaded"),
      estimate: (path, contextLength) => c("models.estimate", contextLength ? { path, contextLength } : { path }),
      importFiles: (mode, publisher, model) => c("models.import", { mode, ...(publisher ? { publisher } : {}), ...(model ? { model } : {}) }),
    },
    system: {
      stats: () => c("system.stats"),
    },
    web: {
      search: (query, connectionId) => c("web.search", connectionId ? { query, connectionId } : { query }),
      fetch: (url) => c("web.fetch", { url }),
    },
    settingsBundle: {
      exportBundle: (req) => c("settings.bundleExport", req),
      share: (req) => c("settings.bundleShare", req),
      preview: (input, passphrase) => c("settings.bundlePreview", passphrase ? { input, passphrase } : { input }),
      apply: (handle, passphrase) => c("settings.bundleApply", passphrase ? { handle, passphrase } : { handle }),
      revoke: (code, revokeToken) => c("settings.shareRevoke", { code, revokeToken }),
      lanServe: (on) => c("settings.lanServe", on === undefined ? {} : { on }),
    },
    develop: {
      get: (projectId) => c("develop.get", projectId ? { projectId } : {}),
      act: (action, payload, as) => c("develop.act", as ? { action, payload, as } : { action, payload }),
    },
    coord: {
      get: (projectId) => c("coord.get", projectId ? { projectId } : {}),
      act: (action, payload) => c("coord.act", { action, payload }),
      exportMemory: (projectId, privacy) => c("coord.export", { projectId, privacy }),
    },
    guards: {
      get: (projectId) => c("guards.get", { projectId }),
      act: (action, payload) => c("guards.act", { action, payload }),
    },
    roster: {
      get: ((slug?: string) => c("roster.get", slug ? { slug } : {})) as Bridge["roster"]["get"],
    },
    a2a: {
      list: () => c("a2a.list", {}),
      agent: (a) => c("a2a.agent", a),
      directory: (hub) => c("a2a.directory", { hub }),
      task: (a) => c("a2a.task", a),
    },
    usage: {
      summary: (days) => c("usage.summary", days === undefined ? {} : { days }),
    },
    code: {
      run: (lang, code, allowNet) => c("code.run", allowNet ? { lang, code, allowNet: true } : { lang, code }),
    },
    // NTI-78: the core shows the native dialogs; these calls only ask, read and stop.
    browse: {
      start: (req) => c("browse.start", req),
      status: () => c("browse.status", {}),
      stop: () => c("browse.stop", {}),
      pick: (req) => c("browse.pick", req),
    },
    docs: {
      get: (id, projectId) => c("docs.get", projectId ? { id, projectId } : { id }),
      act: (id, projectId, action, payload) => c("docs.act", { id, projectId, action, payload: payload ?? {} }),
    },
    sheets: {
      calc: (text, edit) => c("sheets.calc", edit ? { text, edit } : { text }),
    },
    quality: {
      plan: (id) => c("quality.plan", { id }),
      findings: (id) => c("quality.findings", { id }),
      head: (id) => c("quality.head", { id }),
      gitignore: (id) => c("quality.gitignore", { id }),
    },
    ide: {
      get: () => c("ide.get", {}),
      select: (id) => c("ide.select", { id }),
      setShowOther: (show) => c("ide.setShowOther", { show }),
      pickPath: (mode) => c("ide.pickPath", { mode }),
      open: (id) => c("ide.open", { id }),
    },
    events: {
      on(handler) {
        return transport.subscribe((raw) => {
          if (isEvent(raw)) handler(raw);
        });
      },
    },
  };
}

declare global {
  interface Window {
    /** Set by Tauri in its webview. */
    __TAURI_INTERNALS__?: unknown;
  }
}

/** Picks the shell transport, or the mock bridge in a plain browser (preview, screenshots, UI tests). */
export async function detectBridge(): Promise<Bridge> {
  // SHP-23. SECURITY: in demo mode the shell's bridge is not even loaded, and a demo without its wall does not start.
  const demo = demoState();
  if (demo === "failed") throw new Error("demo mode could not start");
  if (demo !== "off") return (await import("./demoBridge")).createDemoBridge(demo === "on");
  if (typeof window !== "undefined" && window.__TAURI_INTERNALS__) {
    const { invoke } = await import("@tauri-apps/api/core");
    const { listen } = await import("@tauri-apps/api/event");
    const transport: Transport = {
      call: (method, payload) => invoke("bridge_call", { method, payload }),
      subscribe(handler) {
        let unlisten: (() => void) | null = null;
        let cancelled = false;
        void listen<unknown>("nexus://event", (e) => handler(e.payload)).then((fn) => {
          if (cancelled) fn();
          else unlisten = fn;
        });
        return () => {
          cancelled = true;
          unlisten?.();
        };
      },
    };
    return createBridge(transport, "tauri");
  }
  const { createMockBridge } = await import("./mock");
  return createMockBridge();
}
