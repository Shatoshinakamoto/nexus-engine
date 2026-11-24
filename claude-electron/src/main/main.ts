/**
 * File: claude-electron/src/main/main.ts
 * Purpose: Entry point of NEXUS Desktop's Electron variant. Sets up the hardened app window that shows the shared
 *          claude-ui interface from the privileged `app://nexus/` scheme, wires the bridge (./bridge, ./ipc) to the
 *          stores and the service supervisor, and stops every service it started when the app quits.
 * Inputs: command-line switches (`--nexus-data-dir=<absolute path>` for a portable or test data folder), the app
 *         data folder, IPC calls from the app window (untrusted), the local services.
 * Outputs: one app window; events to it on `nexus:event`; files in the data folder (plan section 4.2).
 * Security (plan section 9.3, the Electron hardening checklist; OWASP ASVS V14, CWE-94, CWE-829):
 *  - `app.enableSandbox()` and, for the window: contextIsolation, sandbox, no Node integration anywhere, no
 *    <webview>, no navigation on drag and drop, DevTools only in development builds (NEXUS_DESKTOP_DEV=1 on an
 *    unpackaged app).
 *  - No file://: the UI comes from `app://nexus/` (standard, secure), served only from the bundled ui/ folder with
 *    the strict CSP as a response header (./ui-files). The window's session cancels every other request scheme.
 *  - Deny by default: every permission request and check is refused except writing to the clipboard from the app
 *    page (copy buttons); navigation, redirects, new windows and webviews are refused; allow-listed https links go
 *    to the system browser through the same rate-limited, audited handler as `app.openExternal` (CWE-601).
 *  - Downloads: only blob: URLs the app page created (settings export), always through the native save dialog.
 *  - IPC: one channel, sender checked to be the top frame of this window on app://nexus/ (./ipc, CWE-346).
 *  - Single instance (`requestSingleInstanceLock`), so two copies never write the same audit chain.
 *  - umask 077 on Linux and macOS, so every file the app or a service creates is owner-only (CWE-276).
 *  - Children are stopped on quit (SIGTERM, then SIGKILL after 5 s) and recorded for the orphan check.
 *  - Fuses (RunAsNode off, NODE_OPTIONS off, inspect flags off, asar integrity on) are set at package time (PR 5).
 *  - The first-run wizard's helpers (./setup) get fixed paths from here (Studio's settings, the other variant's
 *    settings, the bundled bin folder), never from the renderer; the proxy start checks a chosen engine state file.
 * Dependencies: electron 45.4.1; the modules in this folder; claude-ui shared code bundled by esbuild.
 */

import { app, BrowserWindow, globalShortcut, ipcMain, Menu, nativeTheme, protocol, session, shell, type MenuItemConstructorOptions, type Session, type WebContents } from "electron";
import { promises as fsp } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { IPC_CALL_CHANNEL, IPC_EVENT_CHANNEL } from "../../../claude-ui/src/bridge/methods.ts";
import type { BridgeEvent, DesktopConfig } from "../../../claude-ui/src/bridge/types.ts";
import { isAllowedExternal } from "../../../claude-ui/src/shared/links.ts";
import { redact } from "../../../claude-ui/src/shared/redact.ts";
import { Approvals } from "./approvals.ts";
import { AuditLog } from "./audit-log.ts";
import { createHandlers } from "./bridge.ts";
import { ChatStreams } from "./chat.ts";
import { ConfigStore } from "./config-store.ts";
import { writeDiagnostics } from "./diagnostics.ts";
import { electronCipher, electronDialog, electronFetcher, freeBytes, utilityGatewaySpawner } from "./electron-adapters.ts";
import { probeHealth, request } from "./http.ts";
import { IpcDispatcher } from "./ipc.ts";
import { SecretStore } from "./keychain.ts";
import { Pulls } from "./models.ts";
import { BUNDLE_ID, ensureLayout, layout, OTHER_APP_NAME, OTHER_BUNDLE_ID, PRODUCT_NAME, type DataLayout } from "./paths.ts";
import { LogFiles } from "./service-logs.ts";
import { createSetupHost, importPaths } from "./setup.ts";
import { adoptedHandle, nodeSpawner, portInUse, procIdentity, programVersion, resolveProgram, versionOutput } from "./spawn.ts";
import { Supervisor } from "./supervisor.ts";
import { APP_ENTRY, APP_SCHEME, isAppUrl, rendererRequestAllowed, resolveUiFile, safeDownloadName, securityHeaders, shellRequestAllowed } from "./ui-files.ts";
import { Vault } from "./vault.ts";

const DEV = !app.isPackaged && process.env.NEXUS_DESKTOP_DEV === "1";
/** The window's own persistent session; the default session is used only by the shell's own catalog requests. */
const UI_PARTITION = "persist:nexus-ui";
const UI_ROOT = join(__dirname, "ui");
const GATEWAY_SCRIPT = join(__dirname, "gateway", "gateway.js");

/** Writes a line to the shell's own stderr log, redacted and without control characters (CWE-117, CWE-532). */
function logLine(where: string, error: unknown): void {
  const text = error instanceof Error ? error.message : String(error);
  process.stderr.write(`${new Date().toISOString()} [${where}] ${redact(text.replace(/[\u0000-\u001f\u007f]+/g, " ")).slice(0, 500)}\n`);
}

/* ------------------------------------------------------------------ before ready */

// SECURITY: everything the app, Chromium and the services create is owner-only by default (umask 077), on top of
// the owner-only data folder: service databases, caches and logs are never readable by other local users, even
// if a file lands outside the data folder (CWE-276, CWE-732, NIST AC-3). Child processes inherit the mask.
if (process.platform !== "win32") process.umask(0o077);

// Data folder: <appData>/<bundle id>, or an absolute --nexus-data-dir for portable use and tests.
const dataSwitch = app.commandLine.getSwitchValue("nexus-data-dir");
const dataRoot = dataSwitch && isAbsolute(dataSwitch) ? resolve(dataSwitch) : join(app.getPath("appData"), BUNDLE_ID);
// Chromium's own profile (the window's session) lives in the same owner-only folder (plan section 4.2).
app.setPath("userData", dataRoot);

// SECURITY: sandbox every renderer before any is created (CWE-94).
app.enableSandbox();

// SECURITY: the app scheme is standard and secure (so the CSP 'self' and same-origin rules apply), with no
// service workers and no CORS access from other origins.
protocol.registerSchemesAsPrivileged([{ scheme: APP_SCHEME, privileges: { standard: true, secure: true, supportFetchAPI: true, allowServiceWorkers: false, corsEnabled: false, stream: false, bypassCSP: false } }]);

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  void main();
}

/* ------------------------------------------------------------------ runtime */

async function main(): Promise<void> {
  let window: BrowserWindow | null = null;
  const windowIds = new Set<number>();
  const emit = (event: BridgeEvent) => {
    if (window && !window.isDestroyed()) window.webContents.send(IPC_EVENT_CHANNEL, event);
  };

  app.on("second-instance", () => {
    if (!window) return;
    if (window.isMinimized()) window.restore();
    window.show();
    window.focus();
  });

  await app.whenReady();
  // SECURITY/PRIVACY: the app makes no network request on its own except catalog search (plan section 4.6).
  // The default session (used only by catalog search) may reach the catalog hosts over https and nothing else
  // (NIST SC-7 boundary protection, CWE-359 exposure of private information).
  quietSpellChecker(session.defaultSession);
  session.defaultSession.webRequest.onBeforeRequest((details, callback) => callback({ cancel: !shellRequestAllowed(details.url) }));
  const l = layout(dataRoot);
  await ensureLayout(l);

  // Stores.
  const config = await ConfigStore.open(l.config, l.configHistory);
  if (config.startupWarning) logLine("config", config.startupWarning);
  if (config.readOnlyReason) logLine("config", config.readOnlyReason);
  const audit = await AuditLog.open({ path: l.audit, onEntry: (entry) => emit({ type: "audit", entry }) });
  const cipher = electronCipher();
  const secrets = new SecretStore(l.secrets, cipher);
  const vault = new Vault(l.vaultDir, l.vaultKey, cipher);
  // The approvals inbox in Activity follows every change of the waiting list (PR 4c).
  const approvals = new Approvals(electronDialog(() => window), audit, undefined, (pending) => emit({ type: "approvals", pending }));
  const logFiles = new LogFiles(l.logsDir);
  await logFiles.prune();

  // First-run wizard helpers (plan section 5.5): every path here is fixed by the shell.
  const home = app.getPath("home");
  const importFiles = importPaths(process.platform, home, process.env, OTHER_BUNDLE_ID);
  const setup = createSetupHost(
    {
      windows: process.platform === "win32",
      pathValue: process.env.PATH ?? "",
      bundledDir: app.isPackaged ? join(process.resourcesPath, "bin") : null,
      home,
      studioSettings: importFiles.studioSettings,
      other: { path: importFiles.other, app: OTHER_APP_NAME },
      uid: typeof process.getuid === "function" ? process.getuid() : null,
    },
    request,
    versionOutput,
  );

  // Services.
  const extraDirs = app.isPackaged ? [join(process.resourcesPath, "bin")] : [resolve(__dirname, "..", "..", "target", "release")];
  const supervisor = new Supervisor({
    config: () => config.get(),
    dataDir: l.root,
    spawner: nodeSpawner,
    gatewaySpawner: utilityGatewaySpawner,
    gatewayScript: (await fsp.stat(GATEWAY_SCRIPT).then((s) => s.isFile()).catch(() => false)) ? GATEWAY_SCRIPT : null,
    probe: (port, path) => probeHealth(port, path),
    portInUse,
    resolveProgram: (name) => resolveProgram(name, extraDirs),
    programVersion,
    resolveSecrets: (names) => secrets.resolveMany(names),
    checkEngineState: (path) => setup.engineStateProblem(path),
    audit: (fields) => audit.append(fields),
    emitStatus: (status) => emit({ type: "service", status }),
    emitLog: (entry) => emit({ type: "log", entry }),
    writeLog: (entry) => logFiles.write(entry),
    onRunning: (id) => {
      if (id === "proxy") void reapplyTuning(config.get(), supervisor.list().find((s) => s.id === "proxy")!.port, audit);
    },
    adopt: async (_id, record) => {
      // SECURITY: adopt only a process whose program and start time match what this app recorded (CWE-283).
      if (!record.startTicks) return null;
      const now = await procIdentity(record.pid);
      return now && now.exe === record.exe && now.startTicks === record.startTicks ? adoptedHandle(record.pid) : null;
    },
    identify: procIdentity,
    pidsFile: l.pids,
  });
  const chat = new ChatStreams(() => supervisor.list().find((s) => s.id === "proxy")!.port, (event) => emit({ type: "chat", event }));
  const pulls = new Pulls(() => config.get().services.ollama.port, (progress) => emit({ type: "pull", progress }), () => freeBytes(l.root));

  const handlers = createHandlers({
    info: () => ({ name: PRODUCT_NAME, version: app.getVersion(), shell: "electron", shellVersion: process.versions.electron, platform: process.platform, arch: process.arch, configPath: l.config, dataDir: l.root }),
    config,
    supervisor,
    audit,
    approvals,
    secrets,
    vault,
    chat,
    pulls,
    catalogFetcher: electronFetcher,
    openExternal: (url) => shell.openExternal(url, { activate: true }),
    writeDiagnostics: () => diagnostics(l, config, supervisor, audit, cipher),
    setup,
    logError: logLine,
  });
  const dispatcher = new IpcDispatcher(handlers, windowIds, logLine);
  ipcMain.handle(IPC_CALL_CHANNEL, (event, method: unknown, payload: unknown) =>
    dispatcher.dispatch({ frameUrl: event.senderFrame?.url ?? null, isMainFrame: !!event.senderFrame && event.senderFrame === event.sender.mainFrame, webContentsId: event.sender.id }, method, payload),
  );

  // Settings side effects: ports and the global shortcut follow a save.
  config.onChange((next, prev) => {
    supervisor.refreshPorts();
    if (next.shortcuts.quickAsk !== prev.shortcuts.quickAsk) registerShortcut(next, () => window, emit);
  });

  // SECURITY: every web contents the app creates from here on gets the same guards (plan section 9.3).
  app.on("web-contents-created", (_e, contents) => hardenContents(contents, (url) => void handlers["app.openExternal"]({ url })));
  const ses = hardenSession(session.fromPartition(UI_PARTITION));
  Menu.setApplicationMenu(buildMenu());
  window = createWindow(ses, windowIds);
  window.on("closed", () => {
    window = null;
  });
  const background = (b: boolean) => supervisor.setBackground(b);
  window.on("hide", () => background(true));
  window.on("minimize", () => background(true));
  window.on("show", () => background(false));
  window.on("restore", () => background(false));
  window.on("focus", () => background(false));
  window.webContents.on("render-process-gone", (_e, details) => logLine("renderer", `The window's renderer stopped (${details.reason}).`));
  registerShortcut(config.get(), () => window, emit);

  await supervisor.init().catch((error) => logLine("supervisor", error));

  // Quit: cancel streams and downloads, stop the services this app started, then exit.
  let quitting = false;
  app.on("before-quit", (event) => {
    if (quitting) return;
    event.preventDefault();
    quitting = true;
    globalShortcut.unregisterAll();
    chat.cancelAll();
    pulls.cancelAll();
    const done = Promise.race([supervisor.shutdown(), new Promise((r) => setTimeout(r, 9_000))]);
    void done.finally(() => {
      logFiles.close();
      app.quit();
    });
  });
  app.on("window-all-closed", () => {
    if (process.platform !== "darwin") app.quit();
  });
  app.on("activate", () => {
    if (!window) {
      window = createWindow(ses, windowIds);
      window.on("closed", () => {
        window = null;
      });
    }
  });
}

/* ------------------------------------------------------------------ helpers */

/** Guards for every web contents (plan section 9.3). */
function hardenContents(contents: WebContents, openLink: (url: string) => void): void {
  contents.on("will-navigate", (event, url) => {
    // SECURITY: the window never leaves the app's own pages (CWE-601).
    if (!isAppUrl(url)) event.preventDefault();
  });
  contents.on("will-frame-navigate", (event) => {
    if (!event.isMainFrame || !isAppUrl(event.url)) event.preventDefault();
  });
  contents.on("will-redirect", (event, url) => {
    if (!isAppUrl(url)) event.preventDefault();
  });
  contents.on("will-attach-webview", (event) => event.preventDefault());
  contents.setWindowOpenHandler(({ url }) => {
    // SECURITY: no new windows; allow-listed https links open in the system browser through the bridge handler,
    // which rate-limits and records them (CWE-601).
    if (isAllowedExternal(url)) openLink(url);
    return { action: "deny" };
  });
}

/**
 * Chromium's spell checker downloads Hunspell dictionaries from a Google server as soon as a session starts, and
 * the request does not pass through webRequest, so turning the checker off is not enough (checked with a net log on
 * 2026-11-23). Pointing the download at a file: URL, which the browser-process loader refuses, means no connection
 * is ever made. Must run right after the session is created. The app's text fields do not use spell checking.
 */
const NO_DICTIONARY_URL = "file:///nonexistent-nexus-dictionaries/";
function quietSpellChecker(ses: Session): void {
  ses.setSpellCheckerDictionaryDownloadURL(NO_DICTIONARY_URL);
  ses.setSpellCheckerEnabled(false);
}

/** Session rules for the app window (plan section 9.3 "Deny by default"). */
function hardenSession(ses: Session): Session {
  quietSpellChecker(ses);
  const fromApp = (url: string | undefined) => typeof url === "string" && isAppUrl(url);
  // SECURITY: only clipboard writes from the app page are allowed (copy buttons); camera, microphone, location,
  // notifications, clipboard reads, MIDI, HID, serial, USB and everything else are refused (CWE-250, NIST AC-6).
  ses.setPermissionRequestHandler((_wc, permission, callback, details) => callback(permission === "clipboard-sanitized-write" && fromApp(details.requestingUrl)));
  ses.setPermissionCheckHandler((_wc, permission, requestingOrigin) => permission === "clipboard-sanitized-write" && fromApp(`${requestingOrigin}/`));
  ses.setDevicePermissionHandler(() => false);
  // SECURITY: second line behind the CSP; nothing but the app's own files may be requested (CWE-918, NIST SC-7).
  ses.webRequest.onBeforeRequest((details, callback) => callback({ cancel: !rendererRequestAllowed(details.url, DEV) }));
  ses.on("will-download", (event, item) => {
    if (!item.getURL().startsWith(`blob:${APP_SCHEME}://`)) {
      event.preventDefault();
      return;
    }
    item.setSaveDialogOptions({ title: "Save", defaultPath: join(app.getPath("downloads"), safeDownloadName(item.getFilename())) });
  });
  ses.protocol.handle(APP_SCHEME, serveUi);
  return ses;
}

/** The app:// handler: GET and HEAD for files inside ui/ only, every response with the security headers. */
async function serveUi(req: Request): Promise<Response> {
  if (req.method !== "GET" && req.method !== "HEAD") return new Response("Method not allowed", { status: 405, headers: securityHeaders("text/plain; charset=utf-8") });
  const file = await resolveUiFile(UI_ROOT, req.url);
  if (!file) return new Response("Not found", { status: 404, headers: securityHeaders("text/plain; charset=utf-8") });
  try {
    const body = req.method === "HEAD" ? null : await fsp.readFile(file.path);
    return new Response(body, { status: 200, headers: securityHeaders(file.type) });
  } catch {
    return new Response("Not found", { status: 404, headers: securityHeaders("text/plain; charset=utf-8") });
  }
}

function createWindow(ses: Session, windowIds: Set<number>): BrowserWindow {
  const dark = nativeTheme.shouldUseDarkColors;
  const win = new BrowserWindow({
    width: 1280,
    height: 820,
    minWidth: 720,
    minHeight: 520,
    show: false,
    title: PRODUCT_NAME,
    backgroundColor: dark ? "#0f1115" : "#f6f7f9",
    autoHideMenuBar: process.platform !== "darwin",
    webPreferences: {
      session: ses,
      preload: join(__dirname, "preload.cjs"),
      // SECURITY: the renderer gets no Node.js and runs in Chromium's sandbox (CWE-94, ASVS V14.2).
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      nodeIntegrationInWorker: false,
      nodeIntegrationInSubFrames: false,
      webviewTag: false,
      navigateOnDragDrop: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
      experimentalFeatures: false,
      devTools: DEV,
      spellcheck: false,
      safeDialogs: true,
    },
  });
  windowIds.add(win.webContents.id);
  const id = win.webContents.id;
  win.on("closed", () => windowIds.delete(id));
  win.once("ready-to-show", () => win.show());
  void win.loadURL(APP_ENTRY);
  return win;
}

function buildMenu(): Menu {
  const template: MenuItemConstructorOptions[] = [
    ...(process.platform === "darwin" ? [{ role: "appMenu" as const }] : []),
    { role: "editMenu" },
    {
      label: "View",
      submenu: [
        { role: "resetZoom" },
        { role: "zoomIn" },
        { role: "zoomOut" },
        { type: "separator" },
        { role: "togglefullscreen" },
        ...(DEV ? [{ type: "separator" as const }, { role: "reload" as const }, { role: "toggleDevTools" as const }] : []),
      ],
    },
    { role: "windowMenu" },
  ];
  return Menu.buildFromTemplate(template);
}

/** Quick Ask (plan idea 12): a global shortcut that shows the window on the Chat view. */
function registerShortcut(config: DesktopConfig, window: () => BrowserWindow | null, emit: (e: BridgeEvent) => void): void {
  globalShortcut.unregisterAll();
  const accel = config.shortcuts.quickAsk;
  if (!accel) return;
  try {
    const ok = globalShortcut.register(accel, () => {
      const win = window();
      if (!win) return;
      win.show();
      win.focus();
      emit({ type: "navigate", view: "chat" });
    });
    if (!ok) logLine("shortcut", `The shortcut ${accel} is used by another program.`);
  } catch (error) {
    logLine("shortcut", error);
  }
}

/**
 * Re-sends saved engine tuning when the proxy reaches Running (plan idea 45; the proxy keeps tuning in memory only).
 * The values were confirmed when they were saved, so this needs no dialog; it is still recorded.
 */
async function reapplyTuning(config: DesktopConfig, port: number, audit: AuditLog): Promise<void> {
  if (Object.keys(config.tuning).length === 0) return;
  try {
    const reply = await request({ port, method: "POST", path: "/nexus/config", body: config.tuning });
    const ok = reply.status >= 200 && reply.status < 300;
    await audit.append({ action: "proxy.configSet", target: "proxy tuning", decision: ok ? "auto" : "failed", detail: ok ? "Re-applied saved engine tuning at proxy start" : `The proxy refused the saved tuning (status ${reply.status})`, digest: "0".repeat(64) });
  } catch (error) {
    logLine("tuning", error);
  }
}

async function diagnostics(l: DataLayout, config: ConfigStore, supervisor: Supervisor, audit: AuditLog, cipher: ReturnType<typeof electronCipher>): Promise<string> {
  const services = supervisor.list();
  const logs = Object.fromEntries(services.map((s) => [s.id, supervisor.logs(s.id, 500)]));
  const key = cipher.status();
  return writeDiagnostics(l.diagnosticsDir, {
    info: { name: PRODUCT_NAME, version: app.getVersion(), shell: "electron", shellVersion: process.versions.electron, platform: process.platform, arch: process.arch, configPath: l.config, dataDir: l.root },
    versions: { electron: process.versions.electron, chrome: process.versions.chrome, node: process.versions.node, v8: process.versions.v8 },
    services,
    logs,
    config: config.get(),
    configNote: config.readOnlyReason ?? config.startupWarning,
    audit: await audit.verify(),
    keychain: key.ok ? { ok: true, detail: key.backend } : { ok: false, detail: key.reason },
  });
}
