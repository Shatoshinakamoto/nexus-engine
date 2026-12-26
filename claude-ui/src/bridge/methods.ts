/**
 * File: claude-ui/src/bridge/methods.ts
 * Purpose: The complete list of bridge method names, kept in its own dependency-free module so that the renderer
 *          (transport.ts) and claude-rust's parity test read the same list without pulling in renderer-only code.
 * Inputs/outputs: constants only.
 * Security: this is the allow-list both shells enforce; any other name is refused before a payload is read
 *           (deny by default, CWE-749 exposed dangerous method, ASVS V14.5). Adding a name here exposes a new
 *           privileged capability to the renderer, so changes need review.
 * Dependencies: none.
 */

export const BRIDGE_METHODS = [
  "app.info",
  "app.openExternal",
  "app.diagnostics",
  "services.list",
  "services.start",
  "services.stop",
  "services.restart",
  "services.logs",
  "services.keep",
  "proxy.call",
  "runtime.call",
  "chat.start",
  "chat.cancel",
  // Mid-prompt injection (MPI-12, 2026-12-01): add a user turn to a reply that is still streaming.
  "chat.inject",
  // RCR-6 follow-up (2026-12-01): take back the last added message of a streaming reply.
  "chat.undo",
  "models.scan",
  "models.pull",
  "catalog.search",
  "config.get",
  "config.set",
  "config.reset",
  "config.exportJson",
  "config.importJson",
  "secrets.list",
  "secrets.set",
  "secrets.remove",
  "approvals.pending",
  "approvals.decline",
  "audit.list",
  "audit.verify",
  "vault.read",
  "vault.write",
  "setup.find",
  "setup.checkProgram",
  "setup.importPreview",
  "setup.ollama",
  "updates.check",
  "updates.install",
  // The chat Workspace (desktop plan P22/P51, 2026-11-24): a folder the person attached in a native dialog.
  "workspace.list",
  "workspace.attach",
  "workspace.detach",
  "workspace.files",
  "workspace.read",
  "workspace.search",
  "workspace.diff",
  "workspace.apply",
  // Develop tab Pack button (NTI-74): `nexus pack` of an attached folder, same bytes as the command line.
  "workspace.pack",
  // Connections (desktop plan P26, 2026-11-24): other services, behind their own switch.
  "connections.list",
  "connections.save",
  "connections.remove",
  "connections.setEnabled",
  "connections.test",
  // Chat through a saved connection from Develop (plan DEV-27, 2026-12-06): asks once per connection per run.
  "connections.complete",
  "mcp.tools",
  "mcp.call",
  "mcp.signIn",
  "mcp.signOut",
  // Local connectors (plan DEV-36, 2026-12-06): MCP programs on this computer, approved command lines only.
  "localMcp.list",
  "localMcp.save",
  "localMcp.remove",
  "localMcp.stop",
  // Dictation (plan DEV-29, 2026-12-06): microphone window + speech-to-text on the local runtime.
  "voice.arm",
  "voice.transcribe",
  "voice.speak",
  // Category database "Teach a file" (NTI-75): one picked document to the runtime's catdb teach.
  "catdb.teachFile",
  // Model Workshop intake (owner 2026-11-30): native Browse files / Browse folder for Convert, Merge and Fuse.
  "models.pick",
  // UIX-03 (Section A-9, CCR-3): generic native file/folder picker returning validated local paths only.
  "dialog.pickFile",
  "dialog.pickFolder",
  // Settings export, import and share codes (2026-12-07; crate::settings_bridge).
  "settings.bundleExport",
  "settings.bundleShare",
  "settings.bundlePreview",
  "settings.bundleApply",
  "settings.shareRevoke",
  "settings.lanServe",
  // The Develop tab (owner 2026-12-05, plan DEV-1..DEV-9): board read and allow-listed board actions.
  "develop.get",
  "develop.act",
  // Coordinator workflows panel (plan CWF-9, 2026-12-07).
  "coord.get",
  "coord.act",
  "coord.export",
  // Documenter panel (plan DOC-10, 2026-12-07).
  "docs.get",
  "docs.act",
  // Sheets panel (plan OMS-E8): text in, text out.
  "sheets.calc",
  "roster.get",
  // A2A desktop entries (Develop › Agents & swarm › Outside agents), opt-in, 2026-12-22.
  "a2a.list",
  "a2a.agent",
  "a2a.directory",
  "a2a.task",
  // NTI-88 usage panel (read-only) and NTI-89 chat Run button (native dialog first, sandbox only).
  "usage.summary",
  "code.run",
  // UIX-18: scheduled tasks (adding one asks in the native dialog).
  "schedules.list",
  "schedules.add",
  "schedules.change",
  "schedules.tick",
  // UIX-18: the person's own agents (saving runs nothing).
  "ownAgents.list",
  "ownAgents.save",
  "ownAgents.remove",
  // NTI-78: browser agent runs (native dialogs for the start and every risky action).
  "browse.start",
  "browse.status",
  "browse.stop",
  "quality.plan",
  "quality.findings",
  "quality.head",
  "quality.gitignore",
  // GitHub repositories in Develop (plan DEV-25, 2026-12-06): read-only, fixed host api.github.com.
  "github.repo",
  "github.tree",
  "github.file",
  // Web search and page reading in Develop (plan DEV-26, 2026-12-06): behind the Connections switch.
  "web.search",
  "web.fetch",
  // LM Studio-style model management (plan NTI-31..37, 2026-12-12): Discover, downloads, shelf, My Models,
  // status bar, Add to NEXUS links.
  "hub.search",
  "hub.repo",
  "hub.card",
  "hub.download",
  "hub.downloads",
  "hub.control",
  "hub.shelf",
  // NTI-97: exact fit badge from the GGUF header.
  "hub.fit",
  "hub.publishers",
  "hub.licences",
  "hub.modelYaml",
  "modelPrefs.get",
  "modelPrefs.set",
  "models.load",
  "models.eject",
  "models.loaded",
  "models.estimate",
  "models.import",
  "system.stats",
  "localMcp.fromLink",
  // NTI-86: the MCP gateway's held tool calls (list, decline, approve after the native dialog).
  "gatewayApprovals.list",
  "gatewayApprovals.decide",
  // "Choose your IDE" (plan FQK-3, FQK-4): the tiles, the choice, the program's place, and Open.
  "ide.get",
  "ide.select",
  "ide.setShowOther",
  "ide.pickPath",
  "ide.open",
] as const;
export type BridgeMethod = (typeof BRIDGE_METHODS)[number];

/** Channel names used by claude-electron between preload and main (not used by the Tauri shell). */
export const IPC_CALL_CHANNEL = "nexus:call";
export const IPC_EVENT_CHANNEL = "nexus:event";
