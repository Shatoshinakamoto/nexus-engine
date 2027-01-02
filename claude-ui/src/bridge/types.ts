/**
 * File: claude-ui/src/bridge/types.ts
 * Purpose: The typed contract between the shared React interface and the two desktop shells
 *          (claude-electron's main process and claude-rust's Tauri core). Every OS-level capability the UI
 *          uses is listed here; nothing else is reachable from the renderer.
 * Inputs/outputs: type declarations only (no runtime code apart from the allow-list constants).
 * Trust boundary: the renderer is treated as untrusted by both shells. These names are the allow-list the
 *          shells enforce (CWE-749 exposed dangerous method, ASVS V14.5); payloads are re-validated on the
 *          privileged side, so this file is documentation of the contract, not a security control by itself.
 * Dependencies: none.
 */

import type { HubBridgeParts, LinkDraft } from "./hub-types";
import type { DevBoard, DevelopAction, DevelopActResult, DevelopFail } from "./develop-types";
import type { CoordAction, CoordActResult, CoordFail, CoordView } from "./coord-types";
import type { DocsAction, DocsActResult, DocsFail, DocsView } from "./docs-types";
import type { SheetCalc, SheetEdit } from "./sheets-types";
import type { RosterFail, RosterList, RosterProfileView } from "./roster-types";
import type { A2AAgentAction, A2AAgentsResult, A2ADirectory, A2AFail, A2AList, A2ATaskAction, A2ATaskView } from "./a2a-types";
import type { BrowseStartRequest, BrowseStartResult, BrowseStatusResult, BrowseStopResult } from "./browse-types";

/** One row of the usage summary (plan NTI-88); `cost` is present only when a price is known. */
export interface UsageRow {
  model?: string;
  day?: string;
  sessions: number;
  modelCalls: number;
  promptTokens: number;
  completionTokens: number;
  seconds: number;
  cost?: number;
}
/** `usage.summary` answer (plan NTI-88). */
export type UsageSummaryResult =
  | { ok: true; days: number; pricesFile: boolean; summary: { currency?: string; total: UsageRow; byModel: UsageRow[]; byDay: UsageRow[] } }
  | { ok: false; error: string; code?: string };
import type { AuditFail, AuditFindings, AuditPlan, AuditGitignore, AuditHead } from "./audit-types";

/** Services the desktop app can supervise or detect. */
export type ServiceId = "proxy" | "runtime" | "gateway" | "ollama";

/** Lifecycle of one supervised service. `external` means something else already listens on the port. */
export type ServiceState =
  | "stopped"
  | "starting"
  | "running"
  | "unhealthy"
  | "crashed"
  | "external"
  | "unavailable";

export interface ServiceStatus {
  id: ServiceId;
  label: string;
  state: ServiceState;
  /** True when the app starts and stops this service itself. */
  managed: boolean;
  port: number;
  url: string;
  pid: number | null;
  restarts: number;
  startedAt: number | null;
  lastError: string | null;
  version: string | null;
  /**
   * True for a service the app took over from its previous session (the orphan check matched its PID, start time
   * and program, plan section 4.8) until the person chose Keep or Stop on Home ("Left running from last session").
   */
  adopted: boolean;
}

export interface LogEntry {
  ts: number;
  service: ServiceId;
  stream: "stdout" | "stderr" | "system";
  line: string;
}

/** Proxy routes the renderer may ask the shell to call (mirrors nexus-proxy's router). */
export const PROXY_ACTIONS = [
  "health",
  "stateSummary",
  "stateDetails",
  "statePrune",
  "memoriesList",
  "memoriesUpsert",
  "memoriesDelete",
  "failuresList",
  "failuresClear",
  "toolsList",
  "toolsRoute",
  "toolsExecute",
  "workflowsExecute",
  "artifactsList",
  "airlockQuery",
  "airlockIngest",
  "graphGet",
  "packerPreview",
  "decepticonStart",
  "decepticonApprove",
  "decepticonReport",
  "tags",
  "ps",
  "show",
  // LC-43: load the chat model when Chat opens (`/api/generate` without a prompt), so the first message does not wait.
  "modelWarm",
  "openaiModels",
  "embed",
  "configGet",
  "configSet",
  "configReset",
  // Desktop plan PR 6 (2026-11-24): token totals, per-session folder, P2P-AI handshake.
  "metricsTokens",
  "sessionRootGet",
  "sessionRootSet",
  "p2pProfile",
  // 9router port (nexus-router9, mounted by nexus-proxy under /r9 with --router9): new 9router tab.
  "r9Status",
  "r9ConfigGet",
  "r9ConfigSet",
  "r9Providers",
  "r9Models",
  "r9Test",
  // Warm pool, benchmark and auto-fill (2026-12-06).
  "r9Discover",
  "r9ProviderModels",
  "r9PoolGet",
  "r9PoolPlan",
  "r9PoolApply",
  "r9PoolRelease",
  "r9BenchGet",
  "r9BenchStart",
  "r9BenchStop",
  // SQLite-NX database telemetry (fourth mode CAP-1286..1293, 2026-12-08): the Live telemetry tab's "Database" source.
  "dbTelemetryRecent",
  // ARTEX clean-room agent-security panel (ARX-10, 2026-12-12): opt-in, read-mostly surface over the proxy's
  // /v1/nexus/artex/* routes (only live when NEXUS_ARTEX=1 on the proxy). The proxy owns the loopback management
  // gate and never returns secrets; creating an engagement is the one sensitive, outbound action.
  "artexStatus",
  "artexHealth",
  "artexCreateEngagement",
  "artexFindings",
  // ALR-2 external engine registry & WFR-4..9 workflow-v1 control plane.
  "registeredEnginesList",
  "workflowV1Submit",
  "workflowV1Status",
  "workflowV1Events",
  "workflowV1Cancel",
  "workflowV1Approve",
  "workflowV1Verify",
] as const;
export type ProxyAction = (typeof PROXY_ACTIONS)[number];

/** Runtime (`nexus-runtime`) routes the renderer may ask the shell to call. */
export const RUNTIME_ACTIONS = [
  "health",
  "models",
  "safeguardsGet",
  "safeguardsToggle",
  "safeguardsProfile",
  // Media safety rules (UNX-SEC-07); the child-safety broad screen is switchable (owner request 2026-12-13).
  "mediaSafeguardsGet",
  "mediaSafeguardsToggle",
  "governorGet",
  "governorSet",
  "governorEvaluate",
  "quorumsList",
  "quorumsEvaluate",
  "sweepPeersList",
  "sweepPeersAdd",
  "sweepPeersRemove",
  "sweepPlan",
  "formatVerify",
  "tuneForDevice",
  "tuneForDeviceApply",
  "stateCommits",
  "runtimeConfigGet",
  // Universal Multi-Modal .nxm, Offline Policy & P2P Flow Viewer (Phase 11 / UNX-P1..P9 / NX-P9)
  "modelExplain",
  "modelFit",
  "modelStores",
  "modelLabelSet",
  "taxonomyGet",
  "generationSchemaGet",
  "offlineGet",
  "offlineSet",
  "backendsGet",
  "compositeCreate",
  "compositeVerify",
  "productionRecordsList",
  "productionRecordCreate",
  "p2pFlowValidate",
  "p2pFlowTraces",
  "cogenticAct",
  // Ported Studio / Fourth Mode / Playground routes (UIP-03..UIP-11)
  "safeguardsEvaluate",
  "autoConfigure",
  "autoConfigureApply",
  "autoPlan",
  "autoPlanApply",
  "modelsConvert",
  // Real N-model fuse job and job polling (mock audit MA-05).
  "modelsFuse",
  "jobGet",
  "jobResult",
  "sweepsStart",
  "sweepsStep",
  "quorumsSave",
  "quorumsDelete",
  "stateDiff",
  "stateFork",
  "apiSurface",
  "growthLimitsGet",
  "growthLimitsSet",
  // Sweep modes and retrieval settings (owner 2026-11-30): run a real sweep, read/save machine-wide settings,
  // and show which level (request / runtime / model file) sets each option.
  "sweepRun",
  "retrievalSettingsGet",
  "retrievalSettingsSet",
  "retrievalResolve",
  "retrievalModelDefaultsSet",
  "directLoadGet",
  "directLoadSet",
  "directLoadModels",
  // Desktop parity (owner 2026-11-30): native LoRA training job, chat adapters, `.nxu` update inspection.
  "loraTrain",
  "adaptersList",
  "adapterSet",
  "adapterLibrary",
  "adapterLibraryAdd",
  "adapterLibraryRemove",
  "updateInspect",
  // Desktop parity (owner 2026-11-30): model growth (scan, grow job) and passive training.
  "growScan",
  "growStart",
  "passiveGet",
  "passiveSet",
  "passiveRuns",
  // Desktop parity (owner 2026-11-30): verify a `.nxu` update against a model; combine updates (aggregate job).
  "updateVerify",
  "aggregateStart",
  // Neuro-Synaptic settings (NNS-13): show and change a loaded model's activation gate and expert mass.
  "neuroGet",
  "neuroSet",
  // DIAG-5: read, export and delete the local diagnostics log (off by default; numbers only).
  "diagnosticsGet",
  "diagnosticsExport",
  "diagnosticsDelete",
  // DRV-11: last drive reports of a slice run / fuse and the models drive's temperature (read only).
  "storageReports",
  // Live telemetry (shared fourth mode quality, 2026-12-08): events after a cursor, optional topic filter (read only).
  "telemetryRecent",
  // Neural firing (fourth mode CAP-114): one page of firing events after a cursor (read) and the capture switch.
  "firingRecent",
  "firingCapture",
  // CAP-215 publish-preview diff inspector (Runtime > Shared skills).
  "meshSkillPreview",
  "meshSkillApprove",
  // Desktop parity part 2 (owner 2026-12-01): peer swarm, big-model slices, GPU offload, `.nxu` sign/pack/unpack,
  // music and speech streams, and the runtime tasks the window polls.
  "swarmStatus",
  "swarmSettingsGet",
  "swarmSettingsSet",
  "swarmKill",
  "swarmFetch",
  "swarmPeers",
  "swarmGenerate",
  // CSH-10/11: community packages (status, seed a packed package, fetch one by its signed manifest).
  "shareStatus",
  "shareSeed",
  "shareFetch",
  "shareSearch",
  "shareManifest",
  "shareFit",
  "shareFitHash",
  // CSH-28: read the signed test records of an item (read only).
  "shareProof",
  // CSH-47: what a newer version of an installed item changes (read only).
  "shareChanges",
  // CSH-46/48: installed community items: list them, use one, stop using it, remove it.
  "shareInstalled",
  "shareUse",
  "shareStopUse",
  "shareRemove",
  // CSH-54/57: the publisher keys the person trusts, and what this computer knows about one key.
  "sharePublishers",
  "sharePublisherSet",
  "sharePublisher",
  // CSH-50: "it works here" votes: what is known here, asking the hub, and sending one.
  "shareVotes",
  "shareVotesAsk",
  "shareVote",
  // CSH-51/52: items this computer keeps available, who else does, and the space for shared items.
  "shareKeeps",
  "shareKeep",
  "shareKeepStop",
  "shareKeepers",
  "shareNeeded",
  "shareHelp",
  "shareSpace",
  "shareReport",
  "shareRelated",
  // CSH-53: the items of a collection (read only).
  "shareCollection",
  // CSH-31: what others measured for an item, by kind of computer (read only).
  "shareHardware",
  "shareList",
  "benchPick",
  "openKnowledgeSources",
  "openKnowledgeSearch",
  "openKnowledgeSqlCheck",
  "sharePack",
  "shareIpfsStatus",
  "shareIpfsFetch",
  "shareIpfsPin",
  "shareHubStatus",
  "shareHubSettings",
  "shareHubSync",
  "shareHubFetch",
  "shareHubPublish",
  // P2P porting plan Phase A/D: owner-local P2P-AI control (options list, setup arguments, join-file check).
  "p2pControlStatus",
  "p2pControlOptions",
  "p2pControlArgs",
  "p2pControlJoin",
  "p2pNodeStatus",
  "p2pNodePrepare",
  "p2pNodeStart",
  "p2pNodeStop",
  "p2pGatewayStatus",
  "p2pGatewayNodes",
  "p2pGatewayApprove",
  "p2pGatewayRevoke",
  "p2pGatewayKeys",
  "p2pGatewayKeyCreate",
  "p2pGatewayKeyUpdate",
  "p2pGatewayKeyDelete",
  "p2pGatewayJoinFile",
  "p2pAccountStatus",
  "p2pAccountBegin",
  "p2pAccountCancel",
  "p2pAccountSignOut",
  "p2pAccountSessions",
  "p2pAccountEndSession",
  "p2pFilesList",
  "p2pSplitStatus",
  "toolShareStatus",
  "toolShareLocalTools",
  "toolShareStart",
  "toolShareStop",
  "toolShareDecide",
  "slicesPlan",
  "sliceRunStart",
  "sliceFuseStart",
  "gpuCheckStart",
  "gpuAdapters",
  "gpuInventory",
  "gpuPlacement",
  "gpuTensors",
  "gpuBenchStart",
  "nxuSignStart",
  "nxuPack",
  "nxuUnpack",
  "musicStart",
  "speechStart",
  "imageStart",
  // Studio recipes and the memory plan (LTX-D1, LTX-E7): list, queue one job, read a turn, price a size.
  "mediaRecipes",
  "mediaTurnQueue",
  "mediaTurnGet",
  "mediaPlan",
  "generatorsGet",
  // Studio's stored files (LTX-D2): the list, and one file as `{media_type, base64}`.
  "outputsList",
  "outputGet",
  "tasksList",
  "taskGet",
  "taskCancel",
  // UIX-13..15: what pictures can be made here, the gallery of finished work, and the background jobs.
  "imageOptions",
  "galleryList",
  "galleryItem",
  "galleryVerify",
  "trainingRows",
  "trainingRowsRemove",
  "trainingFileCheck",
  "galleryRemove",
  // UIX-14, UIX-23, UIX-17: consent records, text from a picture, memory for models.
  "mediaConsents",
  "mediaConsentAdd",
  "mediaConsentRevoke",
  "ocrRead",
  "verifyFile",
  // UIX-23: make a shared skill and keep one that was received.
  "meshConfig",
  "meshSkillExport",
  "meshSkillImport",
  "tunerProfile",
  "runtimeConfigReset",
  "compositeAdd",
  "compositeRemove",
  "compositeRelink",
  "compositeUndo",
  "compositeCompact",
  "jobsList",
  "jobCancel",
  "jobResume",
  // Network training and adapter generations (NT-09, owner 2026-11-30): see what each model's swarm inbox did, turn
  // network training on or off per model, and enable, disable, delete or trace stored adapter generations.
  "networkTrainingGet",
  "networkTrainingSet",
  "lessonsGet",
  "lessonsSet",
  // LoRA jobs for other machines (LTS-8): the list, the own key, and order, release, check and forget.
  "loraOrders",
  "loraOrderKey",
  "loraOrderNew",
  "loraOrderRelease",
  "loraOrderCheck",
  "loraOrderForget",
  "generationsGet",
  "generationsSet",
  // Category database for .dbrt / NEXUS models (docs/features/catdb-context.md): switch, list, operations.
  "catdbConfig",
  "catdbConfigSet",
  "catdbList",
  "catdbOp",
  // Site learning into catdb (docs/features/site-learning.md): list, window settings, operations.
  "sitesList",
  "sitesSettingsSet",
  "sitesOp",
  // Embodied memory (docs/features/embodied-databases.md, EMB-13b): status, tool list, on/off + write switch.
  "embodbStatus",
  "embodbTools",
  "embodbConfigSet",
  // Remote hands "I'm here" switch (docs/features/remote-hands-presence.md, ENW-33): read, say here, say away.
  "handsPresenceGet",
  "handsPresenceHere",
  "handsPresenceAway",
  // NXDB stores as chat context (docs/features/nxdb-chat-context.md, NXDB-39b): settings, store list, preview.
  "nxdbConfig",
  "nxdbConfigSet",
  "nxdbList",
  "nxdbContext",
  "nxdbOp",
  // Ecosystem full-stack routes: UACL Master Gateway, decentralized diagnostics, JARVIS/OpenSky, bandwidth physics,
  // privacy broker opt-out, and OpenBot/NuboBot isolated staff workstations.
  "uaclPolicyGet",
  "uaclPolicySet",
  "decentralizedDiagnosticsGet",
  "jarvisTurn",
  "bandwidthFitGet",
  "privacyBrokerDraft",
  "staffBotsList",
  "staffBotAction",
] as const;
export type RuntimeAction = (typeof RUNTIME_ACTIONS)[number];

/**
 * Actions that change state or run code. The shells ask the person in a native dialog before running them
 * and write the decision to the audit log (NIST AU-2/AU-3), so a compromised renderer cannot skip consent.
 */
export const SENSITIVE_PROXY_ACTIONS: readonly ProxyAction[] = [
  "statePrune",
  "memoriesDelete",
  "failuresClear",
  "toolsExecute",
  "workflowsExecute",
  // Live tuning can replace the engine's system instructions or turn off the schema and failure-loop guards, so a
  // renderer request to change it is confirmed too. The shell's own re-apply of saved tuning at proxy start is not
  // a renderer request and needs no dialog (the saved values were confirmed when they were saved).
  "configSet",
  "configReset",
  // Gives a session's built-in file tools a folder on disk (backend idea 58), so the person names it first.
  "sessionRootSet",
  // Replaces the 9router routing config (providers, combos, aliases): which models and clouds get prompts.
  "r9ConfigSet",
  // Creates an engagement on the developer's own ARTEX (an outbound call that drives an offensive-security tool),
  // so the person confirms it; the proxy and ARTEX still enforce authorization and scope on top.
  "artexCreateEngagement",
  // Loads/unloads models (GPU through Ollama): the person approves each one.
  "r9PoolApply",
  "r9PoolRelease",
  "r9BenchStart",
  "workflowV1Submit",
  "workflowV1Cancel",
  "workflowV1Approve",
  "workflowV1Verify",
];
export const SENSITIVE_RUNTIME_ACTIONS: readonly RuntimeAction[] = [
  "safeguardsToggle",
  // Switching a media safety rule off or on: confirmed natively and written to the activity log.
  "mediaSafeguardsToggle",
  "safeguardsProfile",
  "governorSet",
  // P2P porting B2: writing a node setup and starting or stopping a node that serves other people.
  "p2pNodePrepare",
  "p2pNodeStart",
  "p2pNodeStop",
  // P2P porting A3: approving nodes and issuing keys or join files for the owner's gateway.
  "p2pGatewayApprove",
  "p2pGatewayRevoke",
  "p2pGatewayKeyCreate",
  "p2pGatewayKeyUpdate",
  "p2pGatewayKeyDelete",
  "p2pGatewayJoinFile",
  "p2pAccountBegin",
  "p2pAccountSignOut",
  "p2pAccountEndSession",
  // Phase 10: starting or stopping a tool share and deciding a waiting call.
  "toolShareStart",
  "toolShareStop",
  "toolShareDecide",
  "sweepPeersAdd",
  "sweepPeersRemove",
  "tuneForDeviceApply",
  "modelLabelSet",
  "offlineSet",
  "compositeCreate",
  "productionRecordCreate",
  "autoConfigureApply",
  "autoPlanApply",
  "modelsConvert",
  "modelsFuse",
  "quorumsSave",
  "quorumsDelete",
  "stateFork",
  "growthLimitsSet",
  "retrievalSettingsSet",
  // SWP-C6: writes a new model file into the models folder.
  "retrievalModelDefaultsSet",
  // Direct model loading decides which local model files the runtime opens.
  "directLoadSet",
  // Training uses the machine for a long time and installing an adapter changes every answer of a model.
  "loraTrain",
  "adapterSet",
  "adapterLibraryAdd",
  // A grow writes a large new model; passive training uses the machine while it is idle.
  "growStart",
  "passiveSet",
  // Combining updates signs a new update with this computer's key.
  "aggregateStart",
  // Changing a gate or expert mass changes every later answer of that model.
  "neuroSet",
  // Deleting the diagnostics log cannot be undone.
  "diagnosticsDelete",
  // Turning the swarm on widens exposure; a fetch downloads into the models folder; slice runs, fuses, GPU benchmarks
  // and signing are long, heavy or use this computer's key.
  "swarmSettingsSet",
  "swarmFetch",
  // SWM-11: a split run sends the prompt's residuals to peers.
  "swarmGenerate",
  // CSH-10: seeding offers a package to the network; a fetch downloads and installs one.
  "shareSeed",
  "shareFetch",
  "shareList",
  "sharePack",
  "shareIpfsFetch",
  "shareIpfsPin",
  // CSH-46/48: using an item changes how a model answers or copies files into place; removing deletes this copy.
  // `shareStopUse` is not here: it only ends such a use, and one click brings it back.
  "shareUse",
  "shareRemove",
  // CSH-50: a vote is signed with this computer's publisher key and is public. `sharePublisherSet` is not here: a
  // trusted key only filters the search and gives notices, and every check stays the same.
  "shareVote",
  // CSH-51: keeping an item serves it to others, and the announced promise is public. Stopping only ends that, and
  // `shareSpace` only limits copies that can be fetched again.
  "shareKeep",
  // CSH-51: promises are then made, and shown on the hub, without a click.
  "shareHelp",
  // CSH-55: sends the person's words to the moderators of their hub.
  "shareReport",
  // CSH-10 hub: each of these sends to, or changes, the community hub this computer talks to.
  "shareHubSettings",
  "shareHubSync",
  "shareHubFetch",
  "shareHubPublish",
  "sliceRunStart",
  "sliceFuseStart",
  // GPU safety (2026-12-01): any GPU may be drawing the screen, so GPU work is confirmed first.
  "gpuCheckStart",
  "gpuBenchStart",
  "nxuSignStart",
  // CAP-215: approving a publish preview signs with this node's mesh key.
  "meshSkillApprove",
  // UIX-23: a skill signed with this node's key, and content of another node in this store.
  "meshSkillExport",
  "meshSkillImport",
  "runtimeConfigReset",
  "compositeAdd",
  "compositeRemove",
  "compositeRelink",
  "compositeUndo",
  "compositeCompact",
  // NT-09: network training receives updates from strangers (and with publish shares this model's updates); enabling,
  // disabling or deleting a generation changes every later answer of that model.
  "networkTrainingSet",
  // Lessons train models of this computer while it is idle and sign the results with its key (DST-7).
  "lessonsSet",
  // LTS-8: signs a job, sends the person's data to another machine, judges its work, removes an order.
  "loraOrderNew",
  "loraOrderRelease",
  "loraOrderCheck",
  "loraOrderForget",
  "generationsSet",
  // catdb: turning it on (or on for bound models) changes what every chat of those models is given as context.
  "catdbConfigSet",
  // Site learning: turning it on (or raising its pace) lets the runtime fetch web pages in the background.
  "sitesSettingsSet",
  // Embodied memory: turning it on or allowing writes lets agents keep records of screens, tasks and skills.
  "embodbConfigSet",
  // Remote hands: saying "away" lets a remote-hands provider on this computer accept tasks again. Saying "here"
  // only stops remote work, so it is deliberately NOT sensitive: the person must never wait to take the machine back.
  "handsPresenceAway",
  // NXDB: turning it on, binding stores to models or changing the store list changes what chats are given as context.
  "nxdbConfigSet",
  // Ecosystem sensitive actions: UACL Master Gateway opt-in changes, CCPA/GDPR broker opt-out drafts, and spawning/delegating bot workstations.
  "uaclPolicySet",
  "privacyBrokerDraft",
  "staffBotAction",
  // UIX-15: deleting a picture, sound or text cannot be undone.
  "galleryRemove",
  // UIX-16: removed training rows cannot be brought back.
  "trainingRowsRemove",
  // UIX-14: a consent record opens work with a picture of a person; revoking one locks away what was made with it.
  "mediaConsentAdd",
  "mediaConsentRevoke",
];

/**
 * Stable error codes the shells return next to the plain-English message (plan section 4.6), so every view can
 * offer one next step. The message is already redacted by the shell; it never contains internals or secrets.
 */
/** Answer of `updates.check`: feed text (notes, date) is cleaned by the app before it arrives here. */
export type UpdateCheck =
  | { ok: true; available: false; current: string }
  | { ok: true; available: true; version: string; current: string; notes: string; date: string | null }
  | { ok: false; error: string; code?: ErrorCode };

export type ErrorCode =
  | "E_BAD_REQUEST"
  | "E_NOT_ALLOWED"
  | "E_DECLINED"
  | "E_UNAVAILABLE"
  | "E_BUSY"
  | "E_TIMEOUT"
  | "E_TOO_LARGE"
  | "E_UPSTREAM"
  | "E_KEYCHAIN"
  | "E_VAULT"
  | "E_PRIVACY_LOCK"
  /** A connector needs the person to sign in (mcp.*; 2026-12-06). */
  | "E_SIGN_IN"
  | "E_INTERNAL";

/** Result envelope for every proxy/runtime call. `headers` holds only `x-nexus-*` response headers. */
export type CallResult<T = unknown> =
  | { ok: true; data: T; headers: Record<string, string> }
  | { ok: false; error: string; code?: ErrorCode; status?: number; declined?: boolean };

export interface ChatMessage {
  role: "system" | "user" | "assistant" | "tool";
  content: string;
  /** Base64 PNG pictures for a vision model (user messages only; the shell checks them, core/src/chat.rs). */
  images?: string[];
}

export interface ChatRequest {
  model: string;
  messages: ChatMessage[];
  /** Optional sampling options passed through to the proxy (`options` in the Ollama API). */
  options?: { temperature?: number; num_ctx?: number; top_p?: number; num_predict?: number };
  /**
   * Keep the reply open for mid-prompt injection (MPI-12): the proxy then accepts added user turns while it streams,
   * natively on the NEXUS runtime or by cancel-and-resume on other upstreams. The shell keeps the proxy's session id.
   */
  inject?: boolean;
  /**
   * DEV-18 Think: the least number of tokens the model thinks before it may answer (MPX-7 `nexus_min_think_tokens`,
   * 1..16384). Only for models the NEXUS runtime serves; the proxy refuses it for Ollama models.
   */
  thinkTokens?: number;
  /** CAP-358: ask the native runtime for per-span confidence colours (`epistemic` events). */
  confidence?: boolean;
  /**
   * NXDB-PC-20 finding 2 (2026-12-21): name of a registered NXDB store whose context the runtime adds to this reply
   * (`nexus_nxdb`). A name only, `[a-z0-9_-]{1,48}`; the shell refuses anything else.
   */
  nxdbStore?: string;
  /** UIX-23: an add-on of the model for this reply (`nexus_adapter`): the 64-digit id of a library entry. */
  adapter?: string;
}

/** How a streaming reply takes an added message: the runtime continues it, or the proxy re-prompts the upstream. */
export type InjectMode = "native" | "restart";

/**
 * MPX-5 / MPX-6: how an added message enters a streaming reply. `as`: a user turn (default) or a context update the
 * model folds into the answer it is writing. `when`: now (default), boundary (first sentence/line end, capped at 32
 * tokens; native runtime only), or after_answer (follow-up answered in the same stream). `extendTokens`: optional
 * answer budget extension (0..=8192). The shell allow-lists and range-checks every field before anything is sent.
 */
export interface InjectOptions {
  as?: "user_turn" | "context";
  when?: "now" | "boundary" | "after_answer";
  extendTokens?: number;
}

/** Streamed chat events, delivered through `events.on("chat", ...)`. */
export type ChatEvent =
  | { streamId: string; type: "meta"; headers: Record<string, string> }
  | { streamId: string; type: "delta"; content: string }
  /** `followUpsDropped` (MPX-5): queued follow-ups that were not sent because the answer did not end normally. */
  /** `nxdb` (NXDB-PC-26): the NXDB store and sources the runtime used for this reply, cleaned by the shell. */
  | { streamId: string; type: "done"; stats: ChatStats; followUpsDropped?: number; stopReason?: "length"; nxdb?: { store: string; sources: { n: number; label: string }[]; skipped?: string } }
  | { streamId: string; type: "error"; error: string }
  /** MPI-12: the reply accepts added messages from now on. */
  | { streamId: string; type: "inject-ready"; mode: InjectMode }
  /** MPI-12: an added message entered the reply (sent by the proxy when it re-prompts). */
  | { streamId: string; type: "injected"; mode: InjectMode }
  /** RCR-6 follow-up: the runtime took back an added message; keep only the first `keepChars` characters (code points) of this stream. */
  | { streamId: string; type: "rollback"; keepChars: number }
  /**
   * MPX-5: a queued follow-up entered after the answer ended; its answer starts after the first `atChars` characters
   * (code points) of this stream, or with the next text when `atChars` is null (restart mode).
   */
  | { streamId: string; type: "follow-up"; atChars: number | null }
  /** CAP-358: confidence colours for text this stream already sent, in code points of the stream (validated by the shell). */
  | { streamId: string; type: "epistemic"; spans: { start: number; end: number; highlight: "green" | "yellow" | "red"; origin?: string; p?: number }[] };

export interface ChatStats {
  promptTokens: number | null;
  completionTokens: number | null;
  totalMs: number | null;
}

export type ModelFormat =
  | "gguf"
  | "safetensors"
  | "nexus-ternary"
  | "nxm"
  | "dbrt"
  // NXDB-51: an NXDB model folder (model.nxdbp + per-block partitions), listed by the scan as one model.
  | "nxdb"
  | "onnx"
  | "pytorch"
  | "numpy"
  | "raw";

export interface LocalModel {
  name: string;
  path: string;
  root: string;
  format: ModelFormat;
  sizeBytes: number;
  modifiedAt: number | null;
  /** Ollama blobs only: what the manifests say the blob is (`model`, `projector`, `adapter`, or `unknown`). */
  ollamaRole?: "model" | "projector" | "adapter" | "unknown";
}

/**
 * Models from a drop on the window or the native Browse files / Browse folder dialogs (claude-rust
 * core/src/model_intake.rs): only allow-listed model types, links refused, folders walked recursively.
 */
export interface IntakeResult {
  ok: true;
  cancelled?: boolean;
  models: LocalModel[];
  skipped: { name: string; reason: string }[];
  truncated: boolean;
  allowedTypes?: string;
}

export interface ScanResult {
  roots: { path: string; exists: boolean; error: string | null }[];
  models: LocalModel[];
  truncated: boolean;
}

export type CatalogSource = "ollama" | "huggingface";

export interface CatalogItem {
  source: CatalogSource;
  id: string;
  title: string;
  description: string;
  downloads: number | null;
  updatedAt: string | null;
  url: string;
}

export type ThemePref = "system" | "light" | "dark";

/** The desktop configuration file. Secrets never appear here (see SecretMeta). */
export interface DesktopConfig {
  version: 1;
  services: Record<
    Exclude<ServiceId, "ollama">,
    { enabled: boolean; autoStart: boolean; binary: string; port: number; args: string[] }
  > & { ollama: { port: number } };
  /** NEXUS_MOCK_OLLAMA for the proxy: true keeps everything offline. */
  mockUpstream: boolean;
  /**
   * The proxy's engine state file (`--db-path`) when the person keeps the one NEXUS Studio used (plan section 5.6);
   * null for the app's own `<data folder>/services/nexus_state.db`. The shell checks it before every proxy start.
   */
  engineStatePath: string | null;
  /** True once the first-run wizard was finished or skipped (plan section 5.5); false shows it at the next start. */
  setupDone: boolean;
  modelRoots: string[];
  appearance: { theme: ThemePref; density: "comfortable" | "compact"; reduceMotion: boolean };
  chat: { defaultModel: string; temperature: number; showReceipts: boolean; keepHistory: boolean };
  privacy: { allowCatalogSearch: boolean; allowUpdateChecks: boolean; allowMatureModels: boolean };
  shortcuts: { quickAsk: string | null };
  /**
   * MCP Gateway servers and tool policies (passed to the gateway as NEXUS_MCP_* environment variables).
   * `approvalTools` (NTI-86): allowed tools whose every call the gateway holds until the person approves it in
   * Activity › Held tool calls and then in the native dialog; a subset of `allowedTools`, in its order. Left out
   * when empty, so settings saved before NTI-86 keep their exact form.
   */
  mcp: { servers: McpServerConfig[]; allowedTools: string[]; toolPolicies: Record<string, ToolRisk>; approvalTools?: string[] };
  /**
   * Live proxy tuning the person chose. The proxy keeps tuning in memory only, so the shell re-sends these keys
   * with `POST /nexus/config` every time the proxy reaches Running (plan idea 45). Keys left out keep the
   * proxy's own defaults.
   */
  tuning: Partial<ProxyTuning>;
  /**
   * The folder for model downloads (Discover), imports and the runtime's model library; left out for the default
   * `~/.cache/nexus/models`. Takes effect the next time NEXUS Desktop starts.
   */
  modelLibraryDir?: string;
  /** NTI-137: optional Hugging Face mirror base URL (`https://...`), applied without restart. */
  hfMirror?: string;
  /** NTI-137: when true, file SHA-256 hashes are also read from the mirror instead of huggingface.co. */
  hfMirrorTrustHashes?: boolean;
  /** UIX-11: optional features and their values, only what is set (shared/extras.ts). */
  extras?: import("../shared/extras").Extras;
}

/** The proxy's live tuning keys (`/nexus/config`), with the ranges the proxy itself enforces. */
export interface ProxyTuning {
  token_budget: number;
  airlock_threshold: number;
  top_k_tools: number;
  working_memory_max_words: number;
  episodic_recall_budget_tokens: number;
  system_instructions_override: string | null;
  semantic_cache_enabled: boolean;
  semantic_cache_threshold: number;
  readonly_cache_ttl_ms: number;
  failure_loop_guard: boolean;
  strict_schema_validation: boolean;
  require_fact_provenance: boolean;
  vision_dedup_enabled: boolean;
  active_model_mode: "standard_proxy" | "native_nexus" | "mamba_hybrid" | "fourth_mode";
  quality_tier: "low" | "medium" | "high" | "ultra" | "custom";
}

export type ToolRisk = "readonly" | "write" | "destructive";

/**
 * One MCP server the gateway connects to. Environment values that look like credentials must be keychain
 * references of the form `${secret:NAME}`, resolved by the shell at launch and never written to disk.
 */
export type McpServerConfig =
  | { name: string; type: "stdio"; command: string; args: string[]; env: Record<string, string> }
  | { name: string; type: "sse"; url: string };

/** Names the vault accepts (allow-list, CWE-22: no paths). */
export const VAULT_NAMES = ["conversations", "ledger", "workflows", "prompts", "projects"] as const;
export type VaultName = (typeof VAULT_NAMES)[number];
/** Largest value the vault stores per name (bytes of JSON). */
export const MAX_VAULT_BYTES = 8 * 1024 * 1024;

export interface SecretMeta {
  name: string;
  setAt: number;
}

export interface AuditEntry {
  seq: number;
  ts: number;
  action: string;
  target: string;
  decision: "allowed" | "declined" | "expired" | "auto" | "failed";
  detail: string;
  /** SHA-256 (hex) of the canonical request the decision applies to. */
  digest: string;
  /** SHA-256 (hex) of the previous entry's canonical form; "0"*64 for the first entry. */
  prev: string;
}

/**
 * NTI-86: one MCP gateway tool call held for the person's approval ("Ask me first"), as Activity › Held tool calls
 * shows it. `argumentsText` is the exact arguments as indented JSON, whole (the shell read it from the gateway).
 */
export interface HeldToolCall {
  id: string;
  server: string;
  tool: string;
  argumentsText: string;
  createdAt: number;
  expiresAt: number;
}

/** A native confirmation that is waiting or on screen, as the approvals inbox in Activity shows it (PR 4c). */
export interface PendingApproval {
  /** Random id, used only to decline it from the inbox. */
  id: string;
  /** Bridge action, for example "config.set". */
  action: string;
  /** What it applies to (cleaned and shortened by the shell). */
  target: string;
  /** The dialog's question (cleaned and shortened by the shell). */
  title: string;
  /** When it was asked (ms since 1970). */
  since: number;
  /** True while its dialog is on screen; false while it waits for the one before it. */
  shown: boolean;
}

type RoleArea = import("../shared/roles").RoleArea;

export interface AppInfo {
  name: string;
  version: string;
  shell: "tauri" | "mock";
  shellVersion: string;
  platform: string;
  arch: string;
  configPath: string;
  dataDir: string;
  /** What this person may decide on a shared computer (UIX-21). An older shell does not send it. */
  role?: RoleInfo;
  /** Who can use each folder of `config.modelRoots`. */
  modelFolders?: { path: string; use: "private" | "shared" | "readOnly" | "open" | "unknown" }[];
}

/** The role from the policy file of the computer (claude-rust core/src/computer_policy.rs). */
export interface RoleInfo {
  role: "single" | "manager" | "member";
  may: RoleArea[];
  /** Why the policy file could not be used; everybody is a member then. */
  problem: string | null;
  /** Where the policy file is, or would be. */
  file: string | null;
  /** The name of this account, as the file writes it. */
  account: string | null;
}

export type BridgeEvent =
  | { type: "service"; status: ServiceStatus }
  | { type: "log"; entry: LogEntry }
  | { type: "chat"; event: ChatEvent }
  | { type: "audit"; entry: AuditEntry }
  | { type: "approvals"; pending: PendingApproval[] }
  | { type: "navigate"; view: string }
  /** NTI-96: the OS opened a nexus://add_mcp link (already shape-checked by the shell; never saved by this). */
  | { type: "link"; kind: "addMcp"; link: string }
  /** LTX-D1: the OS opened a nexus://studio/<recipe> link (shape-checked by the shell; it only preselects). */
  | { type: "link"; kind: "studio"; link: string }
  | { type: "pull"; progress: PullProgress }
  /** Files or folders dropped on the window, already validated by the shell. */
  | { type: "drop"; result: IntakeResult }
  /** Something is being dragged over the window (no paths). */
  | { type: "drag"; over: boolean };

/** Progress of an Ollama model download started with `models.pull`. */
export interface PullProgress {
  pullId: string;
  model: string;
  status: string;
  completed: number | null;
  total: number | null;
  done: boolean;
  error: string | null;
}

export type Unsubscribe = () => void;

/** A NEXUS program the first-run wizard found (plan section 5.5), in its search order. */
export interface ProgramCandidate {
  service: "proxy" | "runtime";
  /** Absolute path of the file, as the person will see it in the confirmation dialog. */
  path: string;
  /** The copy bundled with the app, `target/release` of the checkout the person named, or a PATH folder. */
  source: "bundled" | "checkout" | "path";
}

/** What `setup.find` reports. */
export interface SetupFindResult {
  ok: true;
  programs: ProgramCandidate[];
  /** PATH entries that were not searched: relative, ".", empty, network folders, duplicates or over the limit. */
  skippedPathEntries: number;
  /** The checkout folder that was searched (null when none was named); `exists` is false when it is not a folder. */
  checkout: { path: string; exists: boolean } | null;
  /**
   * The NEXUS checkout that this app was built in, when an engine was built there too (PRC-77). It was not searched:
   * the person has to say so first. Null in an installed app and while a folder is named.
   */
  suggestedCheckout: string | null;
  /** Settings the wizard can import, when their files exist: NEXUS Studio's and the other NEXUS Desktop variant's. */
  imports: { studio: string | null; other: { path: string; app: string } | null };
}

/** One line of an import preview: what happens to one key of the source file. */
export type ImportStatus = "imported" | "offer" | "skipped" | "not-imported";
export interface ImportItem {
  /** The key in the source file (Studio's name), or a short id for a group of things left out. */
  key: string;
  status: ImportStatus;
  /** What it becomes in this app, or why it was skipped or left out (plain English). */
  detail: string;
}

export type ImportSource = "studio" | "other";

/** The settings an import would produce; nothing is saved until the wizard's last step. */
export type ImportPreview =
  | { ok: true; source: ImportSource; path: string; config: DesktopConfig; items: ImportItem[]; engineState: string | null }
  | { ok: false; error: string; code?: ErrorCode };

/** Ollama as the wizard sees it: a loopback check of `/api/version` and `/api/tags` (plan section 5.5). */
export interface OllamaInfo {
  running: boolean;
  version: string | null;
  port: number;
  models: { name: string; sizeBytes: number | null }[];
  /** Plain-English reason when Ollama could not be reached or answered something unexpected. */
  error: string | null;
}

/** Everything the UI may ask of the shell. */
/** A folder attached to the chat Workspace (desktop plan P22/P51); kept by the shell for this run only. */
export interface WorkspaceInfo {
  /** `ws_` and 16 hex characters, made by the shell. */
  id: string;
  name: string;
  path: string;
}
export type WorkspaceFail = { ok: false; error: string; code?: ErrorCode; declined?: boolean };
export interface WorkspaceFile {
  path: string;
  bytes: number;
}
export interface WorkspaceHit {
  path: string;
  line: number;
  text: string;
}
export interface WorkspaceDiff {
  path: string;
  isNew: boolean;
  /** SHA-256 of the file now, or null for a new file; pass it to `apply` as `expectedSha256`. */
  sha256: string | null;
  added: number;
  removed: number;
  diff: string;
}

/** One connection to another service (desktop plan P26). `secret` names a key in Settings › Keys, never the key. */
export interface ConnectionInfo {
  id: string;
  name: string;
  /** Chat services (openai, p2p-ai) or search services for Develop web search (searxng, brave; plan DEV-26). */
  kind: "openai" | "p2p-ai" | "local" | "searxng" | "brave" | "mcp" | "gitlab" | "gitea";
  baseUrl: string;
  secret: string | null;
}

/** A local connector as the person saves it (plan DEV-36). `env` maps a variable to a key name in Settings › Keys. */
export interface LocalConnectorDraft {
  id: string;
  name: string;
  argv: string[];
  env: { var: string; key: string }[];
  folders: string[];
  network: boolean;
}

/** A saved local connector, with whether it runs now and the digest of what it runs. */
export interface LocalConnectorInfo extends LocalConnectorDraft {
  digest: string;
  running?: boolean;
}

/** A GitHub repository's facts (github.repo). */
export interface GithubRepo {
  fullName: string;
  description: string;
  defaultBranch: string;
  private: boolean;
  htmlUrl: string;
}

/** One web search result (web.search). */
/** One tool of a connector (names and descriptions checked by the shell). */
export interface McpTool {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  /** The server's own claim; never used for permission. */
  readOnly: boolean;
}

export interface WebResult {
  title: string;
  url: string;
  snippet: string;
}

/** Settings export, import and share codes (claude-rust settings_bridge.rs, 2026-12-07). */
export type SettingsSection = "desktopConfig" | "routing" | "projects" | "connections" | "localConnectors" | "memory" | "secrets";
export interface SettingsExportRequest {
  profile: "full" | "redacted";
  sections: SettingsSection[];
  project?: string;
  /** Only with the "secrets" section (at least 12 characters); never stored. */
  passphrase?: string;
}
export type SettingsFail = { ok: false; error: string; code?: string; declined?: boolean; needsPassphrase?: boolean };
export type SettingsExportResult =
  | { ok: true; text: string; code: string; codeChars: number; packedBytes: number; redactions: Record<string, number>; notes: string[]; qr?: string[] | null }
  | SettingsFail;
export type SettingsShareResult =
  | { ok: true; code: string; bits: number; revokeToken: string; expiresAt: number; maxUses: number; passphraseNeeded: boolean; stores: string[]; qr?: string[] | null }
  | SettingsFail;
export type SettingsPreviewResult = { ok: true; handle: string; plan: string[]; hasSecrets: boolean } | SettingsFail;
export type SettingsApplyResult = { ok: true; done: string[] } | SettingsFail;

/** One finished run of a scheduled task (core/src/schedule.rs `RunRecord`). Times are Unix seconds. */
export interface ScheduleRun {
  at: number;
  session: string | null;
  finished: boolean;
  steps: number;
  /** Questions the agent would have asked; each was answered "no". */
  unanswered: string[];
  error: string | null;
  /** The agent's own report (model text: show it as text only). */
  summary?: string;
}

/**
 * A scheduled task (core/src/schedule.rs `Schedule`). Times are Unix seconds. The names are the shell's own:
 * claude-rust/parity/schedule-example.json holds both sides to them.
 */
export interface Schedule {
  id: string;
  task: string;
  endpoint: string;
  model: string;
  root: string;
  mode: string;
  maxSteps: number;
  check: string[];
  everySecs: number;
  nextAt: number;
  paused: boolean;
  created: number;
  runs: ScheduleRun[];
  /** Runs one time only; it is paused once it has started. */
  once: boolean;
  /** The own agent that does it, as it was when the task was allowed; null for the plain agent. */
  agent: { name: string; instructions: string } | null;
}

/** An agent the person made (core/src/own_agents.rs). `slug` is "" for a new one; "" as model or folder: chosen later. */
export interface OwnAgent {
  slug: string;
  name: string;
  description: string;
  instructions: string;
  model: string;
  mode: "plan" | "auto-edit";
  maxSteps: number;
  folder: string;
}

export type SchedulesResult = { ok: true; running: boolean; now: number; schedules: Schedule[] } | WorkspaceFail;

/** What `schedules.add` takes. `every` is `30m`, `6h`, `1d` or `once`; `plan` only reads, `auto-edit` may change files. */
export interface NewSchedule {
  task: string;
  folder: string;
  model?: string;
  every: string;
  mode: "plan" | "auto-edit";
  maxSteps?: number;
  now?: boolean;
  /** Id of an own agent that does it. */
  agent?: string;
}

export interface Bridge extends HubBridgeParts {
  readonly kind: "tauri" | "mock";
  app: {
    info(): Promise<AppInfo>;
    /** Opens an https link on an allow-listed host in the system browser. */
    openExternal(url: string): Promise<{ ok: boolean; error?: string }>;
    /** Writes a redacted diagnostics bundle and returns its path. */
    diagnostics(): Promise<{ ok: boolean; path?: string; error?: string }>;
  };
  services: {
    list(): Promise<ServiceStatus[]>;
    start(id: ServiceId): Promise<ServiceStatus>;
    stop(id: ServiceId): Promise<ServiceStatus>;
    restart(id: ServiceId): Promise<ServiceStatus>;
    logs(id: ServiceId, limit?: number): Promise<LogEntry[]>;
    /** Keeps a service taken over from the last session ("Left running from last session: Keep"); it is recorded. */
    keep(id: ServiceId): Promise<ServiceStatus>;
  };
  proxy: { call<T = unknown>(action: ProxyAction, body?: unknown): Promise<CallResult<T>> };
  runtime: { call<T = unknown>(action: RuntimeAction, body?: unknown): Promise<CallResult<T>> };
  chat: {
    start(request: ChatRequest): Promise<{ ok: true; streamId: string } | { ok: false; error: string }>;
    cancel(streamId: string): Promise<void>;
    /** Adds a user message to a reply that is still streaming (MPI-12), now, at a sentence boundary, or as a follow-up / context update (MPX-5, MPX-6). */
    inject(
      streamId: string,
      content: string,
      options?: InjectOptions,
    ): Promise<{ ok: true; mode: InjectMode; when?: "now" | "boundary" | "after_answer" } | { ok: false; error: string }>;
    /** Takes back the last added message of a reply that is still streaming (native runtime only). */
    undo(streamId: string): Promise<{ ok: true; undo: "dequeued" | "scheduled" } | { ok: false; error: string }>;
  };
  models: {
    scan(roots?: string[]): Promise<ScanResult>;
    /** Downloads a model through the local Ollama daemon after a native confirmation; progress arrives as events. */
    pull(model: string): Promise<{ ok: true; pullId: string } | { ok: false; error: string; declined?: boolean }>;
    /** Opens the native "Browse files" (several model files) or "Browse folder" (recursive) dialog. */
    pick(mode: "files" | "folder"): Promise<IntakeResult>;
  };
  /** UIX-03 (CCR-3): generic OS file/folder pickers returning non-symlink local paths. */
  dialog: {
    pickFile(): Promise<{ ok: true; cancelled: boolean; paths: string[] }>;
    pickFolder(): Promise<{ ok: true; cancelled: boolean; paths: string[] }>;
  };
  catalog: {
    search(source: CatalogSource, query: string): Promise<{ ok: boolean; items: CatalogItem[]; error?: string }>;
  };
  /**
   * In-app updates (plan §10.4). Both refuse with E_PRIVACY_LOCK while Settings › Privacy › Check for updates is off,
   * and with E_UNAVAILABLE in a build without an update feed. `install` takes only the version the last `check`
   * offered, asks in a native dialog first, and the app checks the package's signature before installing it.
   */
  updates: {
    check(): Promise<UpdateCheck>;
    install(version: string): Promise<{ ok: true; installed: string } | { ok: false; error: string; code?: ErrorCode; declined?: boolean }>;
  };
  config: {
    get(): Promise<DesktopConfig>;
    /**
     * Saves a new config. Changes to a service's program or arguments, or to an MCP server's command, arguments,
     * environment or URL, are confirmed in a native dialog first (plan §4.6); `declined` is true when the person said no.
     */
    set(next: DesktopConfig): Promise<{ ok: true; config: DesktopConfig } | { ok: false; error: string; code?: ErrorCode; declined?: boolean }>;
    /** Resets every setting to its default after a native confirmation; `declined` is true when the person said no. */
    reset(): Promise<{ ok: true; config: DesktopConfig } | { ok: false; error: string; code?: ErrorCode; declined?: boolean }>;
    /** Serialised config without secrets, for the export button. */
    exportJson(): Promise<string>;
    importJson(json: string): Promise<{ ok: true; config: DesktopConfig } | { ok: false; error: string; code?: ErrorCode; declined?: boolean }>;
  };
  secrets: {
    list(): Promise<SecretMeta[]>;
    /** Write-only: values are stored in the OS keychain and never sent back to the renderer. */
    set(name: string, value: string): Promise<{ ok: boolean; error?: string }>;
    remove(name: string): Promise<{ ok: boolean; error?: string }>;
  };
  /**
   * The approvals inbox (PR 4c). The window can list and decline waiting confirmations, never allow one: allowing
   * happens only in the native dialog.
   */
  approvals: {
    pending(): Promise<PendingApproval[]>;
    /** Declines a waiting confirmation; `ok` is false when it was no longer waiting. */
    decline(id: string): Promise<{ ok: boolean }>;
  };
  /**
   * NTI-86: the MCP gateway's held tool calls. The window lists and declines them; `approve` only opens the native
   * dialog, which shows the gateway's own record of the call, and the person's "Run once" there approves it.
   * NTI-103: the calls that the proxy's own approval gate holds are in the same list.
   * `enabled` is false when no tool is set to "Ask me first" and the proxy's gate is off. `problem` is there when one
   * of the two lists could not be read, with the reason; `calls` then holds only the calls of the other one.
   */
  gatewayApprovals: {
    list(): Promise<{ ok: true; enabled: boolean; calls: HeldToolCall[]; problem?: string } | { ok: false; error: string; code?: ErrorCode }>;
    decide(id: string, decision: "approve" | "decline"): Promise<{ ok: true; decision: "approve" | "decline" } | { ok: false; error: string; code?: ErrorCode; declined?: boolean }>;
  };
  audit: {
    list(limit?: number): Promise<AuditEntry[]>;
    /** Re-computes the hash chain of the audit log; `brokenAt` is the first entry whose link does not match. */
    verify(): Promise<{ ok: boolean; entries: number; brokenAt: number | null }>;
  };
  /**
   * Small encrypted local store for app data (conversations, savings ledger, saved workflows, prompts, chat projects).
   * The shell encrypts with AES-256-GCM using a key kept in the OS keychain; when no keychain is available,
   * writes fail and the UI keeps data in memory only (never plain text on disk).
   */
  vault: {
    read<T = unknown>(name: VaultName): Promise<{ ok: true; value: T | null } | { ok: false; error: string }>;
    write(name: VaultName, value: unknown): Promise<{ ok: boolean; error?: string }>;
  };
  /**
   * The first-run wizard's helpers (plan section 5.5). Nothing here saves settings: the wizard's last step does,
   * through `config.set` and its confirmation.
   */
  setup: {
    /** Looks for the NEXUS programs (bundled copy, `target/release` of `checkout`, PATH) and for settings to import. */
    find(checkout?: string | null): Promise<SetupFindResult | { ok: false; error: string; code?: ErrorCode }>;
    /** Runs `<path> --version` after a native confirmation that names the exact path; `declined` when the person said no. */
    checkProgram(service: "proxy" | "runtime", path: string): Promise<{ ok: true; version: string } | { ok: false; error: string; code?: ErrorCode; declined?: boolean }>;
    /** Reads Studio's or the other variant's settings once and shows what they would change. */
    importPreview(source: ImportSource): Promise<ImportPreview>;
    /** Whether Ollama answers on its loopback port, and which models it has. */
    ollama(): Promise<OllamaInfo>;
  };
  /**
   * The chat Workspace (desktop plan P22/P51). `attach` asks in a native dialog that names the folder; `apply`
   * asks again with the change shown, and saves only when the file still has the reviewed `expectedSha256`.
   * Files that usually hold keys are never opened.
   */
  workspace: {
    list(): Promise<{ ok: true; workspaces: WorkspaceInfo[] } | WorkspaceFail>;
    attach(path: string): Promise<{ ok: true; workspace: WorkspaceInfo } | WorkspaceFail>;
    detach(id: string): Promise<{ ok: boolean }>;
    files(id: string): Promise<{ ok: true; files: WorkspaceFile[]; truncated: boolean } | WorkspaceFail>;
    read(id: string, path: string): Promise<{ ok: true; path: string; text: string; sha256: string; bytes: number } | WorkspaceFail>;
    search(id: string, query: string): Promise<{ ok: true; hits: WorkspaceHit[]; truncated: boolean } | WorkspaceFail>;
    diff(id: string, path: string, content: string): Promise<({ ok: true } & WorkspaceDiff) | WorkspaceFail>;
    apply(id: string, path: string, content: string, expectedSha256: string | null): Promise<{ ok: true; sha256: string; unchanged?: boolean } | WorkspaceFail>;
    /**
     * NTI-74: `nexus pack` of the attached folder (same bytes as the command line with the same switches): files
     * the folder's .gitignore keeps, secret files left out, secret-looking lines redacted. At most 8 MiB.
     */
    pack(id: string, opts: { signatures?: boolean; format?: "md" | "xml" }): Promise<
      { ok: true; text: string; files: number; leftOut: number; tokens: number; redactions: number; sha256: string; signatures: boolean; bytes: number } | WorkspaceFail
    >;
    /**
     * NTI-PC-7: the same pack, written where the person chooses in the native "Save as" dialog (the page never
     * names a path). `cancelled` when the person closed the dialog; `saved` is the chosen file name.
     */
    savePack(id: string, opts: { signatures?: boolean; format?: "md" | "xml" }): Promise<
      { ok: true; cancelled: true } | { ok: true; cancelled?: undefined; saved: string; bytes: number; sha256: string } | WorkspaceFail
    >;
  };
  /**
   * Connections to other services (desktop plan P26). Adding one, or changing its address or key, asks in a native
   * dialog that names the host and the key; `test` is refused with E_PRIVACY_LOCK until `setEnabled(true)` was
   * allowed in a native dialog. Keys stay in the key store and are never returned.
   */
  connections: {
    list(): Promise<{ ok: true; enabled: boolean; items: ConnectionInfo[] } | WorkspaceFail>;
    save(connection: ConnectionInfo): Promise<{ ok: true; connection: ConnectionInfo } | WorkspaceFail>;
    remove(id: string): Promise<{ ok: true } | WorkspaceFail>;
    setEnabled(enabled: boolean): Promise<{ ok: true; enabled: boolean } | WorkspaceFail>;
    test(id: string): Promise<{ ok: true; status: number; models: string[]; results?: number; tools?: number; server?: boolean } | (WorkspaceFail & { status?: number })>;
    /**
     * One chat answer from a model on a saved chat connection (plan DEV-27). The first send to a connection in
     * each run asks in a native dialog; pictures are refused; the key never reaches the window.
     */
    complete(
      id: string,
      model: string,
      messages: { role: "system" | "user" | "assistant"; content: string }[],
      options?: { temperature?: number; top_p?: number },
    ): Promise<{ ok: true; content: string; usage: { promptTokens: number | null; completionTokens: number | null } } | WorkspaceFail>;
  };
  /**
   * Connectors: saved Connections of kind "mcp" (remote MCP servers, 2026-12-06). `call` asks in a native dialog
   * every time; `signIn` runs OAuth in the system browser and keeps the tokens in the shell's key store.
   */
  mcp: {
    tools(id: string): Promise<{ ok: true; tools: McpTool[] } | WorkspaceFail>;
    call(id: string, tool: string, args: Record<string, unknown>): Promise<{ ok: true; text: string; isError: boolean } | WorkspaceFail>;
    signIn(id: string): Promise<{ ok: true; note?: string } | WorkspaceFail>;
    signOut(id: string): Promise<{ ok: true; removed: boolean } | WorkspaceFail>;
  };
  /**
   * Local connectors (plan DEV-36): MCP programs started on this computer over stdio (`npx …`, `uvx …`). Saving
   * asks in a native dialog that shows the exact command line; `mcp.tools` / `mcp.call` take their `stdio-` ids.
   */
  localMcp: {
    list(): Promise<{ ok: true; enabled: boolean; isolation: "bubblewrap" | "seatbelt" | "windows-job" | "windows-low-integrity" | "none"; items: LocalConnectorInfo[] } | WorkspaceFail>;
    save(connector: LocalConnectorDraft): Promise<{ ok: true; connector: LocalConnectorInfo } | WorkspaceFail>;
    remove(id: string): Promise<{ ok: true; removed: boolean } | WorkspaceFail>;
    stop(id: string): Promise<{ ok: true; stopped: boolean } | WorkspaceFail>;
    /** Reads an "Add to NEXUS" link (NTI-37) into a draft for the confirmation card. Never saves anything. */
    fromLink(link: string): Promise<
      | { ok: true; kind: "local"; draft: LinkDraft; warnings: string[] }
      | { ok: true; kind: "remote"; name: string; url: string; host: string; warnings: string[] }
      | WorkspaceFail
    >;
  };
  /**
   * Dictation (plan DEV-29): `arm(true)` opens the microphone window (the first time in a run asks in a native
   * dialog), `arm(false)` closes it; `transcribe` sends one WAV recording (base64) to the local runtime.
   */
  voice: {
    arm(on: boolean): Promise<{ ok: true; armed: boolean; seconds?: number } | WorkspaceFail>;
    transcribe(audio: string): Promise<{ ok: true; text: string; seconds: number } | WorkspaceFail>;
    /** Read aloud (DEV-29b): at most 1000 characters to the local runtime's text-to-speech; a checked WAV back. */
    speak(text: string): Promise<{ ok: true; audio: string; seconds: number } | WorkspaceFail>;
  };
  /**
   * Category database "Teach a file" (NTI-75): one picked office file, PDF, e-book, HTML, JSON or Markdown file
   * (base64, at most 2.5 MiB) goes to the runtime's catdb `teach`; the runtime converts it in its isolated helper
   * and teaches one passage per section, each citing the file name.
   */
  catdb: {
    teachFile(req: { db: string; category: string; name: string; document: string; chunk_chars?: number }): Promise<
      ({ ok: true; category: string; source: string; passages: number; new: boolean; truncated?: boolean; format?: string; converter?: string } & Record<string, unknown>) | WorkspaceFail
    >;
  };
  /** GitHub repositories, read-only (plan DEV-25); behind the Connections switch; GITHUB_TOKEN key optional. */
  github: {
    repo(repo: string): Promise<{ ok: true; repo: GithubRepo } | WorkspaceFail>;
    tree(repo: string, ref?: string): Promise<{ ok: true; ref: string; files: { path: string; size: number }[]; truncated: boolean } | WorkspaceFail>;
    file(repo: string, path: string, ref?: string): Promise<{ ok: true; file: { path: string; size: number; text: string } } | WorkspaceFail>;
  };
  /** Web search through a search connection, and public https pages as text (plan DEV-26). */
  web: {
    search(query: string, connectionId?: string): Promise<{ ok: true; results: WebResult[]; via: string } | WorkspaceFail>;
    fetch(url: string): Promise<{ ok: true; page: { url: string; title: string; text: string } } | WorkspaceFail>;
  };
  /**
   * The Develop board (owner 2026-12-05, plan DEV-1..DEV-9). `act` runs one allow-listed action; `as: "model"`
   * applies a model's reply with the model's reduced rights. `checkApprove` asks in a native dialog that shows the
   * exact command; `checkRun`, `creditScan` and `importWorkflows` need an attached workspace folder.
   */
  settingsBundle: {
    exportBundle(req: SettingsExportRequest): Promise<SettingsExportResult>;
    share(req: SettingsExportRequest & { bits: 64 | 128; expiresSecs: number; maxUses: number }): Promise<SettingsShareResult>;
    preview(input: string, passphrase?: string): Promise<SettingsPreviewResult>;
    apply(handle: string, passphrase?: string): Promise<SettingsApplyResult>;
    revoke(code: string, revokeToken: string): Promise<{ ok: true } | SettingsFail>;
    /** Starts or stops offering this computer's share folder on the local network; no argument = state only. */
    lanServe(on?: boolean): Promise<{ ok: true; on: boolean } | SettingsFail>;
  };
  develop: {
    get(projectId?: string): Promise<{ ok: true; board: DevBoard } | DevelopFail>;
    act(action: DevelopAction, payload: Record<string, unknown>, as?: "person" | "model"): Promise<DevelopActResult>;
  };
  /**
   * Coordinator workflows (plan CWF-9, 2026-12-07): thread roles, messages, shared-resource queues, standing rules,
   * decisions, directives and memory notes. The window always acts as the person; models use
   * `nexus-develop mcp --thread=ID`.
   */
  coord: {
    get(projectId?: string): Promise<{ ok: true; coord: CoordView } | CoordFail>;
    act(action: CoordAction, payload: Record<string, unknown>): Promise<CoordActResult>;
    /** CWF-9 export button: writes docs/project-memory/ in the project's first folder after a native dialog. */
    exportMemory(projectId: string, privacy: "private" | "public"): Promise<{ ok: true; folder: string; files: string[] } | CoordFail>;
  };
  /**
   * Documenter and project summaries (plan DOC-10, 2026-12-07) for an attached folder (`id` = workspace id).
   * `get` is read-only; `act` runs as the person, and writes need the project's documenter switched on.
   */
  /** Agents library (plan NTI-56): the imported agent roster, read-only data; a profile never changes tools or approvals. */
  roster: {
    get(): Promise<RosterList | RosterFail>;
    get(slug: string): Promise<RosterProfileView | RosterFail>;
  };
  /**
   * Outside agents (A2A 1.0, opt-in; core/src/a2a_bridge.rs). `list` and `agent({action: "remove"})` work with A2A off;
   * the rest need NEXUS_A2A_CLIENT=1 and Offline Mode off. The window acts as the person: call `agent` and `task`
   * only from the person's click. Remote text is untrusted: render as text only.
   */
  a2a: {
    list(): Promise<A2AList | A2AFail>;
    agent(a: A2AAgentAction): Promise<A2AAgentsResult | A2AFail>;
    directory(hub: string): Promise<A2ADirectory | A2AFail>;
    task(a: A2ATaskAction): Promise<{ ok: true; task: A2ATaskView } | A2AFail>;
  };
  /**
   * Scheduled tasks (UIX-18): the same list as `nexus schedule`. `add` asks in a native dialog that shows the whole
   * task; during a run every question of the agent is answered "no" and listed. `tick` starts what is due.
   */
  schedules: {
    list(): Promise<SchedulesResult>;
    add(req: NewSchedule): Promise<{ ok: true; id: string } | WorkspaceFail>;
    change(id: string, action: "pause" | "resume" | "remove" | "runNow"): Promise<{ ok: true } | WorkspaceFail>;
    tick(): Promise<{ ok: true; running: boolean; started: number; waiting: "runtime" | "run" | null } | WorkspaceFail>;
  };
  /** The person's own agents (UIX-18): words and defaults. Saving one runs nothing and grants nothing. */
  ownAgents: {
    list(): Promise<{ ok: true; agents: OwnAgent[] } | WorkspaceFail>;
    save(agent: OwnAgent): Promise<{ ok: true; slug: string } | WorkspaceFail>;
    remove(slug: string): Promise<{ ok: true } | WorkspaceFail>;
  };
  /** Usage panel (plan NTI-88): tokens per model and day from saved `nexus` sessions; read-only, counts only. */
  usage: {
    summary(days?: number): Promise<UsageSummaryResult>;
  };
  /**
   * Chat "Run in sandbox" (plan NTI-89): the shell shows the native dialog with the code first; it runs only in the
   * sandbox, in an empty folder, with no network unless `allowNet` (shown in the dialog). There is no way to skip
   * the dialog from the window.
   */
  code: {
    run(lang: string, code: string, allowNet?: boolean): Promise<import("../lib/markdown").RunCodeResult>;
  };
  /**
   * Browser agent (plan NTI-78): `start` asks the person in a native dialog that lists the task and every site, then
   * runs `nexus-browse`; each risky action (form, sign-in, purchase, download, password) asks again in its own native
   * dialog. The window can only ask, read the status and stop; nothing here approves anything.
   */
  browse: {
    start(req: BrowseStartRequest): Promise<BrowseStartResult>;
    status(): Promise<BrowseStatusResult>;
    stop(): Promise<BrowseStopResult>;
  };
  docs: {
    get(id: string, projectId?: string): Promise<DocsView | DocsFail>;
    act(id: string, projectId: string, action: DocsAction, payload?: Record<string, unknown>): Promise<DocsActResult>;
  };
  /**
   * Sheets panel (plan OMS-E8): calculates `.nxs` text, after one edit when given. It touches no file: read with
   * `workspace.read` and save with `workspace.apply` (native dialog).
   */
  sheets: {
    calc(text: string, edit?: SheetEdit): Promise<SheetCalc>;
  };
  /**
   * Security, optimization and latency auditor (plan QAH-4, 2026-12-07) for an attached folder (`id` = workspace id).
   * Read-only: it lists the folder and returns tools to add as Develop checks, references and AI review prompts.
   */
  quality: {
    plan(id: string): Promise<AuditPlan | AuditFail>;
    /** SARIF reports written by the catalog tools in the folder, as findings (plan QAH-9). Read-only. */
    findings(id: string): Promise<AuditFindings | AuditFail>;
    /** Current commit, branch (NTI-38) and whether .gitignore ignores the audit reports (QAH-15/16). Read-only; git is not run. */
    head(id: string): Promise<AuditHead | AuditFail>;
    /** Person-only: append `nexus-audit-*.sarif` to the folder's .gitignore (QAH-16). Only appends. */
    gitignore(id: string): Promise<AuditGitignore | AuditFail>;
  };
  /**
   * "Choose your IDE" (plan FQK-3, FQK-4). Every change, and the first start of a program, asks the person in a system
   * pop-up. The page names an IDE from a fixed list and never sends a path.
   */
  ide: {
    /** Looks at files only; "Check again" calls it too. */
    get(): Promise<IdeReply>;
    select(id: IdeId): Promise<IdeReply>;
    setShowOther(show: boolean): Promise<IdeReply>;
    /** "file": the system file dialog; "usual": back to the place where the installer puts the program. */
    pickPath(mode: "file" | "usual"): Promise<IdeReply>;
    /** Starts our own IDE. `ended`: the program ended by itself right away without an error. */
    open(id: IdeId): Promise<{ ok: true; ended: boolean } | IdeFail>;
  };
  events: { on(handler: (event: BridgeEvent) => void): Unsubscribe };
}

export type IdeId = "nexus-p2p-ide" | "kairos";

/** One tile, as claude-rust core/src/ide_choice.rs answers it. */
export interface IdeTile {
  id: IdeId;
  chosen: boolean;
  canChoose: boolean;
  state: "found" | "notFound" | "unsafe" | "commandFound" | "unknown";
  /** A fixed sentence when `state` is "unsafe". */
  reason: string | null;
  /** The place NEXUS looked at. */
  path: string | null;
  /** True when the person chose that place. */
  picked: boolean;
  canOpen: boolean;
}

export interface IdeStatus {
  chosen: IdeId;
  /** The stored choice could not be read; the default is in use. */
  damaged: boolean;
  /** NEXUS runs with administrator rights, so Open is off. */
  admin: boolean;
  /** Only in builds made for testing: the switch for other IDEs exists. */
  othersAllowed: boolean;
  showOther: boolean;
  tiles: IdeTile[];
}

export type IdeFail = { ok: false; error: string; code?: ErrorCode; declined?: boolean };
export type IdeReply = { ok: true; status: IdeStatus } | IdeFail;
