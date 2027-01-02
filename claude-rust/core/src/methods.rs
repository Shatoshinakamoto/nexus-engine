//! File: claude-rust/core/src/methods.rs
//!
//! Purpose: the allow-lists of the bridge contract: the 51 bridge method names (claude-ui
//! `src/bridge/methods.ts`), the proxy and runtime actions and which of them are sensitive, and the vault slot
//! names (claude-ui `src/bridge/types.ts`). `tests/parity.rs` checks every list against the TypeScript one.
//! Inputs/outputs: constants and lookups.
//! Security: these lists are what the shell enforces; any other method or action name is refused before its
//! payload is read (deny by default, CWE-749 exposed dangerous method, ASVS V14.5). Sensitive actions need the
//! person's native confirmation and are written to the activity log (NIST AC-3, AU-2). Adding a name here exposes
//! a new privileged capability to the window, so changes need review.
//! Dependencies: none.

/// Every bridge method the window may call, in the TypeScript order.
pub const BRIDGE_METHODS: [&str; 135] = [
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
    // NTI-88 usage panel (read-only) and NTI-89 chat Run button (native dialog, sandbox only), 2026-12-12.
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
    // NTI-78: browser agent runs from the desktop (native dialogs for the start and every risky action).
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
    // NTI-116 publisher picks; NTI-117 model.yaml reader (no network).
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
];

/// True when `name` is a bridge method (exact match).
pub fn is_bridge_method(name: &str) -> bool {
    BRIDGE_METHODS.contains(&name)
}

/// nexus-proxy routes the window may ask the shell to call.
pub const PROXY_ACTIONS: [&str; 61] = [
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
    // LC-43: load the chat model when Chat opens (`/api/generate` without a prompt).
    "modelWarm",
    "openaiModels",
    "embed",
    "configGet",
    "configSet",
    "configReset",
    "metricsTokens",
    "sessionRootGet",
    "sessionRootSet",
    "p2pProfile",
    // 9router port (nexus-router9 under /r9 in nexus-proxy, opt-in --router9): the 9router tab.
    "r9Status",
    "r9ConfigGet",
    "r9ConfigSet",
    "r9Providers",
    "r9Models",
    "r9Test",
    "r9Discover",
    "r9ProviderModels",
    "r9PoolGet",
    "r9PoolPlan",
    "r9PoolApply",
    "r9PoolRelease",
    "r9BenchGet",
    "r9BenchStart",
    "r9BenchStop",
    // SQLite-NX database telemetry (fourth mode CAP-1286..1293): Live telemetry tab, "Database" source.
    "dbTelemetryRecent",
    // ARTEX agent-security panel (ARX-10): opt-in /v1/nexus/artex/* on the proxy (live only when NEXUS_ARTEX=1).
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
];

/// nexus-runtime routes the window may ask the shell to call.
pub const RUNTIME_ACTIONS: [&str; 258] = [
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
    "safeguardsEvaluate",
    "autoConfigure",
    "autoConfigureApply",
    "autoPlan",
    "autoPlanApply",
    "modelsConvert",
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
    // Growth limits (owner 2026-11-30): parameter cap, storage cap, free-disk floor.
    "growthLimitsGet",
    "growthLimitsSet",
    // Sweep modes and retrieval settings (owner 2026-11-30).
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
    // Desktop parity (owner 2026-11-30): verify a `.nxu` against a model; combine updates (aggregate job).
    "updateVerify",
    "aggregateStart",
    // Neuro-Synaptic settings (NNS-13): show and change a loaded model's activation gate and expert mass.
    "neuroGet",
    "neuroSet",
    // DIAG-5: read, export and delete the local diagnostics log (off by default; numbers only).
    "diagnosticsGet",
    "diagnosticsExport",
    "diagnosticsDelete",
    // DRV-11: last drive reports and the models drive's temperature (read only).
    "storageReports",
    // Live telemetry (shared fourth mode quality, 2026-12-08): events after a cursor (read only).
    "telemetryRecent",
    // Neural firing (fourth mode CAP-114): firing page after a cursor (read) and the capture switch.
    "firingRecent",
    "firingCapture",
    "meshSkillPreview",
    "meshSkillApprove",
    // Desktop parity part 2 (owner 2026-12-01): peer swarm settings, consent, kill switch and fetch (SWM-5/SWM-9).
    "swarmStatus",
    "swarmSettingsGet",
    "swarmSettingsSet",
    "swarmKill",
    "swarmFetch",
    // SWM-10: the peer list (no addresses).
    "swarmPeers",
    // SWM-11: a shared model split between this computer and peer stages.
    "swarmGenerate",
    // CSH-10/11: community packages.
    "shareStatus",
    "shareSeed",
    "shareFetch",
    "shareSearch",
    "shareManifest",
    "shareFit",
    "shareFitHash",
    // CSH-28: read the signed test records of an item.
    "shareProof",
    // CSH-47: what a newer version of an installed item changes.
    "shareChanges",
    // CSH-46/48: installed community items: list them, use one, stop using it, remove it.
    "shareInstalled",
    "shareUse",
    "shareStopUse",
    "shareRemove",
    // CSH-54/57: trusted publisher keys and what this computer knows about one key.
    "sharePublishers",
    "sharePublisherSet",
    "sharePublisher",
    // CSH-50: votes: what is known here, asking the hub, sending one.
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
    // NBS-47: read-only pick of the smallest installed model that meets a minimum score here.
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
    // P2P porting plan Phase A/D: owner-local P2P-AI control routes (reads and checks only, nothing is written).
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
    // Phase 10: share local MCP tools into a P2P-AI project (tool share connector).
    "toolShareStatus",
    "toolShareLocalTools",
    "toolShareStart",
    "toolShareStop",
    "toolShareDecide",
    // Big-model slices (plan, run, fuse), GPU single-tensor offload, `.nxu` sign/pack/unpack, music and speech
    // streams; long work runs as runtime tasks the window polls and can cancel.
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
    // Studio recipes and the memory plan (LTX-D1, LTX-E7).
    "mediaRecipes",
    "mediaTurnQueue",
    "mediaTurnGet",
    "mediaPlan",
    "generatorsGet",
    // Studio's stored files (LTX-D2).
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
    // UIX-38: does a file from this computer carry an AI-generated mark?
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
    // Network training and adapter generations (NT-09): inbox status, per-model switch, generations list and changes.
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
];

/// Proxy actions that change state or run code: confirmed natively and audited.
pub const SENSITIVE_PROXY_ACTIONS: [&str; 17] = [
    "statePrune",
    "memoriesDelete",
    "failuresClear",
    "toolsExecute",
    "workflowsExecute",
    "configSet",
    "configReset",
    "sessionRootSet",
    // Replaces the 9router routing config: which models and clouds receive prompts.
    "r9ConfigSet",
    // Creates an engagement on the developer's own ARTEX (an outbound call driving an offensive-security tool).
    "artexCreateEngagement",
    "r9PoolApply",
    "r9PoolRelease",
    "r9BenchStart",
    "workflowV1Submit",
    "workflowV1Cancel",
    "workflowV1Approve",
    "workflowV1Verify",
];

/// Runtime actions that change state: confirmed natively and audited.
pub const SENSITIVE_RUNTIME_ACTIONS: [&str; 97] = [
    "safeguardsToggle",
    // Switching a media safety rule off or on: confirmed natively and written to the activity log.
    "mediaSafeguardsToggle",
    "safeguardsProfile",
    "governorSet",
    // P2P porting B2: a node setup and a node that serves other people.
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
    "retrievalModelDefaultsSet",
    "directLoadSet",
    "loraTrain",
    "adapterSet",
    "adapterLibraryAdd",
    "growStart",
    "passiveSet",
    "aggregateStart",
    // Changing a gate or expert mass changes every later answer of that model.
    "neuroSet",
    // Deleting the diagnostics log cannot be undone.
    "diagnosticsDelete",
    // Turning the peer swarm on (or widening who may use this machine) changes what it exposes to the internet;
    // a fetch downloads a model from peers into the models folder. Turning it off (swarmKill) needs no dialog.
    "swarmSettingsSet",
    "swarmFetch",
    // SWM-11: a split run sends the prompt's residuals to the stage peers.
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
    // trusted key only filters the search and gives notices.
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
    // Long, heavy local work: a slice run fills RAM, a fuse writes a new model, a GPU benchmark loads a model twice,
    // signing uses this computer's key.
    "sliceRunStart",
    "sliceFuseStart",
    // GPU safety (2026-12-01): any GPU may be drawing the screen, so GPU work is confirmed first.
    "gpuCheckStart",
    "gpuBenchStart",
    "nxuSignStart",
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
    // NT-09: network training takes updates from strangers (and with publish shares this model's); enabling,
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
    // Remote hands: "away" lets a provider on this computer accept remote tasks again; "here" only stops them.
    "handsPresenceAway",
    // NXDB: turning it on, binding stores to models or changing the store list changes what chats are given as context.
    "nxdbConfigSet",
    // Ecosystem sensitive actions: UACL Master Gateway opt-in, CCPA/GDPR broker opt-out drafts, and spawning/delegating bot workstations.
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

/// Named slots of the encrypted vault.
pub const VAULT_NAMES: [&str; 5] = [
    "conversations",
    "ledger",
    "workflows",
    "prompts",
    "projects",
];

/// Largest value one vault slot holds (bytes of JSON text).
pub const MAX_VAULT_BYTES: usize = 8 * 1024 * 1024;
