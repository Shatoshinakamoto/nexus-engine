/**
 * File: claude-ui/src/bridge/hub-types.ts
 * Purpose: the bridge contract for LM Studio-style model management (plan rows NTI-31..34, 36, 37 of
 *          docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): Hugging Face Discover, the download manager, the curated
 *          shelf, per-model load settings with load / eject / TTL, the status bar readout and "Add to NEXUS" links.
 *          The privileged side is claude-rust/core/src/hub_bridge.rs; the mock is bridge/mockHub.ts.
 * Inputs/outputs: types only.
 * Security: the window never sends file lists, hashes or paths for a download (only a variant id or a shelf id; the
 *           shell rebuilds the list from the Hub), and a link read never saves anything (CWE-20, CWE-352).
 * Dependencies: none.
 */

/** A failure envelope (same shape as the other bridge methods). */
export type HubFail = { ok: false; error: string; code?: string; declined?: boolean };

/**
 * Fit of a model on this computer with the nexus-fit formula: on the file size (basis "file-size"), or from the
 * GGUF header on the NEXUS layout with the KV cache at `ctx` (basis "gguf-header", NTI-97).
 */
export interface HubFit {
  verdict: "fits" | "tight" | "wont-fit";
  badge: string;
  basis: "file-size" | "gguf-header";
  ctx: number;
}

/** Header facts behind an exact fit (NTI-97). */
export interface HubHeaderFacts {
  arch: string;
  params: number;
  residentBytes: number;
  kvBytesPerToken: number;
  kvBytesAtCtx: number;
  headerBytesRead: number;
}

/** One search row. */
/** NTI-118: where a model comes from. Discover searches Hugging Face and ModelScope; others arrive in later rows. */
/** NTI-124: "localai" is a search-only source (an offline collection whose rows open on Hugging Face). */
export type HubSource = "huggingface" | "modelscope" | "dockerhub" | "ollama" | "civitai" | "localai" | "cloud" | "kaggle";

export interface HubSearchItem {
  id: string;
  /** NTI-118: the source the row came from (absent = Hugging Face). */
  source?: HubSource;
  author: string;
  likes: number;
  downloads: number;
  updatedAt: string;
  task: string;
  gated: boolean;
  formats: string[];
  license: string;
  url: string;
  /** NTI-127: parameter count, when the source reports it. */
  params?: number | null;
  contextLength?: number | null;
  architecture?: string;
  /** Every task a ModelScope repository lists (a task filter matches any of them). */
  tasks?: string[];
  /** NTI-127: estimated Q4 file size and the fit verdict from it (null when unknown). */
  estQ4Bytes?: number | null;
  fit?: "fits" | "tight" | "wont-fit" | null;
  /** NTI-124: rows from a curated collection: its name, the entry id, the pinned commit and the picked file. */
  collection?: string;
  name?: string;
  revision?: string;
  file?: string;
  description?: string;
  /** Real download size (collections); the fit badge then uses it instead of the Q4 estimate. */
  sizeBytes?: number;
  /** NTI-125: Cloud rows (OpenRouter catalog): price per million tokens (null = unknown or variable), kinds of input
   *  and output, tool and reasoning support, and the Hugging Face repository of open weights. */
  pricePromptPerM?: number | null;
  priceCompletionPerM?: number | null;
  inputs?: string[];
  outputs?: string[];
  tools?: boolean;
  reasoning?: boolean;
  openWeight?: boolean;
  hfRepo?: string | null;
  /** NTI-123: Kaggle rows (search and link-out only): every licence and framework the variations list, the GGUF
   *  variations with their sizes, and whether NEXUS can download it (always false: Kaggle publishes no SHA-256). */
  licences?: string[];
  frameworks?: string[];
  gguf?: { variation: string; bytes: number }[];
  downloadable?: boolean;
}

/** NTI-125: the Connection a Cloud row is used through (prefilled on the Connections page, saved only after the
 *  native confirmation there). */
export interface CloudConnectionPreset {
  name: string;
  baseUrl: string;
  keyName: string;
  model?: string;
}

/** Repository details. */
export interface HubRepoInfo {
  id: string;
  likes: number;
  downloads: number;
  updatedAt: string;
  task: string;
  gated: boolean;
  license: string;
  /** LTX-E26: the registry's sentence about a revenue or user limit of this licence; empty when there is none. */
  licenceNotice?: string;
  baseModel: string | null;
  commit: string | null;
  url: string;
}

/** One file of a variant. */
export interface HubVariantFile {
  path: string;
  size: number;
  sha256: string | null;
}

/** One download option ("Choose a download option"). */
export interface HubVariant {
  id: string;
  label: string;
  kind: "gguf" | "safetensors" | "nxm" | "pickle";
  name: string;
  sizeBytes: number;
  files: HubVariantFile[];
  projectors?: HubVariantFile[];
  loadable: boolean;
  note: string | null;
  fit: HubFit | null;
  recommended: boolean;
}

/** System memory / CPU reading (status bar, NTI-36). */
export interface SystemStats {
  memTotal: number | null;
  memAvailable: number | null;
  cpuPercent: number | null;
  cores: number;
}

/** One download job (NTI-32). */
export interface HubJob {
  id: string;
  repo: string;
  /** NTI-118: the job's source (absent = Hugging Face). */
  source?: string;
  revision: string;
  label: string;
  state: "queued" | "running" | "paused" | "failed" | "done" | "cancelled";
  doneBytes: number;
  totalBytes: number;
  files: { path: string; size: number; sha256: string | null; verified: boolean }[];
  error: string | null;
  mismatch: boolean;
  resumes: number;
  restarts: number;
}

/** One curated shelf entry (NTI-33). */
export interface ShelfEntry {
  id: string;
  repo: string;
  revision: string;
  label: string;
  task: "chat" | "code" | "embedding" | string;
  family: string;
  paramsB: number;
  license: string;
  why: string;
  sizeBytes: number;
  fileCount: number;
  fit: HubFit | null;
}

/** One model that the Studio page needs (UIX-25). */
export interface StudioModel {
  id: string;
  group: "pictures" | "music" | "speech" | string;
  title: string;
  why: string;
  license: string;
  /** What the licence asks, in plain words; null when it asks nothing of the person who runs the model. */
  terms: string | null;
  sizeBytes: number;
  /** Folder below the runtime's models folder. */
  folder: string;
  repos: string[];
  /** Web page of the model, with its licence. */
  page: string;
  installed: boolean;
}

/** Per-model load settings (NTI-34). */
export interface ModelLoadSettings {
  contextLength?: number;
  ttlSeconds?: number;
  temperature?: number;
  topP?: number;
  systemPrompt?: string;
}

/** A local connector draft read from an "Add to NEXUS" link (NTI-37). */
export interface LinkDraft {
  id: string;
  name: string;
  argv: string[];
  env: { var: string; key: string }[];
  folders: string[];
  network: boolean;
}

/** NTI-116: search options besides the words. An empty text with `author` lists that publisher's models. */
export interface HubSearchOpts {
  /** NTI-118: which catalog to search (default Hugging Face). */
  source?: HubSource;
  author?: string;
  capability?: "" | "vision" | "embedding" | "tools" | "reasoning" | "rerank" | "speech-to-text" | "text-to-speech" | "image" | "video";
  /** NTI-127: accepted licence ids (from hub.licences); rows with other or unknown licences are hidden. */
  licences?: string[];
  /** NTI-127: only licences that allow commercial use. */
  commercial?: boolean;
  /** NTI-127: leave out gated (login) repositories. */
  ungated?: boolean;
  /** NTI-127: parameter range in billions. */
  paramsMin?: number;
  paramsMax?: number;
  /** NTI-127: "fits" keeps rows that fit this PC at Q4; "tight" also keeps tight fits. */
  fits?: "" | "fits" | "tight";
  /** NTI-125 (Cloud tab): only open-weight models / only free ones. */
  openWeight?: boolean;
  free?: boolean;
}

/** NTI-127: one licence of the NEXUS licence registry. */
export interface HubLicence {
  id: string;
  spdx: string;
  flags: string[];
  commercial: boolean;
  /** LTX-E26: one sentence to read before accepting it (a revenue or user limit); empty when there is none. */
  notice?: string;
}

/** NTI-117: what NEXUS read from a model.yaml file (claude-rust/core/src/model_yaml.rs). */
export interface ModelYamlSummary {
  ok: true;
  model: string;
  description: string;
  sources: { key: string; repo: string; url: string }[];
  /** Set when `base` names another virtual model (it lives in LM Studio's Hub, which NEXUS does not read). */
  indirectBase: string | null;
  metadata: {
    domain: string;
    architectures: string[];
    formats: string[];
    params: string[];
    minMemoryBytes: number | null;
    contextLengths: number[];
    toolUse: boolean | string | null;
    vision: boolean | string | null;
  };
  settings: Partial<Record<"temperature" | "topP" | "topK" | "minP" | "repeatPenalty", number>>;
  ignored: string[];
}

/** The service that holds a loaded model. */
export type LoadedSource = "runtime" | "ollama";

/** One entry of `models.loaded` (Ollama `/api/ps` shape plus the runtime's own fields, which Ollama does not send). */
export interface LoadedReplyModel {
  name: string;
  size?: number;
  size_vram?: number;
  expires_at?: string;
  /** Set by the shell, never by the service. */
  nexus_source?: LoadedSource;
  /** Every name the model lists use for it (`foo`, `foo.nxm`, `llama3.2:latest`). */
  nexus_names?: string[];
  /** `text`, `image`, `music`, `speech` or `speech-to-text`. */
  nexus_kind?: string;
  nexus_in_use?: boolean;
  nexus_idle_secs?: number;
  nexus_memory?: { estimated_bytes?: number; private_bytes?: number };
}

/** The data of `models.loaded` (claude-rust/core/src/loaded_models.rs). */
export interface LoadedReply {
  models: LoadedReplyModel[];
  nexus_memory?: { budget_bytes?: number | null; total_bytes?: number; available_bytes?: number; process_bytes?: number | null } | null;
  nexus_sources?: Partial<Record<LoadedSource, { state: "ok" | "off" | "error"; error?: string }>>;
}

/** The hub-related parts of the bridge. */
export interface HubBridgeParts {
  hub: {
    /** Keywords search the Hub; an exact `owner/repo` or a pasted address returns `open` instead of items. */
    search(text: string, format?: string, sort?: string, opts?: HubSearchOpts): Promise<{ ok: true; items: HubSearchItem[]; hidden?: number; lockedHidden?: number; connection?: CloudConnectionPreset; open?: { source?: HubSource; repo: string; revision: string; file: string | null } } | HubFail>;
    repo(repo: string, revision?: string, source?: HubSource): Promise<{ ok: true; repo: HubRepoInfo; revision?: string; variants: HubVariant[]; memory?: SystemStats; note?: string } | HubFail>;
    card(repo: string, revision?: string, source?: HubSource): Promise<{ ok: true; text: string } | HubFail>;
    /** Asks natively, then queues. Pass a variant id of `repo`, a shelf id, or a Studio model id (UIX-25). */
    download(req: { repo: string; revision: string; variant: string; source?: HubSource } | { shelf: string } | { studio: string; acceptLicence: boolean }): Promise<{ ok: true; id: string } | HubFail>;
    downloads(): Promise<{ ok: true; jobs: HubJob[] } | HubFail>;
    control(id: string, action: "pause" | "resume" | "retry" | "cancel" | "remove"): Promise<{ ok: true } | HubFail>;
    /** NTI-97: exact fit from the variant's GGUF header at `contextLength` (header bytes only are read). */
    fit(repo: string, revision: string, variant: string, contextLength: number, source?: HubSource): Promise<{ ok: true; fit: HubFit | null; facts: HubHeaderFacts } | HubFail>;
    /** NTI-116: one-click publisher picks (fixed list; works offline). */
    /** NTI-127: the licence registry for the licence picker (works offline). */
    licences(): Promise<{ ok: true; licences: HubLicence[] } | HubFail>;
    publishers(): Promise<{ ok: true; publishers: { name: string; about: string }[] } | HubFail>;
    /** NTI-117: reads a model.yaml text (nothing fetched or saved). */
    modelYaml(text: string): Promise<ModelYamlSummary | HubFail>;
    shelf(): Promise<{ ok: true; studio?: StudioModel[]; entries: ShelfEntry[]; packs: { memoryGiB: number; title: string; entries: string[] }[]; recommended: string[]; memory: { total: number | null; available: number | null } } | HubFail>;
  };
  modelPrefs: {
    get(): Promise<{ ok: true; models: Record<string, ModelLoadSettings> } | HubFail>;
    /** `{}` clears the model's settings. */
    set(model: string, settings: ModelLoadSettings): Promise<{ ok: true; settings: ModelLoadSettings } | HubFail>;
  };
  runtimeModels: {
    load(model: string): Promise<{ ok: true; data: unknown } | HubFail>;
    /** Unloads now. `source` is the service that holds the model (from `loaded()`); the runtime when left out. */
    eject(model: string, source?: LoadedSource): Promise<{ ok: true; data: unknown } | HubFail>;
    /** Everything in memory now: the runtime's models and media engines, and Ollama's models. Read it with
     *  lib/loadedModels `parseLoaded`. */
    loaded(): Promise<{ ok: true; data: LoadedReply } | HubFail>;
    estimate(path: string, contextLength?: number): Promise<{ ok: true; data: unknown } | HubFail>;
    /** NTI-128: native file dialog, then a native confirmation, then copy / hard link / move into
     *  `<models>/imported/<publisher>/<model>/`. The window names only the mode and optional names. */
    importFiles(mode: ImportMode, publisher?: string, model?: string): Promise<ImportResult | HubFail>;
  };
  system: {
    stats(): Promise<SystemStats>;
  };
}

/** How `models.import` brings a file in (NTI-128). */
export type ImportMode = "copy" | "link" | "move";

/** The answer of `models.import`: files imported and files skipped with a reason. */
export interface ImportResult {
  ok: true;
  cancelled?: boolean;
  imported: { name: string; dest: string; repo: string; format: "gguf" | "safetensors"; size: number; sha256: string | null }[];
  skipped: { name: string; reason: string }[];
}
