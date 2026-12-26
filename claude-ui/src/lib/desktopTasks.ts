/**
 * File: claude-ui/src/lib/desktopTasks.ts
 * Purpose: Form checks, request bodies and small helpers for the tools that were command-line only until 2026-12-01
 *          (owner request, thread "Bring command-line-only tools into the desktop app"): the peer swarm switches and
 *          fetch, big-model slice plan/run/fuse, single-tensor GPU offload, `.nxu` sign/pack/unpack, and the music and
 *          speech streams. It also turns streamed 16-bit PCM chunks into a playable WAV file.
 * Inputs: form values typed by the person; task views from `GET /v1/nexus/tasks/:id` (runtime JSON).
 * Outputs: request bodies with only the documented keys; readable problems (or `null` when a form is fine); WAV bytes.
 * Security: allow-listed values and ranges mirror the runtime's own checks (crates/nexus-runtime/src/server/
 *           desktop_task_routes.rs, swarm_api.rs, swarm_node.rs) so a bad value is caught before a confirmation dialog
 *           (CWE-20); paths must be absolute and `..`-free (CWE-22; the runtime also refuses links); output names are
 *           one plain path segment. Base64 decoding uses `atob` on runtime data only and never evaluates it (CWE-94).
 *           Nothing here touches the network. The runtime checks every value again (defence in depth).
 * Dependencies: none.
 */

/** A path the runtime will accept as an input file: absolute (POSIX or Windows drive), no `..` segment, short. */
export function absPath(p: string): boolean {
  const t = p.trim();
  if (!t || t.length > 4096 || t.includes("\0")) return false;
  const abs = t.startsWith("/") || /^[A-Za-z]:[\\/]/.test(t);
  return abs && !t.split(/[\\/]/).includes("..");
}

/** Same rule as the runtime's `valid_output_name`: one plain segment, 1-100 chars, starts with a letter or digit. */
export function outputName(n: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/.test(n) && !n.includes("..");
}

/** Whole number in [min, max] typed in a field, or null. */
export function intIn(v: string, min: number, max: number): number | null {
  const t = v.trim();
  if (!/^\d+$/.test(t)) return null;
  const n = Number(t);
  return Number.isSafeInteger(n) && n >= min && n <= max ? n : null;
}

/** Number in [min, max] typed in a field, or null. */
export function numIn(v: string, min: number, max: number): number | null {
  const t = v.trim();
  if (!/^-?\d+(\.\d+)?$/.test(t)) return null;
  const n = Number(t);
  return Number.isFinite(n) && n >= min && n <= max ? n : null;
}

// ---------------------------------------------------------------------------------------------------------------------
// Peer swarm (SWM-5 settings, SWM-9 fetch)
// ---------------------------------------------------------------------------------------------------------------------

/** The swarm settings the runtime shows (`GET /v1/nexus/swarm/settings`). */
export interface SwarmSettings {
  enabled: boolean;
  consent_accepted_version: number;
  lan_listen: boolean;
  seed: boolean;
  share_nxn: boolean;
  share_nxu: boolean;
  /** DIAG-6: share a redacted public diagnostics summary (absent on older runtimes). */
  share_diag?: boolean;
  /** CSH-10: seed and fetch community packages (absent on older runtimes). */
  share_community?: boolean;
  /** CSH-20: allow public IPFS for community packages (absent on older runtimes). */
  share_ipfs?: boolean;
  /** NBS-34: share benchmark records with peers (absent on older runtimes). */
  share_bench?: boolean;
  /** DST-9: share training records with peers (absent on older runtimes). */
  share_distil?: boolean;
  inference: { enabled: boolean; peers: "trusted" | "all" };
  training: { enabled: boolean; peers: "trusted" | "all" };
  stun_servers: string[];
  rendezvous: string[];
  trusted_peers_count: number;
  port: number;
  max_disk_mb: number;
  max_upload_kbps: number;
  /** NTI-106 / CCR-2: swarm grant switches and pinned issuer counts (keys stay CLI-pinned). */
  grants?: {
    accept: boolean;
    own_peering: boolean;
    require_pq: boolean;
    issuers_count: number;
    pq_issuers_count: number;
  };
}

/** The switches the desktop may change (the runtime refuses any other key). */
export type SwarmSwitch =
  | "lan_listen"
  | "seed"
  | "share_nxn"
  | "share_nxu"
  | "share_diag"
  | "share_community"
  | "share_ipfs"
  | "share_bench"
  | "share_distil"
  | "inference_enabled"
  | "training_enabled"
  | "grants_accept"
  | "grants_own_peering"
  | "grants_require_pq";
export type SwarmScope = "inference_peers" | "training_peers";

/**
 * Body for turning the swarm on. The consent version shown to the person must be sent with it (SWM-D3).
 * @param consentVersion the `consent.version` the page showed.
 */
export function swarmEnableBody(consentVersion: number): { enabled: true; accept_consent: number } {
  return { enabled: true, accept_consent: consentVersion };
}

/** Body for one switch or scope change. Scopes are allow-listed to the two values the runtime knows. */
export function swarmChangeBody(key: SwarmSwitch | SwarmScope, value: boolean | "trusted" | "all"): Record<string, boolean | string> | null {
  if (key === "inference_peers" || key === "training_peers") {
    return value === "trusted" || value === "all" ? { [key]: value } : null;
  }
  return typeof value === "boolean" ? { [key]: value } : null;
}

/**
 * True when the saved switches refuse every swarm grant because post-quantum signatures are required and no ML-DSA-65
 * issuer key is pinned. The runtime decides the refusal (`grant::verify_with_policy`); this only lets the page say why.
 */
export function grantsPqPinMissing(grants: SwarmSettings["grants"]): boolean {
  return grants?.require_pq === true && grants.pq_issuers_count === 0;
}

/** Checks a fetch: a 64-hex swarm id and 1-16 plain file names (the runtime's `parse_fetch`). */
export function swarmFetchProblem(swarm: string, names: string): string | null {
  if (!/^[0-9a-f]{64}$/.test(swarm.trim())) return "The swarm id is 64 lowercase hex characters.";
  const list = fetchNames(names);
  if (list.length < 1 || list.length > 16) return "List 1 to 16 file names, one per line.";
  if (list.some((n) => n.length > 200 || /[\\/]/.test(n) || n.startsWith("."))) return "File names must be plain names (no folders, not starting with a dot).";
  return null;
}

/** What the person fills in to run a shared model split across peers (SWM-11). */
export interface SwarmGenerateForm {
  model: string;
  prompt: string;
  stages: number;
  maxTokens: number;
  /** 0 = greedy. */
  temperature: number;
  seed: number;
}

/**
 * Checks a split-generation form against the runtime's own limits (`parse_stage_generate`): a plain `.gguf` file
 * name in the models folder, 1 to 16 KiB of prompt, 1 to 4 peer stages, 1 to 256 tokens, temperature 0 to 2, a
 * whole non-negative seed. Returns a plain sentence, or null when the form can be sent.
 *
 * Security: the same allow-list as the runtime (no folders, no leading dot: CWE-22); the runtime checks again.
 */
export function swarmGenerateProblem(f: SwarmGenerateForm): string | null {
  const m = f.model.trim();
  if (!m || m.length > 200 || /[\\/]/.test(m) || m.startsWith(".") || !m.endsWith(".gguf")) return "The model is a .gguf file name in your models folder (no folders).";
  const bytes = new TextEncoder().encode(f.prompt).length;
  if (bytes < 1 || bytes > 16 * 1024) return "Write a message of up to 16 KiB.";
  if (!Number.isInteger(f.stages) || f.stages < 1 || f.stages > 4) return "Use 1 to 4 peer stages.";
  if (!Number.isInteger(f.maxTokens) || f.maxTokens < 1 || f.maxTokens > 256) return "Ask for 1 to 256 tokens.";
  if (!Number.isFinite(f.temperature) || f.temperature < 0 || f.temperature > 2) return "Temperature is 0 (most likely word) to 2.";
  if (!Number.isSafeInteger(f.seed) || f.seed < 0) return "The seed is a whole number, 0 or more.";
  return null;
}

/** The request body for `swarmGenerate`: the message goes through the model's chat template. */
export function swarmGenerateBody(f: SwarmGenerateForm): Record<string, unknown> {
  return {
    model: f.model.trim(),
    messages: [{ role: "user", content: f.prompt }],
    stages: f.stages,
    max_tokens: f.maxTokens,
    temperature: f.temperature,
    seed: f.seed,
  };
}

/** The parts of a split-generation answer the window shows (plan rows never carry peer addresses). */
export interface SwarmGenerateResult {
  text: string;
  seconds: number;
  finish: string;
  plan: { layers: [number, number]; where: "here" | "peer" }[];
}

/** Reads a `swarmGenerate` answer defensively (the runtime is trusted, the shape is still checked). */
export function swarmGenerateResult(v: unknown): SwarmGenerateResult | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  if (o.ok !== true || typeof o.text !== "string") return null;
  const plan = Array.isArray(o.plan)
    ? o.plan
        .filter((r): r is { layers: [number, number]; where: "here" | "peer" } => {
          const x = r as { layers?: unknown; where?: unknown };
          return Array.isArray(x.layers) && x.layers.length === 2 && x.layers.every((n) => Number.isInteger(n)) && (x.where === "here" || x.where === "peer");
        })
        .slice(0, 8)
    : [];
  return {
    text: o.text.slice(0, 64 * 1024),
    seconds: typeof o.seconds === "number" && Number.isFinite(o.seconds) ? o.seconds : 0,
    finish: o.finish_reason === "length" ? "length" : "stop",
    plan,
  };
}

/** One row of the desktop peer list (SWM-10). */
export interface PeerRow {
  /** First 16 hex characters of the node id, then an ellipsis. */
  short: string;
  nodeId: string;
  where: "this network" | "internet";
  swarms: number;
  caps: string[];
  expiresIn: string;
}

/** Most rows shown (the runtime sends at most 200). */
export const MAX_PEER_ROWS = 200;

/**
 * Rows for `GET /v1/nexus/swarm/peers`. Untrusted runtime JSON: only 64-hex node ids are shown, capability names must
 * look like the closed set's names (lowercase words and dots), and lists are capped (CWE-20, CWE-400). Never shows
 * addresses (the runtime sends none, CWE-200).
 */
export function peerRows(answer: unknown): PeerRow[] {
  const peers = (answer as { peers?: unknown } | null)?.peers;
  if (!Array.isArray(peers)) return [];
  const rows: PeerRow[] = [];
  for (const p of peers.slice(0, MAX_PEER_ROWS)) {
    const o = p as { node_id?: unknown; lan?: unknown; models?: unknown; expires_in_s?: unknown };
    if (typeof o?.node_id !== "string" || !/^[0-9a-f]{64}$/.test(o.node_id)) continue;
    const models = Array.isArray(o.models) ? o.models.slice(0, 64) : [];
    const caps = new Set<string>();
    for (const m of models) {
      const list = (m as { caps?: unknown })?.caps;
      if (Array.isArray(list)) for (const c of list.slice(0, 16)) if (typeof c === "string" && /^[a-z][a-z0-9_.]{0,40}$/.test(c)) caps.add(c);
    }
    const secs = typeof o.expires_in_s === "number" && Number.isFinite(o.expires_in_s) ? Math.max(0, Math.floor(o.expires_in_s)) : 0;
    rows.push({
      short: `${o.node_id.slice(0, 16)}…`,
      nodeId: o.node_id,
      where: o.lan === true ? "this network" : "internet",
      swarms: models.length,
      caps: [...caps].sort(),
      expiresIn: secs >= 60 ? `${Math.floor(secs / 60)} min` : `${secs} s`,
    });
  }
  return rows;
}

/** File names from a text box, one per line. */
export function fetchNames(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
}

// ---------------------------------------------------------------------------------------------------------------------
// Big models: slices
// ---------------------------------------------------------------------------------------------------------------------

/** A GGUF input as the big-model tools accept it (the runtime also takes extensionless Ollama blobs). */
export function ggufPath(p: string): boolean {
  return absPath(p) && (/\.gguf$/i.test(p.trim()) || /[\\/]sha256-[0-9a-f]{64}$/.test(p.trim()));
}

export interface SliceRunForm {
  model: string;
  /** Empty means automatic (a fraction of free RAM). */
  budgetMib: string;
  workers: string;
  sweeps: string;
  minFreeMib: string;
  limitSlices: string;
}

/** Problem with a slice-run form, or null. */
export function sliceRunProblem(f: SliceRunForm): string | null {
  if (!ggufPath(f.model)) return "Choose a .gguf model by its full path (the first shard of a split model).";
  if (f.budgetMib.trim() && intIn(f.budgetMib, 64, 1_048_576) === null) return "RAM budget is 64 to 1048576 MiB, or empty for automatic.";
  if (intIn(f.workers, 1, 16) === null) return "Workers are 1 to 16.";
  if (intIn(f.sweeps, 1, 4) === null) return "Sweeps are 1 to 4.";
  if (intIn(f.minFreeMib, 0, 1_048_576) === null) return "RAM kept free is 0 to 1048576 MiB.";
  if (f.limitSlices.trim() && intIn(f.limitSlices, 1, 1_000_000) === null) return "Slice limit is a whole number, or empty.";
  return null;
}

/** `sliceRunStart` body (call only after `sliceRunProblem` returned null). */
export function sliceRunBody(f: SliceRunForm): Record<string, unknown> {
  const b: Record<string, unknown> = {
    model: f.model.trim(),
    workers: intIn(f.workers, 1, 16),
    sweeps: intIn(f.sweeps, 1, 4),
    min_free_mib: intIn(f.minFreeMib, 0, 1_048_576),
  };
  if (f.budgetMib.trim()) b.budget_mib = intIn(f.budgetMib, 64, 1_048_576);
  if (f.limitSlices.trim()) b.limit_slices = intIn(f.limitSlices, 1, 1_000_000);
  return b;
}

export interface SliceFuseForm {
  a: string;
  b: string;
  output: string;
  method: "linear" | "slerp";
  t: string;
  outType: "q8_0" | "q4_0" | "f16";
  workers: string;
}

/** Problem with a slice-fuse form, or null. */
export function sliceFuseProblem(f: SliceFuseForm): string | null {
  if (!ggufPath(f.a) || !ggufPath(f.b)) return "Choose both .gguf models by their full paths.";
  if (!outputName(f.output)) return "Output name: letters, digits, '.', '_' and '-' (starting with a letter or digit).";
  if (numIn(f.t, 0, 1) === null) return "The weight toward B is 0 to 1.";
  if (intIn(f.workers, 1, 16) === null) return "Workers are 1 to 16.";
  return null;
}

/** `sliceFuseStart` body; `confirmed` is set because the shell shows its own native confirmation first. */
export function sliceFuseBody(f: SliceFuseForm): Record<string, unknown> {
  return {
    a: f.a.trim(),
    b: f.b.trim(),
    output_name: f.output.trim(),
    method: f.method,
    t: numIn(f.t, 0, 1),
    out_type: f.outType,
    workers: intIn(f.workers, 1, 16),
    confirmed: true,
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// GPU single-tensor offload
// ---------------------------------------------------------------------------------------------------------------------

export interface GpuBenchForm {
  model: string;
  tensor: string;
  adapter: string;
  bufferMb: string;
  tokens: string;
  prompt: string;
}

/** Problem with a GPU benchmark form, or null. */
export function gpuBenchProblem(f: GpuBenchForm): string | null {
  if (!f.model.trim()) return "Choose a .nexus model.";
  if (!f.tensor.trim() || f.tensor.length > 256) return "Choose a Q8_0 tensor (load the list first).";
  if (intIn(f.adapter, 0, 63) === null) return "Choose a GPU adapter (run the GPU check first).";
  if (intIn(f.bufferMb, 1, 65_536) === null) return "GPU buffer budget is 1 to 65536 MiB.";
  if (intIn(f.tokens, 1, 128) === null) return "Tokens are 1 to 128.";
  if (!f.prompt.trim() || f.prompt.length > 2000) return "The prompt is 1 to 2000 characters.";
  return null;
}

export function gpuBenchBody(f: GpuBenchForm): Record<string, unknown> {
  return {
    model: f.model.trim(),
    tensor: f.tensor.trim(),
    adapter: intIn(f.adapter, 0, 63),
    buffer_mb: intIn(f.bufferMb, 1, 65_536),
    tokens: intIn(f.tokens, 1, 128),
    prompt: f.prompt,
    // The shell shows a native confirmation (GPU safety: the GPU may draw the screen) before this reaches the runtime.
    confirmed: true,
  };
}

// ---------------------------------------------------------------------------------------------------------------------
// `.nxu` sign / pack / unpack
// ---------------------------------------------------------------------------------------------------------------------

export interface NxuSignForm {
  adapter: string;
  base: string;
  arch: string;
  alpha: string;
  rows: string;
  steps: string;
  days: string;
  output: string;
}

export function nxuSignProblem(f: NxuSignForm): string | null {
  if (!absPath(f.adapter) || !/\.safetensors$/i.test(f.adapter.trim())) return "Adapter: the full path of a .safetensors LoRA adapter.";
  if (!absPath(f.base) || !/\.safetensors$/i.test(f.base.trim())) return "Base: the full path of the .safetensors model the adapter was trained on.";
  if (!/^[a-z0-9._-]{1,32}$/.test(f.arch.trim())) return "Family id: lowercase letters, digits, '.', '_' or '-' (1-32).";
  const alpha = numIn(f.alpha, 0, 1000);
  if (alpha === null || alpha <= 0) return "Alpha is above 0, at most 1000.";
  if (intIn(f.rows, 0, 2 ** 40) === null || intIn(f.steps, 0, 2 ** 40) === null) return "Rows and steps are whole numbers.";
  if (intIn(f.days, 1, 30) === null) return "Valid for 1 to 30 days.";
  if (!outputName(f.output)) return "Output name: letters, digits, '.', '_' and '-'.";
  return null;
}

export function nxuSignBody(f: NxuSignForm): Record<string, unknown> {
  return {
    adapter: f.adapter.trim(),
    base: f.base.trim(),
    arch: f.arch.trim(),
    alpha: numIn(f.alpha, 0, 1000),
    rows: intIn(f.rows, 0, 2 ** 40),
    steps: intIn(f.steps, 0, 2 ** 40),
    lifetime_days: intIn(f.days, 1, 30),
    output_name: f.output.trim(),
    confirmed: true,
  };
}

/** Problem with a pack (`ext` "nxu") or unpack (`ext` "nxz") form, or null. */
export function nxuWireProblem(file: string, against: string, output: string, ext: "nxu" | "nxz"): string | null {
  if (!absPath(file) || !new RegExp(`\\.${ext}$`, "i").test(file.trim())) return `The input is the full path of a .${ext} file.`;
  if (against.trim() && (!absPath(against) || !/\.nxu$/i.test(against.trim()))) return "The previous update is the full path of a .nxu file, or empty.";
  if (!outputName(output)) return "Output name: letters, digits, '.', '_' and '-'.";
  return null;
}

export function nxuWireBody(file: string, against: string, output: string, stride?: 1 | 2 | 4): Record<string, unknown> {
  const b: Record<string, unknown> = { file: file.trim(), output_name: output.trim() };
  if (against.trim()) b.against = against.trim();
  if (stride !== undefined) b.stride = stride;
  return b;
}

// ---------------------------------------------------------------------------------------------------------------------
// Music and speech
// ---------------------------------------------------------------------------------------------------------------------

/** Problem with a music request (MusicGen small; the runtime caps the length too). */
export function musicProblem(prompt: string, seconds: string): string | null {
  if (!prompt.trim() || prompt.length > 1000) return "Describe the music in 1 to 1000 characters.";
  if (numIn(seconds, 1, 30) === null) return "Length is 1 to 30 seconds.";
  return null;
}

/** Problem with a speech request (Parler-TTS tiny: 1-600 characters, voice description at most 300). */
/** Speech engines the runtime offers (OGEC-6c): the fast built-in voice, or Parler with a described voice. */
export type SpeechEngine = "vits" | "parler";

/**
 * What is wrong with a speech request, or null. Mirrors the runtime's checks (ogec_speech.rs) so the button can say
 * why before anything is sent; the runtime checks again (CWE-20).
 * @param speed only for the fast voice: a number 0.5..=2 as text ("" means normal speed).
 */
export function speechProblem(text: string, voice: string, engine: SpeechEngine = "parler", speed = ""): string | null {
  if (!text.trim() || text.length > 600) return "The text to speak is 1 to 600 characters.";
  if (engine === "parler" && voice.length > 300) return "The voice description is at most 300 characters.";
  if (engine === "vits" && speed.trim()) {
    const s = Number(speed);
    if (!/^\d+(\.\d{1,2})?$/.test(speed.trim()) || !(s >= 0.5 && s <= 2)) return "Speed is a number from 0.5 to 2.";
  }
  return null;
}

/** The request body for `speechStart` (only the fields the chosen engine takes). */
export function speechBody(text: string, voice: string, engine: SpeechEngine, speed: string, seed?: number): Record<string, unknown> {
  const body: Record<string, unknown> = { input: text, engine };
  if (engine === "parler" && voice.trim()) body.description = voice;
  if (engine === "vits" && speed.trim()) body.speed = Number(speed);
  if (seed !== undefined) body.seed = seed;
  return body;
}

/** One streamed audio chunk line (`ogec_output.rs`). */
export interface AudioChunk {
  type: "chunk";
  seq: number;
  t_ms: number;
  sample_offset: number;
  samples: number;
  pcm_base64: string;
  last: boolean;
}
export interface AudioStart {
  type: "start";
  sample_rate: number;
  ai_generated: boolean;
  model?: string;
}

/** Splits a task's chunk list into the start line, the audio chunks in order and the done line. */
export function audioParts(chunks: unknown[]): { start: AudioStart | null; audio: AudioChunk[]; done: Record<string, unknown> | null } {
  let start: AudioStart | null = null;
  let done: Record<string, unknown> | null = null;
  const audio: AudioChunk[] = [];
  for (const c of chunks) {
    if (!c || typeof c !== "object") continue;
    const o = c as Record<string, unknown>;
    if (o.type === "start" && typeof o.sample_rate === "number") start = o as unknown as AudioStart;
    else if (o.type === "chunk" && typeof o.pcm_base64 === "string" && typeof o.seq === "number") audio.push(o as unknown as AudioChunk);
    else if (o.type === "done") done = o;
  }
  audio.sort((a, b) => a.seq - b.seq);
  return { start, audio, done };
}

/** Little-endian 16-bit PCM samples from base64. Malformed input gives an empty array (never throws). */
export function pcmFromBase64(b64: string): Int16Array {
  let bin: string;
  try {
    bin = atob(b64);
  } catch {
    return new Int16Array(0);
  }
  const n = Math.floor(bin.length / 2);
  const out = new Int16Array(n);
  for (let i = 0; i < n; i++) {
    const v = bin.charCodeAt(2 * i) | (bin.charCodeAt(2 * i + 1) << 8);
    out[i] = v >= 0x8000 ? v - 0x10000 : v;
  }
  return out;
}

/** A mono 16-bit WAV file of `samples` at `rate` Hz. */
export function wavBytes(samples: Int16Array, rate: number): Uint8Array {
  const data = samples.length * 2;
  const buf = new ArrayBuffer(44 + data);
  const v = new DataView(buf);
  const str = (o: number, s: string) => {
    for (let i = 0; i < s.length; i++) v.setUint8(o + i, s.charCodeAt(i));
  };
  str(0, "RIFF");
  v.setUint32(4, 36 + data, true);
  str(8, "WAVE");
  str(12, "fmt ");
  v.setUint32(16, 16, true);
  v.setUint16(20, 1, true);
  v.setUint16(22, 1, true);
  v.setUint32(24, rate, true);
  v.setUint32(28, rate * 2, true);
  v.setUint16(32, 2, true);
  v.setUint16(34, 16, true);
  str(36, "data");
  v.setUint32(40, data, true);
  for (let i = 0; i < samples.length; i++) v.setInt16(44 + 2 * i, samples[i], true);
  return new Uint8Array(buf);
}

/** Joins audio chunks into one sample array (in `seq` order). */
export function joinPcm(audio: AudioChunk[]): Int16Array {
  const parts = audio.map((c) => pcmFromBase64(c.pcm_base64));
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Int16Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------------
// Image (OGEC-14)
// ---------------------------------------------------------------------------------------------------------------------

/** How the picture's latents become pixels: the quick TAESD preview decoder or the engine's full decoder. */
export type ImageDecode = "preview" | "full";

/** Picture sides Studio offers (SD-Turbo makes multiples of 64 up to 768; 512 is its native size). */
export const IMAGE_SIDES = [256, 384, 512] as const;

/** A plain-words problem with the image form, or `null` when it can be sent (the runtime checks again). */
export function imageProblem(prompt: string, steps: string): string | null {
  if (!prompt.trim() || prompt.length > 2000) return "Describe the picture in 1 to 2000 characters.";
  if (steps.trim() && !/^[1-4]$/.test(steps.trim())) return "Steps is a whole number from 1 to 4.";
  return null;
}

/** The request body for `imageStart`. Only documented fields; numbers already checked by `imageProblem`. */
export function imageBody(prompt: string, side: number, decode: ImageDecode, steps: string, seed?: number): Record<string, unknown> {
  const body: Record<string, unknown> = { prompt, width: side, height: side, decode };
  if (steps.trim()) body.steps = Number(steps.trim());
  if (seed !== undefined) body.seed = seed;
  return body;
}

/** The finished picture in an `imageStart` task's chunks. */
export interface ImagePart {
  /** A `data:image/png;base64,...` URL, built only from validated base64 (CWE-79 / CWE-94: data, never markup). */
  src: string;
  decode: ImageDecode;
  seed: number | null;
  output: Record<string, unknown>;
}

/** Reads the picture chunk; `null` until it arrives or when it is not a well-formed PNG in base64. */
export function imagePart(chunks: unknown[]): ImagePart | null {
  for (const c of chunks) {
    if (!c || typeof c !== "object") continue;
    const o = c as Record<string, unknown>;
    const b64 = o.image_base64;
    // SECURITY: strict base64 alphabet and the PNG signature ("iVBORw0KGgo") before it becomes an image URL.
    if (typeof b64 !== "string" || b64.length > 8 * 1024 * 1024 || !/^iVBORw0KGgo[A-Za-z0-9+/]*={0,2}$/.test(b64)) continue;
    return {
      src: `data:image/png;base64,${b64}`,
      decode: o.decode === "preview" ? "preview" : "full",
      seed: typeof o.seed === "number" ? o.seed : null,
      output: o.output && typeof o.output === "object" ? (o.output as Record<string, unknown>) : {},
    };
  }
  return null;
}

// ---------------------------------------------------------------------------------------------------------------------
// Tasks
// ---------------------------------------------------------------------------------------------------------------------

/** A task view as `GET /v1/nexus/tasks/:id` returns it. */
export interface TaskView {
  id: string;
  kind: string;
  state: "running" | "done" | "failed" | "cancelled";
  elapsed_ms: number;
  progress: { done: number; total: number | null; note: string };
  result: Record<string, unknown> | null;
  error: string | null;
  chunks: unknown[];
  chunk_count: number;
  next: number;
}

/** The task id in a `202 Accepted` answer, if it has the runtime's shape. */
export function startedTaskId(data: unknown): string | null {
  const t = data && typeof data === "object" ? (data as { task?: unknown }).task : null;
  return typeof t === "string" && /^task_[0-9a-f]{24}$/.test(t) ? t : null;
}
