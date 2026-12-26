/**
 * File: claude-ui/src/lib/mediaStudio.ts
 * Purpose: The logic behind Studio's recipe gallery (LTX-D1) and its memory plan (LTX-E7): reads the runtime's recipe
 *          list, plan and queue answers, builds request bodies, and says in plain words what a plan means.
 *          Manual: docs/features/studio-recipes.md.
 * Inputs: runtime JSON (`/v1/nexus/media/recipes`, `/v1/nexus/media/plan`, `/v1/nexus/generators`,
 *         `/v1/nexus/jobs/media-turn`), what the person typed, and a `nexus://studio/<recipe>` link.
 * Outputs: checked values for the components, or a plain sentence that names the problem.
 * Security:
 *  - CWE-20: every field is checked for its type and shape; a recipe the window does not understand is left out.
 *  - CWE-79 / CWE-94: a picture or sound becomes a `data:` URL only with a known media type, the strict base64
 *    alphabet and the right first bytes. SVG and HTML can never pass.
 *  - CWE-338: turn ids come from Web Crypto. They are names, not secrets: the management token guards the queue.
 *  - A plan is advice; the runtime checks sizes, prompt, licence and finished picture again when the job runs.
 * Dependencies: none.
 */

/** What a recipe makes. */
export type RecipeMedia = "image" | "video" | "audio";

export interface RecipeLicence {
  id: string;
  accepted: boolean;
  /** One sentence about a revenue or user limit, when the licence has one. */
  notice: string | null;
}

export interface StudioRecipe {
  id: string;
  title: string;
  about: string;
  engine: string;
  media: RecipeMedia;
  /** From the person's own recipe file. */
  own: boolean;
  ready: boolean;
  /** What is missing, as sentences. */
  missing: string[];
  licences: RecipeLicence[];
  needsPicture: boolean;
  /** The recipe's own picture side when it makes squares. */
  side: number | null;
  steps: number | null;
}

/** Recipe ids as the runtime writes them; also the only thing a link can name. */
export const RECIPE_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
/** Jobs the runtime takes in one turn. */
export const TURN_JOBS = 12;
/** Longest prompt a recipe takes. */
export const MAX_RECIPE_PROMPT = 2000;

function rec(v: unknown): Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function list(v: unknown): Record<string, unknown>[] {
  return Array.isArray(v) ? v.map(rec) : [];
}

function text(v: unknown, max: number): string {
  return typeof v === "string" ? v.slice(0, max) : "";
}

/** Reads the runtime's recipe list. A recipe without a proper id, title or kind is left out. */
export function readRecipes(data: unknown): StudioRecipe[] {
  const out: StudioRecipe[] = [];
  for (const e of list(rec(data).recipes).slice(0, 200)) {
    const r = rec(e.recipe);
    const media = e.media;
    if (typeof r.id !== "string" || !RECIPE_ID.test(r.id) || !text(r.title, 80)) continue;
    if (media !== "image" && media !== "video" && media !== "audio") continue;
    const s = rec(r.settings);
    const steps = typeof s.steps === "number" ? s.steps : null;
    out.push({
      id: r.id,
      title: text(r.title, 80),
      about: text(r.about, 300),
      engine: text(r.engine, 40),
      media,
      own: e.own === true,
      ready: e.ready === true,
      missing: list(e.missing).map((m) => text(m.text, 300)).filter(Boolean),
      licences: list(e.licences).map((l) => ({ id: text(l.id, 80), accepted: l.accepted !== false, notice: text(l.notice, 400) || null })),
      needsPicture: r.needs_picture === true,
      side: typeof s.width === "number" && s.width === s.height ? s.width : null,
      steps,
    });
  }
  return out;
}

/** Recipes whose name, sentence, engine or licence holds every typed word. */
export function searchRecipes(recipes: StudioRecipe[], query: string): StudioRecipe[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  return recipes.filter((r) => {
    const hay = [r.title, r.about, r.engine, r.media, r.id, ...r.licences.map((l) => l.id)].join(" ").toLowerCase();
    return words.every((w) => hay.includes(w));
  });
}

/** Engines that take words to avoid. */
export function takesAvoid(engine: string): boolean {
  return ["sd2", "sdxl", "instruct-pix2pix", "video-zero"].includes(engine);
}

/** The planner's name for a recipe engine, or null when the planner has no measurements for it. */
export function planEngine(engine: string): "sd-turbo" | "sana-sprint" | null {
  return engine === "sd-turbo" ? "sd-turbo" : engine === "sana" ? "sana-sprint" : null;
}

/** Square sides offered for a recipe; engines without measurements keep the recipe's own size. */
export function recipeSides(r: StudioRecipe): number[] {
  if (r.media !== "image" || r.needsPicture || r.side === null) return [];
  if (r.engine === "sd-turbo") return [256, 384, 512, 768];
  if (r.engine === "sana") return [512, 768, 1024];
  return [];
}

// ---------------------------------------------------------------------------------------------------------------------
// Memory plan (LTX-E7)
// ---------------------------------------------------------------------------------------------------------------------

export type PlanVerdict = "fits" | "fits_with_change" | "over_budget" | "wont_fit" | "unmeasured";

export interface SizePlan {
  verdict: PlanVerdict;
  /** Free memory the job needs now, bytes; null without measurements. */
  need: number | null;
  /** Memory that is free now, bytes. */
  free: number;
  /** Estimated seconds and the likely range. */
  seconds: { total: number; low: number; high: number } | null;
  /** The planner's own words for a change it would make. */
  change: string | null;
  /** The runtime would drop idle engines and ask itself again before it refuses (LTX-E6). */
  room: boolean;
}

/** The question for one square picture, or null when the engine has no measurements. */
export function planBody(engine: string, side: number, steps: number, loaded: boolean, preview = false): Record<string, unknown> | null {
  const e = planEngine(engine);
  if (!e) return null;
  const job: Record<string, unknown> = { engine: e, width: side, height: side, steps };
  if (preview && e === "sd-turbo") job.decode = "tiny";
  return { job, resident: loaded, allow_preview: preview };
}

/** Reads a plan; null for anything that is not one. */
export function readPlan(data: unknown): SizePlan | null {
  const p = rec(data);
  const v = p.verdict;
  if (v !== "fits" && v !== "fits_with_change" && v !== "over_budget" && v !== "wont_fit" && v !== "unmeasured") return null;
  if (typeof p.available_bytes !== "number") return null;
  const eta = rec(p.eta);
  const n = (x: unknown) => (typeof x === "number" && Number.isFinite(x) && x >= 0 ? x : null);
  const [total, low, high] = [n(eta.total_s), n(eta.low_s), n(eta.high_s)];
  return {
    verdict: v,
    need: n(p.need_bytes),
    free: p.available_bytes,
    seconds: total !== null && low !== null && high !== null ? { total, low, high } : null,
    change: text(p.change, 200) || null,
    room: p.may_make_room === true,
  };
}

/** Whether an engine is loaded in the runtime, from `GET /v1/nexus/generators`. */
export function engineLoaded(data: unknown, engine: string): boolean {
  const kind = engine === "sd-turbo" ? "image-sd-turbo" : engine === "sana" ? "image-sana-sprint" : "";
  return list(rec(data).generators).some((g) => g.kind === kind && g.loaded === true);
}

const gb = (bytes: number) => `${(bytes / 1024 ** 3).toFixed(1)} GiB`;

/** About how long, in words a person uses. */
export function aboutSeconds(s: number): string {
  if (s < 90) return `about ${Math.max(1, Math.round(s))} seconds`;
  return `about ${Math.round(s / 60)} minutes`;
}

export interface PlanWords {
  tone: "ok" | "warn" | "danger" | "neutral";
  line: string;
  /** The size can't be picked. */
  blocked: boolean;
  /** Ask before starting. */
  ask: boolean;
}

/** What a plan means, in one sentence with its numbers. */
export function planWords(p: SizePlan): PlanWords {
  const numbers = p.need === null ? `${gb(p.free)} of memory are free` : `needs ${gb(p.need)} of memory, ${gb(p.free)} are free`;
  const time = p.seconds ? `, ${aboutSeconds(p.seconds.total)}` : "";
  switch (p.verdict) {
    case "fits":
      return { tone: "ok", line: `Fits: ${numbers}${time}.`, blocked: false, ask: false };
    case "fits_with_change":
      return { tone: "ok", line: `Fits with a change (${p.change ?? "chosen by the planner"}): ${numbers}${time}.`, blocked: false, ask: false };
    case "over_budget":
      return { tone: "warn", line: `Tight: ${numbers}. It can fail, or slow this computer down.`, blocked: false, ask: true };
    case "wont_fit":
      // LTX-E6: the runtime drops idle engines first and refuses the job itself when that is not enough, so it is safe to try.
      return p.room
        ? { tone: "warn", line: `Does not fit beside what is loaded: ${numbers}. The runtime first drops engines nobody is using, and refuses if that is not enough.`, blocked: false, ask: false }
        : { tone: "danger", line: `Does not fit now: ${numbers}.`, blocked: true, ask: false };
    default:
      return { tone: "neutral", line: `Not measured on any machine yet: ${numbers}.`, blocked: false, ask: false };
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// Queue (the runtime's media turn, LTX-E14)
// ---------------------------------------------------------------------------------------------------------------------

export type JobState = "queued" | "running" | "completed" | "failed" | "cancelled" | "interrupted";

/** A job of this window, with its file once it is done. */
export interface StudioJob {
  turn: string;
  number: number;
  recipe: string;
  title: string;
  prompt: string;
  state: JobState;
  output: string | null;
  error: string | null;
  file: StudioFile | null;
}

export interface StudioFile {
  kind: "picture" | "sound";
  /** A `data:` URL. */
  src: string;
}

/** A new turn id: `studio-` and 16 random hex digits. */
export function newTurn(): string {
  const b = crypto.getRandomValues(new Uint8Array(8));
  return `studio-${Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")}`;
}

/** What the person filled in for a recipe. */
export interface RecipeForm {
  prompt: string;
  avoid: string;
  seed: string;
  side: number | null;
  /** The stored picture to change (`out_...`). */
  picture: string | null;
}

/** A plain-words problem with the form, or null when it can be sent (the runtime checks again). */
export function recipeProblem(r: StudioRecipe, f: RecipeForm): string | null {
  if (!f.prompt.trim() || f.prompt.length > MAX_RECIPE_PROMPT) return `Describe it in 1 to ${MAX_RECIPE_PROMPT} characters.`;
  if (f.seed.trim() && !/^\d{1,15}$/.test(f.seed.trim())) return "The seed is a whole number with up to 15 digits.";
  if (r.needsPicture && !f.picture) return "This recipe changes a picture. Make one first, then pick it here.";
  return null;
}

/**
 * The body of one queue request. Only what differs from the recipe is sent, so a recipe that changes later still
 * works.
 * @param key names this request in its turn; the same key sent twice returns the first job.
 */
export function turnBody(turn: string, key: string, r: StudioRecipe, f: RecipeForm): Record<string, unknown> {
  const ask: Record<string, unknown> = { prompt: f.prompt.trim() };
  if (f.avoid.trim() && takesAvoid(r.engine)) ask.avoid = f.avoid.trim();
  if (f.seed.trim()) ask.seed = Number(f.seed.trim());
  if (f.side !== null && f.side !== r.side) ask.settings = { width: f.side, height: f.side };
  const body: Record<string, unknown> = { turn, key, recipe: r.id, ask };
  if (r.needsPicture && f.picture) body.from = { output: f.picture };
  return body;
}

const STATES: readonly string[] = ["queued", "running", "completed", "failed", "cancelled", "interrupted"];

/** Number, state, output and error of a job in a queue answer; null for anything else. */
export function readJob(data: unknown): Pick<StudioJob, "number" | "state" | "output" | "error"> | null {
  const j = rec(data);
  if (typeof j.number !== "number" || !Number.isInteger(j.number) || typeof j.state !== "string" || !STATES.includes(j.state)) return null;
  const out = typeof j.output === "string" && /^out_[0-9a-f]{16,64}$/.test(j.output) ? j.output : null;
  return { number: j.number, state: j.state as JobState, output: out, error: text(j.error, 300) || null };
}

/** True while a job can still change. */
export function pending(j: Pick<StudioJob, "state">): boolean {
  return j.state === "queued" || j.state === "running";
}

/** First base64 characters of each file kind the window shows. */
const FILES: Record<string, { head: RegExp; kind: StudioFile["kind"] }> = {
  "image/png": { head: /^iVBORw0KGgo/, kind: "picture" },
  "image/gif": { head: /^R0lGOD/, kind: "picture" },
  "audio/wav": { head: /^UklGR/, kind: "sound" },
};

/** The finished file of a queue answer; null until it is there or when it is not a kind the window shows. */
export function readFile(data: unknown): StudioFile | null {
  const r = rec(rec(data).result);
  const type = typeof r.media_type === "string" && Object.hasOwn(FILES, r.media_type) ? r.media_type : null;
  const b64 = r.base64;
  if (!type || typeof b64 !== "string" || b64.length > 8 * 1024 * 1024) return null;
  // SECURITY: a known type, the strict alphabet and the right first bytes, or no URL at all (CWE-79, CWE-94).
  if (!FILES[type].head.test(b64) || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) return null;
  return { kind: FILES[type].kind, src: `data:${type};base64,${b64}` };
}

// ---------------------------------------------------------------------------------------------------------------------
// nexus://studio/<recipe>
// ---------------------------------------------------------------------------------------------------------------------

/**
 * The recipe a `nexus://studio/<recipe>` link names, or null.
 * SECURITY: the shell checks the same shape first. A link opens the recipe's form and nothing else: no prompt, no number
 * and no start can come with it, so a web page can't make this computer work (CWE-20, CWE-352).
 */
export function studioLinkRecipe(kind: unknown, link: unknown): string | null {
  if (kind !== "studio" || typeof link !== "string") return null;
  const m = /^nexus:\/\/studio\/([a-z0-9][a-z0-9-]{0,63})\/?$/.exec(link);
  return m ? m[1] : null;
}
