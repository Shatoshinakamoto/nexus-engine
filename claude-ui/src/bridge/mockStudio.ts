/**
 * File: claude-ui/src/bridge/mockStudio.ts
 * Purpose: The browser preview's demo of the gallery, background work and scheduled tasks (UIX-13, 14, 15, 18): made-up,
 *          in-memory entries in the shapes of the runtime and the shell. Two small drawn pictures and a short tone stand
 *          in for real outputs; no model runs here, so making a picture still answers that it needs the runtime.
 * Security: no network, no storage, no model; ids have the real shapes so the window's checks are exercised.
 * Dependencies: types only.
 */

import type { NewSchedule, OwnAgent, Schedule, WorkspaceFail } from "./types";

const PICTURES: Readonly<Record<string, string>> = {
  out_00000000000000a1: "iVBORw0KGgoAAAANSUhEUgAAAGAAAABgCAIAAABt+uBvAAABQElEQVR42u3ULU4EQRSF0VoGi0IgEB0UCkUQI8gEMYIQxAiWgUQikUjkSCTbAIEcUvx08V515STfAm6OuOXt4kSVCgJAgAABAgRoWKDX1akqAQIECBAgQIDGBdpdnqkSIECAAAECBGhcoJerc1UCBAgQIECAAI0L9LxZqRIgQIAAAQIEaG7vu/V+XQA9Xa8T+9Jlv8SFpX+dXKPSP00uU1mQTopRWZZOvBGgnoCa6AQbAfoO6PF2E1NDnc9iZgMCtAig5jphRoAAAXLSqSf9sL2JqTlQzGxAgJYC1NYobDOgnoBaGUUOjgaabxS8NgFojlH81HJ/t03pDzopO9OAfmuUNTIT6IdMufPygTqvHBxOqgQIEKB/BjqaVAkQIECAAAECNDDQ8aRKgAABAgQIEKCBgaZJlQABAgQIECBAw/YB0lAAOMuomfsAAAAASUVORK5CYII=",
  out_00000000000000a2: "iVBORw0KGgoAAAANSUhEUgAAAGAAAABgCAIAAABt+uBvAAABEUlEQVR42u3QsWoCQRSF4akttwiCIAQCgYCSB7CwsEiRIkWKFHn/SnwAK7GOXuLObDF3P/jrc+Arw3KnoIIAECBAgAABygu02isIECBAgAABApQYaH1QECBAgABFHU/nvwG6S9OcqWTVaWVUEus0MSrD80d3PQR0Nar4Kul1AE1rVOagAwgQIED9Ar189tVIoLF3swCquesPaITR7IAeMqo86hXon0b1Lx0DxUatLvoGusnUdjwD0KSV4fVLQYAAAQIECBCgxEBv3woCBAgQIECAACUG2vwoCBAgQIAAAQKUGOj9V0GAAAGaFmjxtFUQIECAAAECBAgQIAECBAgQIECAAAkQIECAAAECBEiAAFV2AbCWlDfyV1Z7AAAAAElFTkSuQmCC",
};
const TONE = "UklGRkQDAABXQVZFZm10IBAAAAABAAEAQB8AAIA+AAACABAAZGF0YSADAAAAAPAH8A4sFAUXJheJFH8PoAi8AML4o/E37CHpwOge6/XvsvaI/okGxg1iE7MWVRc0FZIQ+gk0Aiz61PIK7X/pnOh+6uvuXfUR/RwFjgyEEkoWbRfKFZQRSguqA5z7EvTx7fPpkOjz6fHtEvSc+6oDSguUEcoVbRdKFoQSjgwcBRH9XfXr7n7qnOh/6Qrt1PIs+jQC+gmSEDQVVRezFmITxg2JBoj+svb17x7rwOgh6Tfso/HC+LwAoAh/D4kUJhcFFywU8A7wBwAAEPgQ8dTr++ja6HfrgfBg90T/PgddDskT3xZAF+IUCxBOCXgBd/k68p7sTemr6Mzqbu8G9sz91AUsDfYSgRZkF4IVFRGjCu8C5Ppy83zttumT6DbqbO629Fb8ZATuCw8SDRZwFw0WDxLuC2QEVvy29GzuNuqT6LbpfO1y8+T67wKjChURghVkF4EW9hIsDdQFzP0G9m7vzOqr6E3pnuw68nf5eAFOCQsQ4hRAF98WyRNdDj4HRP9g94Hwd+va6Pvo1OsQ8RD4AADwB/AOLBQFFyYXiRR/D6AIvADC+KPxN+wh6cDoHuv177L2iP6JBsYNYhOzFlUXNBWSEPoJNAIs+tTyCu1/6Zzofurr7l31Ef0cBY4MhBJKFm0XyhWUEUoLqgOc+xL08e3z6ZDo8+nx7RL0nPuqA0oLlBHKFW0XShaEEo4MHAUR/V316+5+6pzof+kK7dTyLPo0AvoJkhA0FVUXsxZiE8YNiQaI/rL29e8e68DoIek37KPxwvi8AKAIfw+JFCYXBRcsFPAO8AcAABD4EPHU6/vo2uh364HwYPdE/z4HXQ7JE98WQBfiFAsQTgl4AXf5OvKe7E3pq+jM6m7vBvbM/dQFLA32EoEWZBeCFRURowrvAuT6cvN87bbpk+g26mzutvRW/GQE7gsPEg0WcBcNFg8S7gtkBFb8tvRs7jbqk+i26XztcvPk+u8CowoVEYIVZBeBFvYSLA3UBcz9BvZu78zqq+hN6Z7sOvJ3+XgBTgkLEOIUQBffFskTXQ4+B0T/YPeB8Hfr2uj76NTrEPEQ+A==";
const T0 = Date.now();
const ago = (min: number) => new Date(T0 - min * 60_000).toISOString();
const record = (id: string, media: string, ext: string, model: string, min: number) => ({
  id,
  media,
  file_name: `output.${ext}`,
  output_sha256: id.slice(4).repeat(4),
  model,
  backend: "demo",
  created_utc: ago(min),
  consent_id: null,
  provenance: "marked",
  mark_embedded: ext !== "txt",
  quarantined_date: "",
  signed: true,
  c2pa: false,
});
const job = (n: number, kind: string, subject: string, state: string, done: number, total: number, unit: string, min: number, more: Record<string, unknown> = {}) => ({
  id: `job_${String(n).padStart(24, "0")}`,
  kind,
  subject,
  state,
  progress_unit: unit,
  progress_done: done,
  progress_total: total,
  cancel_accepted: false,
  created_at: ago(min + 5),
  updated_at: ago(min),
  ...more,
});

/** One demo per mock bridge, so tests never see each other's changes. */
export function createStudioDemo() {
  let outputs = [record("out_00000000000000a1", "image", "png", "sd-turbo", 4), record("out_00000000000000a2", "image", "png", "sd-turbo", 9), record("out_00000000000000b1", "speech", "wav", "vits-ljs", 40), record("out_00000000000000c1", "text", "txt", "demo-small", 90)];
  const jobs = [
    job(1, "convert", "demo-small", "running", 2, 5, "stages", 0),
    job(2, "merge", "demo-merge", "failed", 1, 4, "stages", 30, { error: "The two models have different shapes." }),
    job(3, "image", "sd-turbo", "completed", 1, 1, "renders", 60, { output_id: "out_00000000000000a2" }),
  ];
  let schedules: Schedule[] = [];
  let agents: OwnAgent[] = [];
  let made = 0;
  const now = () => Math.floor(Date.now() / 1000);
  const fail = (error: string): WorkspaceFail => ({ ok: false, error, code: "E_BAD_REQUEST" });
  const row = (n: number, tag: string, answer: string, licence: string, trust: string, lineage: string, peer = "", failed: string | null = null) => ({
    row_id: `nxds_${String(n).padStart(16, "0")}`, domain_tags: [tag], problem_ast_hash: "p", failed_attempt_dpo_negative: failed, verified_solution_dpo_positive: answer,
    verifier_proof_hash: "v", origin_trust: trust, surprise_score: 0.5, spdx_license: licence, merkle_lineage_hash: lineage, origin_peer_pubkey: peer,
  });
  let trainingRows = [
    row(1, "code", "fn add(a: i32, b: i32) -> i32 { a + b }", "MIT", "VERIFIED_SANDBOX_TEST", "a1", "", "fn add(a: i32, b: i32) -> i32 { a - b }"),
    row(2, "math", "The sum of 1 to 100 is 5050.", "CC-BY-4.0", "DETERMINISTIC_TOOL", "b2"),
    row(3, "math", "<b>17 is prime.</b>", "CC-BY-4.0", "EXTERNAL_SOURCE", "b2", "peer-key"),
  ];
  // UIX-14, UIX-17: the demo keeps the same rules as the runtime: a written consent only, and a limit for main memory.
  let consents: Record<string, unknown>[] = [];
  let limit = 0;
  const lost = { ok: false as const, error: "output-not-found", status: 404, code: "E_UPSTREAM" as const };
  const find = (id: unknown) => outputs.find((o) => o.id === id);

  return {
    options: () => ({
      ok: true,
      models: { turbo: true, preview: true, multistep: true, instruct: true, sdxl: false, safety_check: true },
      adapters: [{ name: "ink-drawing", bytes: 37_700_000 }],
      samplers: ["DDIM", "UniPC"],
      limits: { min_side: 64, max_side: 768, turbo_steps: 8, steps: 100, guidance: 20, picture_guidance: 5, adapters: 8 },
    }),
    /** UIX-16 demo rows: one from a test, one from another computer with a licence and markup that must stay text. */
    training(b: Record<string, unknown>) {
      const rows = trainingRows.filter((r) => (b.license === undefined || r.spdx_license === b.license) && (b.domain === undefined || r.domain_tags.includes(String(b.domain))));
      return { merkle_root: "0".repeat(64), total_rows: trainingRows.length, matching_rows: rows.length, offset: 0, limit: 50, next_offset: null, rows };
    },
    removeTraining(key: unknown) {
      const before = trainingRows.length;
      trainingRows = trainingRows.filter((r) => r.merkle_lineage_hash !== key && r.origin_peer_pubkey !== key);
      return { removed_rows: before - trainingRows.length, scope: "dataset-ledger-rows-only", removes_weights: false };
    },
    consents: {
      list: () => ({ records: consents, count: consents.length }),
      add(b: Record<string, unknown>) {
        if (b.written !== true) return { ok: false, refused: "consent-not-written" };
        consents = [...consents, { id: b.id, subject: b.subject, purpose: b.purpose, granted_date: b.granted_date, scope: "face-identity", written: true, revoked: false }];
        return { ok: true, id: b.id };
      },
      revoke(id: unknown) {
        if (!consents.some((c) => c.id === id && !c.revoked)) return { ok: false, refused: "consent-unknown" };
        consents = consents.map((c) => (c.id === id ? { ...c, revoked: true } : c));
        return { ok: true, revoked: id, quarantined_outputs: 0 };
      },
    },
    memory: () => ({ budgets: limit ? [{ device: "cpu", ceiling_bytes: limit }] : [], reservations: [] }),
    setMemory(gib: unknown) {
      limit = Number(gib) * 1024 ** 3;
      return { ok: true, device: "cpu", ceiling_bytes: limit };
    },
    gallery: () => ({ ok: true, outputs, total: outputs.length, quarantined: 0 }),
    /** One output, `null` when there is none. */
    item(id: unknown) {
      const o = find(id);
      if (!o) return null;
      if (o.media === "image") return { ok: true, output: o, mime: "image/png", base64: PICTURES[o.id] };
      return o.media === "text" ? { ok: true, output: o, mime: "text/plain", base64: btoa("A short demo text.") } : { ok: true, output: o, mime: "audio/wav", base64: TONE };
    },
    verify: (id: unknown) => (find(id) ? { ok: true, mark_present: true, signature: "valid", made_by_this_installation: true } : null),
    remove(id: unknown) {
      const o = find(id);
      outputs = outputs.filter((x) => x !== o);
      return o ? { ok: true, removed: o.id } : null;
    },
    lost,
    jobs: () => ({ jobs, count: jobs.length, last_seq: 0 }),
    /** Stops or continues a demo job; `null` when there is none. */
    setJob(id: unknown, state: "cancelled" | "running") {
      const j = jobs.find((x) => x.id === id);
      if (j) Object.assign(j, { state, updated_at: new Date().toISOString(), error: undefined });
      return j ? { job: j } : null;
    },
    ownAgents: {
      list: () => ({ ok: true as const, agents }),
      save(a: OwnAgent) {
        if (!a.name.trim() || !a.instructions.trim()) return fail("Give the agent a name and say how it should work.");
        const slug = a.slug || `my-${a.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
        agents = [...agents.filter((o) => o.slug !== slug), { ...a, slug }];
        return { ok: true as const, slug };
      },
      remove(slug: string) {
        agents = agents.filter((a) => a.slug !== slug);
        return { ok: true as const };
      },
    },
    schedules: {
      list: () => ({ ok: true as const, running: false, now: now(), schedules }),
      add(r: NewSchedule) {
        const once = r.every === "once";
        const m = /^(\d+)([mhd])$/.exec(once ? "30d" : r.every);
        if (!m || !r.task.trim() || !r.folder.trim()) return fail("Describe the task, the folder and how often.");
        const everySecs = Number(m[1]) * { m: 60, h: 3600, d: 86400 }[m[2] as "m" | "h" | "d"];
        const own = agents.find((a) => a.slug === r.agent);
        if (r.agent && !own) return fail("There is no such agent.");
        const id = String(++made).padStart(12, "0");
        // The demo runs nothing, so a schedule that starts "right away" stays due and says so.
        schedules = [
          ...schedules,
          {
            id,
            task: r.task,
            endpoint: "http://127.0.0.1:11436",
            model: r.model ?? "demo-small",
            root: r.folder,
            mode: r.mode,
            maxSteps: r.maxSteps ?? 20,
            check: [],
            everySecs,
            nextAt: now() + (r.now || once ? 0 : everySecs),
            paused: false,
            created: now(),
            runs: [],
            once,
            agent: own ? { name: own.name, instructions: own.instructions } : null,
          },
        ];
        return { ok: true as const, id };
      },
      change(id: string, action: "pause" | "resume" | "remove" | "runNow") {
        const s = schedules.find((x) => x.id === id);
        if (!s) return fail("no such schedule");
        if (action === "remove") schedules = schedules.filter((x) => x !== s);
        else if (action === "runNow") schedules = schedules.map((x) => (x === s ? { ...x, nextAt: now() } : x));
        else schedules = schedules.map((x) => (x === s ? { ...x, paused: action === "pause" } : x));
        return { ok: true as const };
      },
      tick: () => ({ ok: true as const, running: false, started: 0, waiting: schedules.some((s) => !s.paused && s.nextAt <= now()) ? ("runtime" as const) : null }),
    },
  };
}
