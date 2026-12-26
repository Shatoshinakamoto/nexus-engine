/**
 * File: claude-ui/src/bridge/mockCommunity.ts
 * Purpose: Demo stand-in for the runtime's installed community items (community sharing hub plan rows CSH-46 and
 *          CSH-48: `GET /v1/nexus/swarm/share/installed`, `POST .../share/use`, `.../share/stop`, `.../share/remove`)
 *          and for the signed test records of the demo adapter (CSH-28: `GET .../share/proof`), and the newer version of
 *          the demo quorum (CSH-47: `GET .../share/changes`, and its download from the demo hub), for the browser
 *          preview and the UI tests. Every item, publisher, folder, key and number here is made up.
 * Security: no network, no storage, nothing leaves the page. The demo refuses what the runtime refuses (a withdrawn
 *          item, a model without a proven fit, an adapter without a model, a second request while one runs), with the
 *          same codes, so the UI is tested against refusals too (NIST SP 800-53 AC-3, SI-10; CWE-20).
 * Inputs:  bodies already reduced to the listed keys by `shared/endpoints.ts`.
 * Outputs: answers with the runtime's shapes. A request to use an item runs for {@link WORK_MS}, then changes the state.
 * Dependencies: bridge types only.
 */
import type { CallResult } from "./types";

/** How long the demo works on a request to use an item, in milliseconds: long enough to see "Working". */
const WORK_MS = 1200;

/** The two items that the demo search lists too (bridge/mock.ts). */
export const DEMO_SHARE_CID = "bafkreifcf7j3ayrohui6g62ge63t2yoj4jvjoiofsjeqr7f5c27pmauxmq";
export const DEMO_LORA_CID = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy";
export const DEMO_ATLAS_CID = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
const DEMO_QUORUM_CID = "bafkreiaya54vyvocu4f6fmz75vtimubcpvoqeuyhxx2cbpo7gqzdyrmdoa";
const DEMO_WITHDRAWN_CID = "bafkreigtmcl4gxd3zpdh52y4cf7hpd7yv5ks2jn4r23okhehqjxycuin2m";
const DEMO_PROMPT_CID = "bafkreid33kot3otcgmj2sgqmy6ncjtrw4gj2sl5wtmxzam5jwrwjvvhhzq";
const DEMO_NEWER_CID = "bafkreiep4m5nib5unoks3ccazkjaib2dy47uz4xlquaijc7iudszm52vsq";

/** The one demo model the demo adapter fits: its file id and the name it is served under (see `shareFit` in mock.ts). */
const FITTING = { file: "demo-small-0.5b-q4.gguf", served: "demo-small-0.5b-q4" };
/** Why the other demo models are refused, by file id. */
const NOT_FITTING: Record<string, string> = { "demo-mid-1.5b-q4.gguf": "does_not_fit:incompatible", "demo-other.nexus": "does_not_fit:unknown" };
/** Folders of the demo runtime. */
const INSTALLED = "/home/you/.nexus/swarm/share/installed";
const SKILLS = "/home/you/.nexus/skills";

/** Records that the demo adapter names in its file list: a score, a plan, a training run and two checks. */
export const DEMO_PROOFS = 5;

/** What the demo adapter's records say, in the shape of the runtime's answer. No key here signed anything. */
const PROOF_ROWS = (() => {
  const signer = (key: string, publisher: boolean, known: boolean) => ({ key: key.repeat(32), publisher, known });
  return {
    scores: [
      {
        file: "evidence/gsm8k.json", about: "adapter.nxu", benchmark: "gsm8k", title: "GSM8K", unit: "fraction", lower_is_better: false,
        value_micro: 412_000, low_micro: 385_700, high_micro: 438_800, items: 1319, shots: 0, thinking: "off", tools: false, harness: "nexus-bench",
        hardware: "Demo CPU, 8 cores", created_at: "2026-12-21T18:00:00Z", signer: signer("34", false, false),
      },
    ],
    trainings: [
      {
        file: "evidence/lesson.json", about: "adapter.nxu", mode: "answers", teacher: { name: "Demo Teacher 7B", licence: "Apache-2.0" }, student: { name: "Demo Small 0.5B", licence: "Apache-2.0" },
        train_rows: 1800, heldout_rows: 200, loss_before_micro: 1_912_000, loss_after_micro: 1_204_000, answers: { n: 200, before: 71, after: 118, verdict: "better" },
        overlap_checked: false, base_checked: true, hardware: "Demo CPU, 8 cores", created_at: "2026-12-21T16:00:00Z", signer: signer("ef", true, false),
        agree: 1, agree_known: 1, disagree: 0,
        checks: [
          {
            file: "evidence/lesson-check.json", agrees: true, loss_before_micro: 1_915_000, loss_after_micro: 1_210_000, answers: { n: 200, before: 70, after: 115, verdict: "better" },
            hardware: "Demo CPU, 16 cores", created_at: "2026-12-22T07:00:00Z", signer: signer("56", false, true),
          },
        ],
      },
    ],
    // The publisher checked their own training run: that is no second opinion, so it does not count.
    not_counted: [{ file: "evidence/own-check.json", code: "own_check" }],
  };
})();

interface DemoUse {
  target: string;
  label: string;
  enabled: boolean;
  state: "applied" | "ready";
  reason: null;
  strongest_percent: number | null;
}
interface DemoItem {
  cid: string;
  kind: "lora" | "quorum" | "skill" | "prompt" | "embodied-pack";
  name: string;
  version: string;
  title: string;
  summary: string;
  publisher: string;
  licence: string;
  bytes: number;
  installed_at: number;
  withdrawn: boolean;
  contains_scripts: boolean;
  mature: boolean;
  /** Signed test records of the item. The runtime sends 0 for an item without any; a missing field reads as 0 too. */
  proofs?: number;
  use: "adapter" | "quorum" | "skill" | "none";
  uses: DemoUse[];
}

const ready = (target: string, label: string): DemoUse => ({ target, label, enabled: true, state: "ready", reason: null, strongest_percent: null });
const inUse = (): DemoUse => ({ target: FITTING.served, label: FITTING.file, enabled: true, state: "applied", reason: null, strongest_percent: 6.7 });

/** One adapter in use, a quorum and a skill that wait, a skill that was withdrawn later, and a kind without a use. */
const ITEMS: DemoItem[] = [
  { cid: DEMO_LORA_CID, kind: "lora", name: "sql-adapter", version: "1.0.0", title: "SQL adapter", summary: "A small adapter that makes the demo model better at SQL.", publisher: "ef".repeat(32), licence: "Apache-2.0", bytes: 9437184, installed_at: 1797926400, withdrawn: false, contains_scripts: false, mature: false, proofs: DEMO_PROOFS, use: "adapter", uses: [inUse()] },
  { cid: DEMO_QUORUM_CID, kind: "quorum", name: "release-review", version: "2.0.0", title: "Release review quorum", summary: "Three reviewers and a judge vote on a release.", publisher: "ab".repeat(32), licence: "MIT", bytes: 3482, installed_at: 1797840000, withdrawn: false, contains_scripts: false, mature: false, use: "quorum", uses: [] },
  { cid: DEMO_SHARE_CID, kind: "skill", name: "sql-helper", version: "1.2.0", title: "SQL helper", summary: "Writes careful SQL and explains each query.", publisher: "ab".repeat(32), licence: "MIT", bytes: 20480, installed_at: 1797753600, withdrawn: false, contains_scripts: false, mature: false, use: "skill", uses: [] },
  { cid: DEMO_WITHDRAWN_CID, kind: "skill", name: "page-scraper", version: "0.9.1", title: "Page scraper", summary: "Reads pages with a script.", publisher: "cd".repeat(32), licence: "MIT", bytes: 51200, installed_at: 1797667200, withdrawn: true, contains_scripts: true, mature: false, use: "skill", uses: [ready(`${SKILLS}/page-scraper`, "page-scraper")] },
  { cid: DEMO_PROMPT_CID, kind: "prompt", name: "careful-reviewer", version: "1.0.0", title: "Careful reviewer", summary: "A persona that reviews text line by line.", publisher: "ab".repeat(32), licence: "CC-BY-4.0", bytes: 1204, installed_at: 1797580800, withdrawn: false, contains_scripts: false, mature: false, use: "none", uses: [] },
];
/** CSH-47: the newer version of the demo quorum. It is listed from the start and can be downloaded from the demo hub. */
const NEWER: DemoItem = {
  ...ITEMS[1], cid: DEMO_NEWER_CID, version: "2.1.0", summary: "Three reviewers and a judge vote on a release. A security fix needs all three.", bytes: 3911, installed_at: 1798012800, uses: [],
};
/** What {@link NEWER} changes, with the lines that can be compared once it is on this computer. */
const CHANGED_FILES = [
  {
    path: "README.md", state: "changed", bytes_before: 1204, bytes_after: 1291, script: false,
    text: {
      added: 1, removed: 0, left_out: 0, unseen: true,
      hunks: [{ old_line: 11, new_line: 11, lines: [{ op: " ", text: "The judge reads all three answers before the vote is counted." }, { op: " ", text: "" }, { op: "+", text: "A release with a security fix needs all three reviewers.[U+200B]" }] }],
    },
  },
  {
    path: "quorum.json", state: "changed", bytes_before: 2278, bytes_after: 2620, script: false,
    text: {
      added: 2, removed: 1, left_out: 0, unseen: false,
      hunks: [{ old_line: 9, new_line: 9, lines: [{ op: " ", text: '  "seats": 3,' }, { op: "-", text: '  "votes_needed": 2' }, { op: "+", text: '  "votes_needed": 2,' }, { op: "+", text: '  "votes_needed_for_security": 3' }, { op: " ", text: "}" }] }],
    },
  },
];

/** Listed in the demo search but not installed. */
const LISTED = { cid: DEMO_ATLAS_CID, kind: "embodied-pack", name: "invoice-app-atlas", version: "1.0.0", title: "Invoice app screen atlas", summary: "Recorded screens and steps for a demo invoice app.", publisher: "cd".repeat(32), licence: "MIT", bytes: 512000, contains_scripts: false, mature: false };

/** A made-up listing with the fields the window shows. Its signature is a placeholder and would never verify. */
function manifestText(i: Omit<DemoItem, "kind" | "installed_at" | "withdrawn" | "use" | "uses"> & { kind: string }): string {
  return JSON.stringify({
    format: "nexus-share-v1", kind: i.kind, name: i.name, version: i.version, title: i.title, summary: i.summary, licence: i.licence,
    files: [{ path: "content", bytes: i.bytes }], labels: { contains_scripts: i.contains_scripts, mature: i.mature },
    created_at: "2026-12-22T08:00:00Z", sig: { public_key: i.publisher, signature: "ZGVtbw==" },
  });
}

type Last = { state: "running" | "done" | "failed"; cid: string; kind: string; model: string | null; error: string | null; result: unknown };

/** The answers of the six routes, the listing text that `shareManifest` gives, and what a download brings. */
export interface CommunityDemo {
  manifest(cid: unknown): string;
  /** The addresses of the installed items, for the status of the Community card. */
  addresses(): string[];
  changes(body: Record<string, unknown>): CallResult;
  /** Installs the one item that the demo hub offers. False for every other listing. */
  download(body: Record<string, unknown>): boolean;
  proof(cid: unknown): CallResult;
  installed(): CallResult;
  use(body: Record<string, unknown>): CallResult;
  stop(body: Record<string, unknown>): CallResult;
  remove(body: Record<string, unknown>): CallResult;
}

/**
 * The demo's installed items, one set per bridge.
 *
 * @param quorums the demo runtime's quorum list; a used quorum item is added to it as a community quorum, so
 *                Runtime › Quorums shows it, and is taken out again when its use stops
 */
export function createCommunityDemo(quorums: { id: string }[]): CommunityDemo {
  let items: DemoItem[] = structuredClone(ITEMS);
  let last: Last | null = null;
  /** The running request: when it ends and what it then changes. */
  let work: { due: number; finish: () => unknown } | null = null;

  const ok = (data: unknown): CallResult => ({ ok: true, data, headers: {} });
  // The desktop shell adds this sentence to every 404 answer (claude-rust core/src/http.rs).
  const refuse = (code: string, status: number): CallResult => ({ ok: false, error: status === 404 ? `${code} (this version of the service may not have that feature)` : code, status, code: status === 404 ? "E_UNAVAILABLE" : "E_UPSTREAM" });

  /** Ends the running request once its time is over. */
  const settle = () => {
    if (!work || !last || Date.now() < work.due) return;
    const result = work.finish();
    work = null;
    last = { ...last, state: "done", result };
  };
  const quorumId = (i: DemoItem) => `hub-${i.name}-1a2b3c4d`;
  const dropQuorum = (id: string) => {
    const at = quorums.findIndex((q) => q.id === id);
    if (at >= 0) quorums.splice(at, 1);
  };

  return {
    manifest(cid) {
      const known = items.find((i) => i.cid === cid) ?? (cid === LISTED.cid ? LISTED : [...ITEMS, NEWER].find((i) => i.cid === cid));
      return known ? manifestText(known) : "{}";
    },
    addresses: () => items.map((i) => i.cid),
    changes(body) {
      const from = items.find((i) => i.cid === body.from);
      if (!from) return refuse("not_listed", 404);
      if (from.cid !== DEMO_QUORUM_CID || body.to !== NEWER.cid) return refuse("not_an_update", 422);
      const here = items.some((i) => i.cid === NEWER.cid);
      const version = (i: DemoItem, installed: boolean) => ({ cid: i.cid, version: i.version, created_at: "2026-12-22T08:00:00Z", bytes: i.bytes, installed });
      return ok(structuredClone({
        ok: true, kind: from.kind, name: from.name, from: version(from, true), to: version(NEWER, here), follows: true, pointer_only: false,
        notes: [{ code: "summary", from: from.summary, to: NEWER.summary }],
        // Lines can only be compared when both versions are on this computer.
        files: here ? CHANGED_FILES : CHANGED_FILES.map(({ text: _text, ...f }) => ({ ...f, why: "not_here" })),
        same: 1, read: here,
      }));
    },
    download(body) {
      if (body.manifest !== manifestText(NEWER)) return false;
      if (!items.some((i) => i.cid === NEWER.cid)) items = [structuredClone(NEWER), ...items];
      return true;
    },
    proof(cid) {
      const here = items.some((i) => i.cid === cid);
      if (!here && cid !== LISTED.cid && !ITEMS.some((i) => i.cid === cid)) return refuse("not_listed", 404);
      const listed = cid === DEMO_LORA_CID ? DEMO_PROOFS : 0;
      // The records of an item that is only listed are not on this computer, so there is nothing to read yet.
      const rows = listed && here ? PROOF_ROWS : { scores: [], trainings: [], not_counted: [] };
      return ok(structuredClone({ ok: true, cid, listed, read: here || listed === 0, ...rows }));
    },
    installed() {
      settle();
      // Copies, so that a view never holds the demo's own state.
      const update = (i: DemoItem) => (i.cid === DEMO_QUORUM_CID ? { cid: NEWER.cid, version: NEWER.version, created_at: "2026-12-22T08:00:00Z", installed: items.some((o) => o.cid === NEWER.cid) } : null);
      return ok(structuredClone({ ok: true, items: items.map(({ summary: _summary, ...i }) => ({ ...i, update: update(i as DemoItem), folder: `${INSTALLED}/${i.cid}` })), more: false, last }));
    },
    use(body) {
      settle();
      if (work) return refuse("busy", 409);
      let named: { name?: unknown; version?: unknown };
      try {
        named = JSON.parse(String(body.manifest)) as typeof named;
      } catch {
        return refuse("bad_manifest", 422);
      }
      const item = items.find((i) => i.name === named?.name && i.version === named?.version);
      if (!item) return refuse("not_installed", 404);
      if (item.withdrawn) return refuse("withdrawn", 409);
      if (item.use === "none") return refuse("no_use_for_kind", 422);
      const model = typeof body.model === "string" ? body.model : null;
      let finish: () => unknown;
      if (item.use === "adapter") {
        if (!model) return refuse("needs_model", 422);
        if (Object.hasOwn(NOT_FITTING, model)) return refuse(NOT_FITTING[model], 422);
        if (model !== FITTING.file) return refuse("no_such_model", 404);
        finish = () => {
          item.uses = [inUse()];
          return { kind: "lora", model: FITTING.served, label: FITTING.file, layers: 48, rank: 16, strongest_percent: 6.7, state: "applied" };
        };
      } else if (item.use === "quorum") {
        finish = () => {
          const id = quorumId(item);
          // Another version of the same quorum by the same key takes the place of the one in use.
          for (const o of items) if (o.use === "quorum" && quorumId(o) === id) o.uses = [];
          item.uses = [ready(id, item.title)];
          dropQuorum(id);
          // The seats of the first demo quorum stand in for the package's own.
          quorums.push({ ...structuredClone(quorums[0]), id, name: item.title, description: item.summary, is_builtin: false, is_community: true, tags: ["community"] } as { id: string });
          return { kind: "quorum", quorum: id, name: item.title };
        };
      } else {
        finish = () => {
          const folder = `${SKILLS}/${item.name}`;
          item.uses = [ready(folder, item.name)];
          return { kind: "skill", name: item.name, folder };
        };
      }
      work = { due: Date.now() + WORK_MS, finish };
      last = { state: "running", cid: item.cid, kind: item.kind, model, error: null, result: null };
      return { ok: true, data: { ok: true, started: true, cid: item.cid }, headers: {} };
    },
    stop(body) {
      settle();
      if (work) return refuse("busy", 409);
      const item = items.find((i) => i.cid === body.cid);
      if (!item) return refuse("not_installed", 404);
      const stopped = item.uses.filter((u) => body.model === undefined || u.target === body.model).map((u) => u.target);
      if (!stopped.length) return refuse("not_in_use", 404);
      item.uses = item.uses.filter((u) => !stopped.includes(u.target));
      if (item.use === "quorum") stopped.forEach(dropQuorum);
      return ok({ ok: true, stopped, kept: [] });
    },
    remove(body) {
      settle();
      if (work) return refuse("busy", 409);
      const item = items.find((i) => i.cid === body.cid);
      if (!item) return refuse("not_installed", 404);
      if (item.use === "quorum") item.uses.forEach((u) => dropQuorum(u.target));
      items = items.filter((i) => i !== item);
      return ok({ ok: true, kept: [] });
    },
  };
}
