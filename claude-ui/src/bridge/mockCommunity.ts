/**
 * File: claude-ui/src/bridge/mockCommunity.ts
 * Purpose: Demo stand-in for the runtime's installed community items (community sharing hub plan rows CSH-46 and
 *          CSH-48: `GET /v1/nexus/swarm/share/installed`, `POST .../share/use`, `.../share/stop`, `.../share/remove`),
 *          for the browser preview and the UI tests. Every item, publisher and folder here is made up.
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

/** The one demo model the demo adapter fits: its file id and the name it is served under (see `shareFit` in mock.ts). */
const FITTING = { file: "demo-small-0.5b-q4.gguf", served: "demo-small-0.5b-q4" };
/** Why the other demo models are refused, by file id. */
const NOT_FITTING: Record<string, string> = { "demo-mid-1.5b-q4.gguf": "does_not_fit:incompatible", "demo-other.nexus": "does_not_fit:unknown" };
/** Folders of the demo runtime. */
const INSTALLED = "/home/you/.nexus/swarm/share/installed";
const SKILLS = "/home/you/.nexus/skills";

interface DemoUse {
  target: string;
  label: string;
  enabled: boolean;
  state: "applied" | "off" | "ready";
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
  use: "adapter" | "quorum" | "skill" | "none";
  uses: DemoUse[];
}

const ready = (target: string, label: string): DemoUse => ({ target, label, enabled: true, state: "ready", reason: null, strongest_percent: null });
const inUse = (): DemoUse => ({ target: FITTING.served, label: FITTING.served, enabled: true, state: "applied", reason: null, strongest_percent: 6.7 });

/** One adapter in use, a quorum and a skill that wait, a skill that was withdrawn later, and a kind without a use. */
const ITEMS: DemoItem[] = [
  { cid: DEMO_LORA_CID, kind: "lora", name: "sql-adapter", version: "1.0.0", title: "SQL adapter", summary: "A small adapter that makes the demo model better at SQL.", publisher: "ef".repeat(32), licence: "Apache-2.0", bytes: 9437184, installed_at: 1797926400, withdrawn: false, contains_scripts: false, mature: false, use: "adapter", uses: [inUse()] },
  { cid: DEMO_QUORUM_CID, kind: "quorum", name: "release-review", version: "2.0.0", title: "Release review quorum", summary: "Three reviewers and a judge vote on a release.", publisher: "ab".repeat(32), licence: "MIT", bytes: 3482, installed_at: 1797840000, withdrawn: false, contains_scripts: false, mature: false, use: "quorum", uses: [] },
  { cid: DEMO_SHARE_CID, kind: "skill", name: "sql-helper", version: "1.2.0", title: "SQL helper", summary: "Writes careful SQL and explains each query.", publisher: "ab".repeat(32), licence: "MIT", bytes: 20480, installed_at: 1797753600, withdrawn: false, contains_scripts: false, mature: false, use: "skill", uses: [] },
  { cid: DEMO_WITHDRAWN_CID, kind: "skill", name: "page-scraper", version: "0.9.1", title: "Page scraper", summary: "Reads pages with a script.", publisher: "cd".repeat(32), licence: "MIT", bytes: 51200, installed_at: 1797667200, withdrawn: true, contains_scripts: true, mature: false, use: "skill", uses: [ready(`${SKILLS}/page-scraper`, "page-scraper")] },
  { cid: DEMO_PROMPT_CID, kind: "prompt", name: "careful-reviewer", version: "1.0.0", title: "Careful reviewer", summary: "A persona that reviews text line by line.", publisher: "ab".repeat(32), licence: "CC-BY-4.0", bytes: 1204, installed_at: 1797580800, withdrawn: false, contains_scripts: false, mature: false, use: "none", uses: [] },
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

/** The answers of the four routes, and the listing text that `shareManifest` gives. */
export interface CommunityDemo {
  manifest(cid: unknown): string;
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
      const known = items.find((i) => i.cid === cid) ?? (cid === LISTED.cid ? LISTED : ITEMS.find((i) => i.cid === cid));
      return known ? manifestText(known) : "{}";
    },
    installed() {
      settle();
      // Copies, so that a view never holds the demo's own state.
      return ok(structuredClone({ ok: true, items: items.map(({ summary: _summary, ...i }) => ({ ...i, folder: `${INSTALLED}/${i.cid}` })), more: false, last }));
    },
    use(body) {
      settle();
      if (work) return refuse("busy", 409);
      let named: { name?: unknown; version?: unknown };
      try {
        named = JSON.parse(String(body.manifest)) as typeof named;
      } catch {
        return refuse("bad_manifest", 400);
      }
      const item = items.find((i) => i.name === named?.name && i.version === named?.version);
      if (!item) return refuse("not_installed", 404);
      if (item.withdrawn) return refuse("withdrawn", 409);
      if (item.use === "none") return refuse("no_use_for_kind", 409);
      const model = typeof body.model === "string" ? body.model : null;
      let finish: () => unknown;
      if (item.use === "adapter") {
        if (!model) return refuse("needs_model", 400);
        if (Object.hasOwn(NOT_FITTING, model)) return refuse(NOT_FITTING[model], 409);
        if (model !== FITTING.file) return refuse("no_such_model", 404);
        finish = () => {
          item.uses = [inUse()];
          return { kind: "lora", model: FITTING.served, label: `${item.title} ${item.version}`, layers: 48, rank: 16, strongest_percent: 6.7, state: "applied" };
        };
      } else if (item.use === "quorum") {
        finish = () => {
          const id = quorumId(item);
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
      const stopped = item.uses.filter((u) => u.state !== "off" && (body.model === undefined || u.target === body.model)).map((u) => u.target);
      if (!stopped.length) return refuse("not_in_use", 409);
      if (item.use === "adapter") {
        // An adapter stays prepared and is only switched off, as in the runtime's adapter store.
        for (const u of item.uses) if (stopped.includes(u.target)) Object.assign(u, { enabled: false, state: "off" });
      } else {
        item.uses = item.uses.filter((u) => !stopped.includes(u.target));
        if (item.use === "quorum") stopped.forEach(dropQuorum);
      }
      return ok({ ok: true, stopped });
    },
    remove(body) {
      settle();
      if (work) return refuse("busy", 409);
      const item = items.find((i) => i.cid === body.cid);
      if (!item) return refuse("not_installed", 404);
      if (item.use === "quorum") item.uses.forEach((u) => dropQuorum(u.target));
      items = items.filter((i) => i !== item);
      return ok({ ok: true });
    },
  };
}
