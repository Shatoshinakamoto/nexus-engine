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
 *          Also the trusted publishers (CSH-54/57) and the votes (CSH-50). A demo vote stays on this page.
 *          Kept items and the space for them (CSH-51/52) are made up too: nothing is shared.
 * Dependencies: bridge types only.
 */
import { MAX_REPORT_NOTE, REPORT_REASONS } from "../lib/shareReport";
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

/** What the demo search lists. */
export const DEMO_LISTINGS = [
  {
    cid: DEMO_SHARE_CID, publisher: "ab".repeat(32), pq: true, name: "sql-helper", version: "1.2.0", kind: "skill",
    title: "SQL helper", summary: "Writes careful SQL and explains each query.", licence: "MIT", bytes: 20480,
    family: null, mature: false, contains_scripts: false, pointer_only: false, created_at: "2026-12-20T10:00:00Z",
    categories: ["skills"], tags: ["sql", "databases"],
  },
  {
    cid: DEMO_ATLAS_CID, publisher: "cd".repeat(32), pq: false, name: "invoice-app-atlas", version: "1.0.0", kind: "embodied-pack",
    title: "Invoice app screen atlas", summary: "Recorded screens and steps for a demo invoice app.", licence: "MIT", bytes: 512000,
    family: null, mature: false, contains_scripts: false, pointer_only: false, created_at: "2026-12-21T09:00:00Z",
    categories: ["packs"], tags: ["embodied", "can-create-file", "can-print"],
    commons: { score: 596, ok_votes: 9, fail_votes: 1, warning: false },
  },
  {
    cid: DEMO_LORA_CID, publisher: "ef".repeat(32), pq: true, name: "sql-adapter", version: "1.0.0", kind: "lora",
    title: "SQL adapter", summary: "A small adapter that makes the demo model better at SQL.", licence: "Apache-2.0", bytes: 9437184,
    family: "qwen2", mature: false, contains_scripts: false, pointer_only: false, created_at: "2026-12-22T08:00:00Z",
    categories: ["adapters/sql"], tags: ["sql"], proofs: DEMO_PROOFS,
  },
];

/** CSH-34/49: the made-up base model of the demo adapter. */
export const DEMO_MODEL = {
  cid: "bafkreibm6jg3ux5qumhcn2b3flc3tyu6dmlb4xa7u5bf44yegnrjhc4yeq", publisher: "ef".repeat(32), pq: true, name: "demo-small", version: "1.0.0", kind: "model",
  title: "Demo small 0.5B", summary: "The small model that the SQL adapter was made for.", licence: "Apache-2.0", bytes: 491400032,
  family: "qwen2", mature: false, contains_scripts: false, pointer_only: false, created_at: "2026-12-22T07:00:00Z",
  categories: ["models"], tags: ["quant-q4-k-m"],
};
export const DEMO_MODEL_CID = DEMO_MODEL.cid;
/** CSH-31: made-up results for the demo model on two kinds of computers. */
const DEMO_HARDWARE = [
  {
    path: "demo-small-q4_k_m.gguf",
    classes: [
      {
        class: "gpu-24g", hosts: 5, hosts_with_card: 4, peak_memory_mib: 1331, memory_hosts: 3, like_yours: false,
        benchmarks: [{ benchmark: "gsm8k", title: "GSM8K", unit: "fraction", lower_is_better: false, hosts: 5, value_micro: 352_000, gap_milli: 352, worst_micro: 340_000, best_micro: 361_000, min_items: 1319, newest: "2026-12-24T09:00:00Z", tokens_per_second: 148.2, speed_hosts: 4 }],
      },
      {
        class: "cpu-avx2-32g", hosts: 2, hosts_with_card: 1, peak_memory_mib: 921, memory_hosts: 1, like_yours: true,
        benchmarks: [{ benchmark: "gsm8k", title: "GSM8K", unit: "fraction", lower_is_better: false, hosts: 2, value_micro: 347_000, gap_milli: 347, worst_micro: 347_000, best_micro: 355_000, min_items: 200, newest: "2026-12-23T18:00:00Z", tokens_per_second: 21.4, speed_hosts: 2 }],
      },
    ],
  },
];
/** CSH-53: a demo collection. Its last address is an item that this demo has never heard of. */
export const DEMO_KIT = {
  cid: "bafkreidq4t3nxwkmv5gzq7yplb2ha6rcfs4jeou3zdmxtn6wv7qkbyh2li", publisher: "ab".repeat(32), pq: true, name: "sql-starter-kit", version: "1.0.0", kind: "collection",
  title: "SQL starter kit", summary: "A small model, its adapter and a skill for SQL on an 8 GB laptop.", licence: "CC0-1.0", bytes: 612,
  family: null, mature: false, contains_scripts: false, pointer_only: false, created_at: "2026-12-23T08:00:00Z",
  categories: ["setups"], tags: ["starter-kit"],
};
const KIT_ITEMS = [
  { cid: DEMO_MODEL.cid, note: "Start with this model." },
  { cid: DEMO_LORA_CID, note: "Makes the model better at SQL." },
  { cid: DEMO_SHARE_CID, note: "" },
  { cid: "bafkreig5n2wq7xk4ybt3hzj6mvd2rcplf4eou7saq3xwtn5bk6yjh2dmvi", note: "Ask your hub for this one." },
];
const ALL_LISTINGS = [...DEMO_LISTINGS, DEMO_MODEL, DEMO_KIT];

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

/** One key on the demo's list of trusted publishers. */
interface DemoTrusted {
  key: string;
  name: string;
  since: string;
  /** The person has looked at the new items. */
  seen: boolean;
}
/** A model file that nobody here has: other people voted about it. */
const OTHER_FILE = `sha256:${"9a".repeat(32)}`;
/** The file of the demo model that the demo adapter fits. */
const FITTING_FILE = `sha256:${"12".repeat(32)}`;

/** What the demo knows about the votes of one item. */
interface DemoVotes {
  given: { works: boolean; with?: string; at: number }[];
  counts: { with?: string; works: number; broken: number }[];
  asked: number | null;
}

type Last = { state: "running" | "done" | "failed"; cid: string; kind: string; model: string | null; error: string | null; result: unknown };

/** The answers of the routes, the listing text that `shareManifest` gives, and what a download brings. */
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
  /** True for a key on the list of trusted publishers. */
  trusts(key: string): boolean;
  publishers(): CallResult;
  publisher(key: unknown): CallResult;
  setPublisher(body: Record<string, unknown>): CallResult;
  votes(cid: unknown): CallResult;
  askVotes(cid: unknown): CallResult;
  vote(body: Record<string, unknown>): CallResult;
  keeps(): CallResult;
  /** @param hub a demo hub is set, so the promise can be announced */
  keep(body: Record<string, unknown>, hub: boolean): CallResult;
  stopKeeping(cid: unknown): CallResult;
  keepers(cid: unknown): CallResult;
  needed(): CallResult;
  help(on: unknown): CallResult;
  space(capGb: unknown): CallResult;
  report(body: Record<string, unknown>): CallResult;
  related(body: Record<string, unknown>): CallResult;
  collection(cid: unknown): CallResult;
  hardware(cid: unknown): CallResult;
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
  /** Items reported in this demo. */
  const reported = new Set<string>();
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
  let trusted: DemoTrusted[] = [{ key: "ab".repeat(32), name: "Release tools team", since: "2026-12-20T09:00:00Z", seen: false }];
  /** Everything of one key: what the search lists and the newer version of the demo quorum. */
  const itemsOf = (key: string) => [
    ...DEMO_LISTINGS.filter((l) => l.publisher === key),
    ...(key === NEWER.publisher
      ? [{ ...DEMO_LISTINGS[0], cid: NEWER.cid, kind: NEWER.kind, name: NEWER.name, version: NEWER.version, title: NEWER.title, summary: NEWER.summary, bytes: NEWER.bytes, created_at: "2026-12-22T08:00:00Z", categories: ["quorums"], tags: [] }]
      : []),
  ];
  /** CSH-51/52: the promised items by address, and the space for shared items in GB. */
  const kept = new Map<string, { since: number; until: number; announced: boolean }>();
  let capGb = 20;
  let helps = false;
  const keepView = (notTold: string | null = null): CallResult => ok({
    ok: true, running: true, cap_gb: capGb, help: helps, helped_at: null, not_told: notTold,
    used_bytes: 1_240_000_000 + items.filter((i) => kept.has(i.cid)).reduce((n, i) => n + i.bytes, 0),
    items: items.filter((i) => kept.has(i.cid)).map((i) => ({ cid: i.cid, held: true, title: i.title, name: i.name, version: i.version, kind: i.kind, bytes: i.bytes, ...kept.get(i.cid) })),
  });
  const ballots = new Map<string, DemoVotes>();
  /** What the person used an item with. The demo adapter is in use from the start. */
  const tried = new Set<string>([DEMO_LORA_CID]);
  const votesOf = (cid: string): DemoVotes => ballots.get(cid) ?? { given: [], counts: [], asked: null };
  const voteView = (cid: unknown): CallResult => {
    settle();
    const item = items.find((i) => i.cid === cid);
    if (!item) return refuse("not_listed", 404);
    const v = votesOf(item.cid);
    const used = tried.has(item.cid) || item.uses.length > 0;
    const targets = !used ? [] : item.use === "adapter" ? [{ with: FITTING_FILE, label: FITTING.file }] : [{}];
    return ok(structuredClone({ ok: true, cid, tried: targets, given: v.given, counts: v.counts, asked: v.asked, why_not: used ? null : "not_used_here" }));
  };
  /** What others voted, plus the person's own demo votes. */
  const countVotes = (cid: string) => {
    const v = votesOf(cid);
    const counts = cid === DEMO_LORA_CID ? [{ with: FITTING_FILE, works: 11, broken: 1 }, { with: OTHER_FILE, works: 2, broken: 3 }] : ([] as DemoVotes["counts"]);
    for (const g of v.given) {
      let c = counts.find((x) => (x as { with?: string }).with === g.with) as DemoVotes["counts"][number] | undefined;
      if (!c) (counts as DemoVotes["counts"]).push((c = { ...(g.with ? { with: g.with } : {}), works: 0, broken: 0 }));
      c[g.works ? "works" : "broken"]++;
    }
    ballots.set(cid, { ...v, counts, asked: Math.floor(Date.now() / 1000) });
  };
  const quorumId = (i: DemoItem) => `hub-${i.name}-1a2b3c4d`;
  const dropQuorum = (id: string) => {
    const at = quorums.findIndex((q) => q.id === id);
    if (at >= 0) quorums.splice(at, 1);
  };

  return {
    manifest(cid) {
      const known = items.find((i) => i.cid === cid) ?? (cid === LISTED.cid ? LISTED : cid === DEMO_MODEL.cid ? DEMO_MODEL : cid === DEMO_KIT.cid ? DEMO_KIT : [...ITEMS, NEWER].find((i) => i.cid === cid));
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
      // It was used here, so the person can still vote after stopping it.
      if (item.uses.length) tried.add(item.cid);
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
      kept.delete(item.cid);
      return ok({ ok: true, kept: [] });
    },
    trusts: (key) => trusted.some((t) => t.key === key),
    publishers() {
      return ok({
        ok: true,
        trusted: trusted.map((t) => {
          const all = itemsOf(t.key);
          const fresh = t.seen ? [] : all.filter((l) => l.cid === NEWER.cid);
          return {
            key: t.key, name: t.name, since: t.since, items: all.length, withdrawn: false, new_total: fresh.length,
            new: fresh.map((l) => ({ cid: l.cid, kind: l.kind, name: l.name, version: l.version, title: l.title })),
          };
        }),
      });
    },
    publisher(key) {
      if (typeof key !== "string" || !/^[0-9a-f]{64}$/.test(key)) return refuse("bad_key", 422);
      const all = itemsOf(key);
      const mine = trusted.find((t) => t.key === key);
      // The made-up publisher of the withdrawn demo skill signed one version twice, so that the warning can be seen.
      const conflicts = key === "cd".repeat(32) ? [{ name: "invoice-app-atlas", version: "1.0.0", cid: DEMO_WITHDRAWN_CID, seen_at: "2026-12-22T09:00:00Z" }] : [];
      return ok(structuredClone({
        ok: true, key, trusted: mine !== undefined, name: mine?.name ?? "", withdrawn: false, listings: all,
        facts: { versions: all.length, items: all.length, mature: 0, first_seen: all.length ? "2026-12-20T10:00:00Z" : null, last_seen: null, conflicts },
      }));
    },
    setPublisher(body) {
      const { key, action, name } = body;
      if (typeof key !== "string" || !/^[0-9a-f]{64}$/.test(key)) return refuse("bad_key", 422);
      if (name !== undefined && (typeof name !== "string" || name.length > 60 || action !== "trust")) return refuse("bad_name", 422);
      const mine = trusted.find((t) => t.key === key);
      if (action === "trust") {
        if (mine) mine.name = name ?? mine.name;
        else trusted = [...trusted, { key, name: name ?? "", since: new Date().toISOString(), seen: true }];
      } else if (!mine) return refuse("not_trusted", 404);
      else if (action === "forget") trusted = trusted.filter((t) => t !== mine);
      else mine.seen = true;
      return this.publishers();
    },
    votes: voteView,
    askVotes(cid) {
      if (!items.some((i) => i.cid === cid)) return refuse("not_listed", 404);
      countVotes(String(cid));
      return voteView(cid);
    },
    vote(body) {
      const v = voteView(body.cid);
      if (!v.ok) return v;
      const d = v.data as { why_not: string | null; tried: { with?: string }[] };
      if (d.why_not) return refuse(d.why_not, 409);
      const target = typeof body.with === "string" ? body.with : undefined;
      if (typeof body.works !== "boolean" || !d.tried.some((t) => t.with === target)) return refuse("bad_with", 422);
      const cid = String(body.cid);
      const old = votesOf(cid);
      ballots.set(cid, { ...old, given: [...old.given.filter((g) => g.with !== target), { works: body.works, ...(target ? { with: target } : {}), at: Math.floor(Date.now() / 1000) }] });
      countVotes(cid);
      return voteView(cid);
    },
    keeps: () => keepView(),
    keep(body, hub) {
      const { cid, days, announce } = body;
      if (typeof days !== "number" || !Number.isInteger(days) || days < 1 || days > 30) return refuse("bad_days", 422);
      const item = items.find((i) => i.cid === cid);
      if (!item) return refuse("not_listed", 404);
      if (item.withdrawn) return refuse("withdrawn", 409);
      const since = Math.floor(Date.now() / 1000);
      kept.set(item.cid, { since, until: since + days * 86400, announced: announce === true && hub });
      return keepView(announce === true && !hub ? "no hub is set" : null);
    },
    stopKeeping: (cid) => (kept.delete(String(cid)) ? keepView() : refuse("not_kept", 404)),
    keepers(cid) {
      const item = items.find((i) => i.cid === cid);
      if (!item) return refuse("not_listed", 404);
      // Two made-up others keep the demo adapter, one of them its publisher.
      const others = cid === DEMO_LORA_CID ? 2 : 0;
      const mine = kept.get(item.cid);
      const providers = others + (mine?.announced ? 1 : 0);
      const until = Math.max(others ? Math.floor(Date.now() / 1000) + 9 * 86400 : 0, mine?.announced ? mine.until : 0);
      return ok({ ok: true, cid, providers, publisher_online: others > 0, covered_until: until || null, state: providers >= 3 ? "healthy" : providers ? "few" : "none" });
    },
    // Two made-up others keep the demo adapter; nobody keeps the rest.
    needed: () => ok({
      ok: true, listed: 7,
      items: items.filter((i) => !i.withdrawn && !kept.has(i.cid)).map((i) => ({
        cid: i.cid, title: i.title, name: i.name, version: i.version, bytes: i.bytes, providers: i.cid === DEMO_LORA_CID ? 2 : 0,
        covered_until: i.cid === DEMO_LORA_CID ? Math.floor(Date.now() / 1000) + 9 * 86400 : null,
      })).sort((a, b) => a.providers - b.providers),
    }),
    help(on) {
      if (typeof on !== "boolean") return refuse("invalid request", 422);
      helps = on;
      return keepView();
    },
    space(cap) {
      if (typeof cap !== "number" || !Number.isInteger(cap) || cap < 1 || cap > 2000) return refuse("bad_cap", 422);
      capGb = cap;
      return keepView();
    },
    collection(cid) {
      if (cid !== DEMO_KIT.cid) return refuse(ALL_LISTINGS.some((l) => l.cid === cid) ? "not_a_collection" : "not_listed", 404);
      const rows = KIT_ITEMS.map((m) => {
        const l = ALL_LISTINGS.find((x) => x.cid === m.cid);
        const item = l && { kind: l.kind, name: l.name, version: l.version, title: l.title, publisher: l.publisher, licence: l.licence, bytes: l.bytes, contains_scripts: l.contains_scripts, mature: l.mature };
        return { ...m, installed: items.some((i) => i.cid === m.cid), withdrawn: false, item: item ?? null };
      });
      return ok({ ok: true, cid, items: rows });
    },
    hardware(cid) {
      if (!items.some((i) => i.cid === cid) && !ALL_LISTINGS.some((l) => l.cid === cid)) return refuse("not_listed", 404);
      return ok({ ok: true, cid, running: true, records: 41, ram_gib: 32, max_age_days: 30, min_items: 100, files: cid === DEMO_MODEL.cid ? DEMO_HARDWARE : [] });
    },
    related({ cid, model }) {
      const models = [
        { file: FITTING.file, shown: FITTING.file },
        { file: "demo-mid-1.5b-q4.gguf", shown: "demo-mid-1.5b-q4.gguf" },
      ];
      if (cid !== undefined) {
        if (!items.some((i) => i.cid === cid) && !ALL_LISTINGS.some((l) => l.cid === cid)) return refuse("not_listed", 404);
        const listings = cid === DEMO_LORA_CID ? [{ relation: "exact_file", ...DEMO_MODEL }] : cid === DEMO_MODEL.cid ? [{ relation: "exact_file", ...DEMO_LISTINGS[2] }] : [];
        return ok({ ok: true, cid, listings });
      }
      if (model === undefined) return ok({ ok: true, models });
      if (!models.some((m) => m.file === model)) return refuse("no_such_model", 404);
      const fits = model === FITTING.file;
      const row = { grade: "compatible_variant", reason: "every changed layer exists with the same sizes; this may be a different fine-tune, so results can differ", ...DEMO_LISTINGS[2] };
      return ok({ ok: true, model, listings: fits ? [row] : [], other_size: fits ? 0 : 1 });
    },
    report({ cid, reason, note = "" }) {
      if (typeof cid !== "string" || !/^bafkrei[a-z2-7]{52}$/.test(cid)) return refuse("bad_cid", 422);
      if (!(REPORT_REASONS as readonly unknown[]).includes(reason)) return refuse("bad_reason", 422);
      if (typeof note !== "string" || note.length > MAX_REPORT_NOTE) return refuse("bad_note", 422);
      const counted = !reported.has(cid);
      reported.add(cid);
      return ok({ ok: true, cid, counted, status: "open" });
    },
  };
}
