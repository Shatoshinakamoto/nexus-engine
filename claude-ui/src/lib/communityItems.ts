/**
 * File: claude-ui/src/lib/communityItems.ts
 * Purpose: pure logic of the "My community items" card on the Swarm page (community sharing hub plan rows CSH-46, CSH-47
 *          and CSH-48, docs/features/community-sharing-hub.md): what is installed from the community, what uses each
 *          item, whether a newer version is listed, and what the running or last request to use one did, in plain
 *          sentences.
 * Security: CWE-20 / NIST SP 800-53 SI-10 (every field is type-checked against an allow-list), CWE-345 (which button an
 *          item gets is decided by the kind table here, never by the answer alone), CWE-150 / CWE-117 (control and
 *          direction-override characters are removed), CWE-400 (rows, lists and texts are capped), CWE-79 (the text is
 *          only ever rendered as React text nodes), OWASP ASVS V5.1.
 * Inputs:  untyped JSON of `GET /v1/nexus/swarm/share/installed`, and the refusal codes of the use, stop and remove
 *          routes (crates/nexus-runtime).
 * Outputs: typed rows, sentences and badge texts. No DOM, no network.
 * Trust boundary: the runtime is local, but titles, names and layer names in its answers come from a stranger's signed
 *          manifest or adapter file, so nothing in them is trusted.
 * Dependencies: lib/sharePreview (cleanText, gradeLabel, parseProofCount, SHARE_KINDS), lib/shareUpdate (parseUpdate); no
 *               third-party package.
 */
import { cleanText, gradeLabel, parseProofCount, SHARE_KINDS, type ShareKind } from "./sharePreview";
import { parseUpdate, type ItemUpdate } from "./shareUpdate";

/** Most items read from one answer; a longer list is cut and the card says so. */
export const MAX_ITEMS = 200;
/** Most uses read for one item. */
const MAX_USES = 32;
/** A change to one layer above this many percent gets a note: the adapter changes the model strongly. */
export const STRONG_PERCENT = 20;

/** The address of a manifest: CIDv1, raw codec, SHA-256 (`nexus-share cid`). */
const ITEM_CID = /^bafkrei[a-z2-7]{52}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const VERSION = /^\d{1,6}\.\d{1,6}\.\d{1,6}$/;

/** What an item can be used as. */
export type UseWay = "adapter" | "quorum" | "skill" | "model" | "none";

/** The kinds that can be used with one click, and as what. Every other kind only shows where its files are. */
const WAY_OF_KIND: Partial<Record<ShareKind, UseWay>> = { lora: "adapter", quorum: "quorum", skill: "skill", model: "model" };

/** The kinds in words for a person. */
export const KIND_TEXT: Record<ShareKind, string> = {
  quorum: "Quorum", lora: "LoRA adapter", skill: "Skill", router: "Router setup", settings: "Settings", mcp: "MCP server",
  prompt: "Prompt", runtime: "Runtime setup", "embodied-pack": "Embodied pack", "nxdb-pack": "NXDB pack", model: "Model",
  workflow: "Workflow", dataset: "Dataset", collection: "Collection",
};

const USE_STATES = ["applied", "next_load", "refused", "off", "ready"] as const;
/** How far a use has come: an adapter is applied, waits for the next load, is refused or off; the rest is ready. */
export type UseState = (typeof USE_STATES)[number];

/** One place that uses an item. */
export interface ItemUse {
  /** The id the stop request takes: a served model name, a quorum id or a skill folder. */
  target: string;
  label: string;
  enabled: boolean;
  state: UseState;
  /** Why an adapter was refused (a code for {@link itemRefusal}). */
  reason: string | null;
  /** The strongest change to one layer, in percent of that layer. Adapters only. */
  strongestPercent: number | null;
}

/** One installed community item. */
export interface CommunityItem {
  cid: string;
  kind: ShareKind;
  name: string;
  version: string;
  title: string;
  /** The publisher's key (64 hex characters), or null when the runtime could not read it. */
  publisher: string | null;
  licence: string | null;
  bytes: number;
  /** Unix seconds, 0 when not stated. */
  installedAt: number;
  /** Withdrawn by the hub's authority: it can only be stopped and removed. */
  withdrawn: boolean;
  containsScripts: boolean;
  mature: boolean;
  /** Signed test records that came with the item (CSH-28); 0 when it has none. */
  proofs: number;
  /** A higher version that the same key has signed and that is listed on this computer (CSH-47), or null. */
  update: ItemUpdate | null;
  way: UseWay;
  uses: ItemUse[];
  /** The folder with the item's files, or an empty text when it is not an absolute path. */
  folder: string;
}

/** What a finished request to use an item made. */
export type UseResult =
  | { kind: "lora"; model: string; label: string; layers: number; rank: number; strongestPercent: number | null; state: "applied" | "next_load" }
  | { kind: "quorum"; quorum: string; name: string; kept: string[] }
  | { kind: "skill"; name: string; folder: string; kept: string[] }
  | { kind: "model"; models: string[] };

/** The running or last request to use an item. */
export interface UseJob {
  state: "running" | "done" | "failed";
  cid: string;
  kind: ShareKind | null;
  /** The model the adapter is fitted to (adapters only). */
  model: string | null;
  error: string | null;
  result: UseResult | null;
}

/** The checked answer of `shareInstalled`. */
export interface InstalledItems {
  items: CommunityItem[];
  /** More items are installed than are listed here. */
  more: boolean;
  last: UseJob | null;
}

const rec = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const count = (v: unknown): number => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : 0);
const isKind = (v: unknown): v is ShareKind => typeof v === "string" && (SHARE_KINDS as readonly string[]).includes(v);

/** A text with at least one visible character, cleaned and capped; null for anything else. */
function text(v: unknown, max: number): string | null {
  const t = cleanText(v, max)?.trim();
  return t ? t : null;
}

/** A percentage from 0 to 100,000 with at most one decimal; null for anything else. */
function percent(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) && v >= 0 && v <= 100_000 ? Math.round(v * 10) / 10 : null;
}

/** An absolute folder path as the runtime writes it (`/...`, `C:\...` or `\\...`), or an empty text. */
function folderPath(v: unknown): string {
  const t = cleanText(v, 4096) ?? "";
  // SECURITY: a relative path would be resolved against another folder than the one the runtime meant (CWE-22).
  return /^(\/|[A-Za-z]:[\\/]|\\\\)/.test(t) ? t : "";
}

function parseUse(v: unknown): ItemUse | null {
  const o = rec(v);
  const target = text(o.target, 4096);
  const state = USE_STATES.find((s) => s === o.state);
  // SECURITY: a use without an id or with an unknown state is dropped, not guessed (CWE-20).
  if (!target || !state) return null;
  return {
    target,
    label: text(o.label, 200) ?? target.slice(0, 200),
    enabled: o.enabled === true,
    state,
    reason: text(o.reason, 300),
    strongestPercent: percent(o.strongest_percent),
  };
}

/**
 * Reads one installed item. Null for anything malformed, so a broken row is dropped instead of shown.
 *
 * Security: the kind must be a known one and the address a manifest address (CWE-20). What the item can be used as
 * comes from {@link WAY_OF_KIND}; the answer can only say "not" (CWE-345).
 */
export function parseItem(v: unknown): CommunityItem | null {
  const o = rec(v);
  const name = text(o.name, 64);
  if (typeof o.cid !== "string" || !ITEM_CID.test(o.cid) || !isKind(o.kind) || !name) return null;
  const way = WAY_OF_KIND[o.kind];
  return {
    cid: o.cid,
    kind: o.kind,
    name,
    version: typeof o.version === "string" && VERSION.test(o.version) ? o.version : "?",
    title: text(o.title, 120) ?? name,
    publisher: typeof o.publisher === "string" && HEX64.test(o.publisher) ? o.publisher : null,
    licence: text(o.licence, 64),
    bytes: count(o.bytes),
    installedAt: count(o.installed_at),
    withdrawn: o.withdrawn === true,
    containsScripts: o.contains_scripts === true,
    mature: o.mature === true,
    proofs: parseProofCount(o.proofs, o.kind),
    update: parseUpdate(o.update),
    way: way !== undefined && o.use === way ? way : "none",
    uses: (Array.isArray(o.uses) ? o.uses : []).slice(0, MAX_USES).map(parseUse).filter((u): u is ItemUse => u !== null),
    folder: folderPath(o.folder),
  };
}

/**
 * The item in use that `i` is a newer version of. Using `i` takes its place, so the card says so first.
 *
 * @param items every installed item
 */
export function olderInUse(items: readonly CommunityItem[], i: CommunityItem): CommunityItem | undefined {
  return items.find((o) => o.update?.cid === i.cid && o.uses.some(canStop));
}

/** Reads a `kept` list: what the person had changed since, so it was not taken away. */
export function parseKept(v: unknown): string[] {
  return (Array.isArray(v) ? v : []).slice(0, MAX_USES).map((k) => text(k, 4096)).filter((k): k is string => k !== null);
}

/**
 * The sentence about things that stay after an item was stopped, removed or replaced by another version, because the
 * person changed them; an empty text when there are none.
 *
 * @param way what the item was used as
 * @param kept a quorum id, a folder, or file names in the models folder (see {@link parseKept})
 */
export function keptText(way: UseWay, kept: string[]): string {
  if (!kept.length) return "";
  const what = kept.join(", ");
  switch (way) {
    case "quorum": return `You have changed this quorum, so it stays in Runtime › Quorums as ${what}.`;
    case "skill": return `You have changed files of this skill, so your copy is kept in ${what}.`;
    default: return `NEXUS did not put this there, so it stays in your models folder: ${what}.`;
  }
}

function parseResult(v: unknown): UseResult | null {
  const o = rec(v);
  switch (o.kind) {
    case "lora": {
      const model = text(o.model, 200);
      if (!model || (o.state !== "applied" && o.state !== "next_load")) return null;
      return { kind: "lora", model, label: text(o.label, 200) ?? model, layers: count(o.layers), rank: count(o.rank), strongestPercent: percent(o.strongest_percent), state: o.state };
    }
    case "quorum": {
      const quorum = text(o.quorum, 128);
      return quorum ? { kind: "quorum", quorum, name: text(o.name, 200) ?? quorum, kept: parseKept(o.kept) } : null;
    }
    case "skill": {
      const name = text(o.name, 128);
      return name ? { kind: "skill", name, folder: folderPath(o.folder), kept: parseKept(o.kept) } : null;
    }
    case "model": {
      const models = (Array.isArray(o.models) ? o.models : []).slice(0, MAX_USES).map((m) => text(m, 200)).filter((m): m is string => m !== null);
      return models.length ? { kind: "model", models } : null;
    }
    default:
      return null;
  }
}

/** Reads the running or last request; null when there was none or it is malformed. */
export function parseUseJob(v: unknown): UseJob | null {
  const o = rec(v);
  if ((o.state !== "running" && o.state !== "done" && o.state !== "failed") || typeof o.cid !== "string" || !ITEM_CID.test(o.cid)) return null;
  return {
    state: o.state,
    cid: o.cid,
    kind: isKind(o.kind) ? o.kind : null,
    model: text(o.model, 255),
    error: text(o.error, 300),
    result: parseResult(o.result),
  };
}

/** Reads the answer of `shareInstalled`; null when it is not one (an older runtime, or a refusal). */
export function parseInstalled(v: unknown): InstalledItems | null {
  const o = rec(v);
  if (o.ok !== true || !Array.isArray(o.items)) return null;
  return {
    items: o.items.slice(0, MAX_ITEMS).map(parseItem).filter((i): i is CommunityItem => i !== null),
    more: o.more === true || o.items.length > MAX_ITEMS,
    last: parseUseJob(o.last),
  };
}

/** The refusal in a 2xx answer body, or null when the body says `ok`. The routes answer 4xx; this is the safety net. */
export function bodyRefusal(v: unknown): string | null {
  const o = rec(v);
  return o.ok === true ? null : (text(o.error, 300) ?? "use_failed");
}

/** ` (name)` when the refusal names something, else nothing. */
const named = (detail: string): string => (detail ? ` (${detail})` : "");

/** One sentence per refusal code of the runtime. The argument is the text after the colon, already cleaned. */
const SENTENCES: Record<string, (detail: string) => string> = {
  bad_cid: () => "The address of this item is not valid.",
  bad_manifest: () => "The listing of this item could not be read, so nothing was done.",
  not_installed: () => "This item is not on this computer any more.",
  withdrawn: () => "The hub's authority has withdrawn this item, so it cannot be used. You can stop using it and remove it.",
  busy: () => "NEXUS is still working on another item. Try again when that is done.",
  files_in_use: () => "A file of this item is still open, for example in an answer that is being written. Wait a moment, then try again.",
  files_changed: () => "The files of this item have changed since it was installed, so it is not used. Remove it and get it again.",
  needs_model: () => "Choose the model that the adapter is for.",
  bad_model: () => "This model name is not valid.",
  no_such_model: () => "This model is not on this computer any more. Check your models again.",
  model_unreadable: () => "The file of this model could not be read.",
  no_identity: () => "NEXUS could not read this computer's own signing key. It needs the key to prepare an adapter.",
  does_not_fit: (d) => {
    const g = gradeLabel(d);
    return g ? `This adapter cannot be used with this model. The check says: ${g.label}.` : "This adapter cannot be used with this model.";
  },
  no_use_for_kind: () => "NEXUS cannot use this kind of item with one click yet. Its files stay in their folder.",
  name_taken: () => "There already is something with this name. Rename or remove it first, then try again.",
  not_in_use: () => "This item is not in use.",
  bad_quorum: () => "This quorum does not follow the rules for quorums, so it is not added.",
  direct_load_off: () => 'This model is loaded straight from its own file, and that is switched off. Switch on "Direct loading" under Runtime › Model formats, then try again.',
  stale_adapters: () => "This model still has adapters of your own that belong to an older version of its file. Delete them under Model Workshop › Passive training, then try again.",
  used_unreadable: () => "NEXUS cannot read its own list of the items in use, so it changes nothing. To start with an empty list, move the file used.json out of the swarm/share folder.",
  hub_settings_unreadable: () => "The saved hub settings are damaged, so NEXUS cannot check whether this item was withdrawn. Enter them again in the hub card.",
  revocations_unreadable: () => "The saved list of withdrawn items is damaged, so nothing new is used. Get new listings from the hub to fetch it again.",
  too_strong: (d) =>
    `This adapter would change one layer of the model by ${/^\d{1,6}(\.\d{1,3})?$/.test(d) ? `${d} percent` : "too much"}. The limit is 50 percent, because a stronger change usually comes from a damaged or wrongly scaled adapter.`,
  no_room: () => "There is no room for it. Free some disk space, or remove items that you no longer use.",
  use_failed: () => "NEXUS could not finish this. The log of the runtime on Home says more.",
  // Reading the signed test records of an item (crates/nexus-runtime/src/share_proof.rs).
  not_listed: () => "This item is not in the list of this computer any more. Search again.",
  listing_unavailable: () => "The list of community items on this computer could not be read.",
  // Publishers (crates/nexus-runtime/src/share_publishers.rs).
  bad_key: () => "This is not a publisher key.",
  bad_name: () => "A label has at most 60 characters, without line breaks.",
  not_trusted: () => "This publisher is not on your list any more.",
  too_many_publishers: () => "You trust 256 publishers already. Take one off your list first.",
  publishers_unreadable: () =>
    "NEXUS cannot read your list of trusted publishers, so it changes nothing. To start with an empty list, move the file publishers.json out of the swarm/share folder.",
  publishers_unavailable: () => "The publishers could not be read.",
  // Votes (crates/nexus-runtime/src/share_vote.rs).
  scored_by_replays: () => "Packs take no votes. Their score comes from people who replayed them.",
  own_item: () => "You published this item, so you cannot vote for it.",
  not_used_here: () => "You can vote after you have used this item on this computer.",
  bad_with: () => "You have not used the item with this model on this computer.",
  bad_note: () => "A note has at most 280 characters, without line breaks.",
  votes_unreadable: () =>
    "NEXUS cannot read its own list of votes, so it changes nothing. To start with an empty list, move the file votes.json out of the swarm/share folder.",
  bad_votes: () => "The hub sent votes that NEXUS could not read, so none are shown.",
  votes_unavailable: () => "The votes could not be read.",
  // Comparing two versions of an item (crates/nexus-runtime/src/share_update.rs).
  not_an_update: () => "This is not a newer version of the item you have.",
  too_many_proofs: () => "This item names more signed test records than one item may hold, so they are not read.",
  proofs_too_big: () => "The signed test records of this item are larger than one item may hold, so they are not read.",
  // The adapter converter (crates/nexus-runtime/src/adapter_bind.rs). It uses an adapter exactly or not at all.
  update_refused: (d) => `The adapter file did not pass the check of NEXUS updates${named(d)}.`,
  bad_adapter_config: (d) => `The settings file of the adapter is damaged or not complete${named(d)}.`,
  option_unsupported: (d) => `The adapter was trained with an option that NEXUS cannot carry over exactly${named(d)}, so it is not used.`,
  base_changed_by_training: (d) => `The adapter was trained with a method that changes the model itself first${named(d)}. It only works with that changed model, so it is not used.`,
  adapter_unreadable: (d) => `The adapter file could not be read${named(d)}.`,
  not_plain_lora: (d) => `This is not a plain LoRA adapter${named(d)}, so NEXUS cannot use it.`,
  layer_unknown: (d) => `The adapter changes a layer that NEXUS does not know${named(d)}.`,
  layer_not_allowed: (d) => `The adapter changes a part of the model that NEXUS does not let an adapter change${named(d)}.`,
  layer_missing: (d) => `The adapter changes a layer that this model does not have${named(d)}.`,
  shape_mismatch: (d) => `A layer of the adapter has another size than the same layer of this model${named(d)}.`,
  rank_mismatch: (d) => `The two halves of a layer in the adapter do not belong together${named(d)}.`,
  rank_too_high: (d) => `The adapter is too large${d ? `: rank ${d}` : ""}. The limit is rank 128.`,
  row_order_unknown: (d) => `NEXUS does not know how this model family orders its numbers${named(d)}, so the adapter is not used.`,
  too_many_layers: () => "The adapter changes more layers than NEXUS accepts.",
  adapter_too_large: (d) => `The prepared adapter would be too large${/^\d{1,9}$/.test(d) ? `: ${d} MiB` : ""}. The limit is 512 MiB.`,
  bad_strength: () => "The adapter states a strength that is not a usable number.",
  // Why a prepared adapter is refused when its model is loaded (crates/nexus-runtime/src/adapter_generations.rs).
  base_changed: () => "The file of the model has changed since the adapter was fitted to it. Stop using the adapter, then use it with this model again.",
  wrong_base: () => "The file of the model has changed since the adapter was fitted to it. Stop using the adapter, then use it with this model again.",
  hash_mismatch: () => "The prepared adapter file was changed on this computer. Stop using the adapter, then use it with this model again.",
  generation_unreadable: () => "The prepared adapter file could not be read. Stop using the adapter, then use it with this model again.",
};

/** What the shell adds to every 404 answer (claude-rust core/src/http.rs `reply_error`). */
const SHELL_404 = " (this version of the service may not have that feature)";

/**
 * A refusal of the use, stop and remove routes in plain words. A code without a sentence here gives a plain fallback
 * that names the code; a text that is no code (such as "nexus-runtime is not running") is shown as it is.
 *
 * Security: the text is cleaned and capped before anything is looked up (CWE-150, CWE-400), the pattern is linear
 * (CWE-1333), and the table is only read by its own keys, so a code such as `constructor` finds nothing (CWE-1321).
 *
 * @param error `code`, `code:detail` or a plain text
 */
export function itemRefusal(error: string | null | undefined): string {
  let t = text(error, 300) ?? "";
  if (t.endsWith(SHELL_404)) t = t.slice(0, -SHELL_404.length);
  const m = /^([a-z][a-z0-9_]{1,40})(?::(.*))?$/.exec(t);
  if (!m) return t || "NEXUS gave no reason.";
  const sentence = Object.hasOwn(SENTENCES, m[1]) ? SENTENCES[m[1]] : undefined;
  // A detail is one name or number. A longer text after the colon would not read well inside a sentence.
  const detail = m[2] !== undefined && /^\S+$/.test(m[2]) ? m[2] : "";
  return sentence ? sentence(detail) : `NEXUS refused this (${t}).`;
}

/** True while the use can be stopped: everything but an adapter that is already switched off. */
export function canStop(u: ItemUse): boolean {
  return u.state !== "off";
}

/** The badge of one use. */
export function stateBadge(way: UseWay, u: ItemUse): { text: string; tone: "ok" | "info" | "warn" | "neutral" } {
  switch (u.state) {
    case "applied": return { text: "In use", tone: "ok" };
    case "next_load": return { text: "Starts at the next load", tone: "info" };
    case "refused": return { text: "Not used", tone: "warn" };
    case "off": return { text: "Off", tone: "neutral" };
    case "ready":
      return { text: way === "quorum" ? "In your quorums" : way === "skill" ? "In your skills" : way === "model" ? "In My Models" : "Ready", tone: "ok" };
  }
}

/** What one use means, in one or two sentences. A skill has none: the card shows its folder. */
export function stateText(way: UseWay, u: ItemUse): string {
  const strongest = u.strongestPercent !== null ? ` Strongest change to one layer: ${u.strongestPercent} percent.` : "";
  switch (u.state) {
    case "applied": return `This model answers with the adapter.${strongest}`;
    case "next_load": return `This model answers with the adapter as soon as it is loaded again.${strongest}`;
    case "refused": return `This model answers without the adapter. ${itemRefusal(u.reason ?? "use_failed")}`;
    case "off": return "This model answers without the adapter.";
    case "ready":
      return way === "quorum" ? "You find it in Runtime › Quorums." : way === "model" ? "You can load it like every other model." : "";
  }
}

/** True for an adapter in use (or about to be) whose strongest change is above {@link STRONG_PERCENT} percent. */
export function isStrong(u: ItemUse): boolean {
  return (u.state === "applied" || u.state === "next_load") && u.strongestPercent !== null && u.strongestPercent > STRONG_PERCENT;
}

/** What using an item does, said before the person chooses it. */
export const WAY_TEXT: Record<UseWay, string> = {
  adapter: "An adapter changes how one model answers until you stop using it. The file of the model stays as it is.",
  quorum: "This adds a community quorum to Runtime › Quorums.",
  skill: "This copies the files to your skills folder. Nothing in them is run.",
  model: "This makes the model show up in My Models.",
  none: "NEXUS cannot use this kind of item with one click yet. Its files are in this folder:",
};

/**
 * The grey line under an item's title: kind, size, licence, short publisher key and the day it was installed.
 *
 * @param i the item
 * @param size the item's size as text (lib/sharePreview `formatBytes`)
 */
export function itemFacts(i: CommunityItem, size: string): string {
  return [
    KIND_TEXT[i.kind],
    size,
    i.licence,
    i.publisher ? `publisher key ${i.publisher.slice(0, 16)}…` : "publisher not known",
    i.installedAt ? `installed ${new Date(i.installedAt * 1000).toLocaleDateString()}` : null,
  ].filter((x) => x !== null).join(" · ");
}

/** What is being done right now, for the "Working" line of an item. */
export function workingText(job: UseJob): string {
  switch (job.kind) {
    case "lora": return `Fitting the adapter to ${job.model ?? "the model"}. This can take some minutes for a large model.`;
    case "quorum": return "Adding the quorum to your quorums.";
    case "skill": return "Copying the files to your skills folder.";
    case "model": return "Adding the model to My Models.";
    default: return "Preparing the item.";
  }
}

/** The message shown once when a request is done. */
export function doneText(r: UseResult | null): { title: string; detail: string } {
  switch (r?.kind) {
    case "lora": {
      const strongest = r.strongestPercent !== null ? ` The strongest change to one layer is ${r.strongestPercent} percent.` : "";
      return r.state === "applied"
        ? { title: `${r.model} now uses the adapter`, detail: `${r.layers} layers are changed.${strongest}` }
        : { title: "The adapter is ready", detail: `${r.model} uses it as soon as the model is loaded again.${strongest}` };
    }
    case "quorum": {
      // An older version that the person had changed is not written over: it moves to a place of its own.
      const own = r.kept.length ? ` You had changed the version before, so your copy stays there as ${r.kept.join(", ")}.` : "";
      return { title: "Added to your quorums", detail: `${r.name} is in Runtime › Quorums.${own}` };
    }
    case "skill": return { title: "Added to your skills", detail: `${r.name} is in your skills folder. Choose "Attach in Develop" to use it in a chat. ${keptText("skill", r.kept)}`.trimEnd() };
    case "model": return { title: "Added to My Models", detail: r.models.join(", ") };
    default: return { title: "Done", detail: "" };
  }
}
