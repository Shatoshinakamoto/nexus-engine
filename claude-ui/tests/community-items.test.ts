/**
 * File: claude-ui/tests/community-items.test.ts
 * Purpose: CSH-46 / CSH-48 logic of the desktop card "My community items": the reader of the runtime's installed list
 *          and use request, the plain sentence for every refusal code, the texts of a use, the bridge's allow-listed
 *          routes, and the demo flow (use, stop, remove) that the browser preview and the browser test run on.
 * Security exercised: CWE-20 (hostile rows, kinds, states, numbers and paths are dropped or replaced), CWE-345 (an
 *          answer cannot give a kind a use it does not have), CWE-150 / CWE-117 (control and direction characters never
 *          reach shown text), CWE-400 (rows and texts are capped), CWE-1321 (a prototype name is no refusal code),
 *          CWE-915 (unknown body keys are dropped), NIST SP 800-53 AC-3 (using and removing need a confirmation).
 * Dependencies: node:test, node:assert; react-dom/server for the fit list's markup.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  bodyRefusal, canStop, doneText, isStrong, itemFacts, itemRefusal, keptText, KIND_TEXT, MAX_ITEMS, parseInstalled, parseItem, parseKept, parseUseJob,
  stateBadge, stateText, STRONG_PERCENT, WAY_TEXT, workingText, type CommunityItem, type ItemUse,
} from "../src/lib/communityItems";
import { SHARE_KINDS } from "../src/lib/sharePreview";
import { parseDetail } from "../src/lib/communityShare";
import { resolveEndpoint, RUNTIME_ENDPOINTS } from "../src/shared/endpoints";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS, type Bridge } from "../src/bridge/types";
import { createMockBridge } from "../src/bridge/mock";
import { DEMO_LORA_CID, DEMO_SHARE_CID } from "../src/bridge/mockCommunity";

const CID = DEMO_LORA_CID;
/** One installed adapter as the runtime sends it. */
const row = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  cid: CID, kind: "lora", name: "sql-adapter", version: "1.0.0", title: "SQL adapter", publisher: "ef".repeat(32), licence: "Apache-2.0", bytes: 9437184,
  installed_at: 1797926400, withdrawn: false, contains_scripts: false, mature: false, use: "adapter", folder: `/home/you/.nexus/swarm/share/installed/${CID}`,
  uses: [{ target: "qwen2.5-0.5b", label: "qwen2.5-0.5b", enabled: true, state: "applied", reason: null, strongest_percent: 6.7 }],
  ...over,
});
const item = (over: Record<string, unknown> = {}): CommunityItem => parseItem(row(over)) as CommunityItem;
const use = (over: Partial<ItemUse> = {}): ItemUse => ({ target: "m", label: "m", enabled: true, state: "applied", reason: null, strongestPercent: 6.7, ...over });

describe("installed items", () => {
  it("reads an item, its use and the last request", () => {
    const a = parseInstalled({
      ok: true, items: [row()], more: true,
      last: { state: "done", cid: CID, kind: "lora", model: "qwen2.5-0.5b-q4.gguf", error: null, result: { kind: "lora", model: "qwen2.5-0.5b", label: "SQL adapter 1.0.0", layers: 168, rank: 16, strongest_percent: 6.72, state: "next_load" } },
    });
    assert.ok(a);
    assert.equal(a.more, true);
    assert.deepEqual(a.items[0], {
      cid: CID, kind: "lora", name: "sql-adapter", version: "1.0.0", title: "SQL adapter", publisher: "ef".repeat(32), licence: "Apache-2.0", bytes: 9437184, installedAt: 1797926400,
      withdrawn: false, containsScripts: false, mature: false, proofs: 0, update: null, way: "adapter", folder: `/home/you/.nexus/swarm/share/installed/${CID}`,
      uses: [{ target: "qwen2.5-0.5b", label: "qwen2.5-0.5b", enabled: true, state: "applied", reason: null, strongestPercent: 6.7 }],
    });
    assert.deepEqual(a.last, {
      state: "done", cid: CID, kind: "lora", model: "qwen2.5-0.5b-q4.gguf", error: null,
      result: { kind: "lora", model: "qwen2.5-0.5b", label: "SQL adapter 1.0.0", layers: 168, rank: 16, strongestPercent: 6.7, state: "next_load" },
    });
  });

  it("reads nothing from an older runtime or a refusal", () => {
    for (const bad of [null, undefined, "x", 5, [], {}, { ok: true }, { ok: false, items: [] }, { ok: "true", items: [] }, { ok: true, items: "x" }]) assert.equal(parseInstalled(bad), null, JSON.stringify(bad));
    assert.deepEqual(parseInstalled({ ok: true, items: [] }), { items: [], more: false, last: null });
  });

  it("drops a row without a real address, a known kind or a name", () => {
    for (const bad of [
      null, [], "x", row({ cid: "bafkreix" }), row({ cid: `${CID}a` }), row({ cid: CID.toUpperCase() }), row({ cid: 5 }), row({ cid: `../${CID}` }),
      row({ kind: "app" }), row({ kind: "constructor" }), row({ kind: ["lora"] }), row({ name: "" }), row({ name: "\u202e" }), row({ name: 5 }),
    ]) assert.equal(parseItem(bad), null, JSON.stringify(bad));
    const many = parseInstalled({ ok: true, items: Array.from({ length: MAX_ITEMS + 5 }, () => row()), more: false });
    assert.equal(many?.items.length, MAX_ITEMS);
    assert.equal(many?.more, true, "a cut list says that there is more");
  });

  it("replaces hostile values instead of showing them", () => {
    const i = item({
      title: `  Nice\u202e\u0007 ${"x".repeat(500)}`, version: "1.0", publisher: "EF".repeat(32), licence: { a: 1 }, bytes: -5, installed_at: "now", withdrawn: "yes",
      contains_scripts: 1, mature: "true", folder: "../../etc", uses: "x",
    });
    assert.ok(i.title.startsWith("Nice") && i.title.length <= 120 && !/[\u0000-\u001f\u202e]/.test(i.title), i.title);
    assert.deepEqual([i.version, i.publisher, i.licence, i.bytes, i.installedAt, i.withdrawn, i.containsScripts, i.mature, i.folder, i.uses], ["?", null, null, 0, 0, false, false, false, "", []]);
    // A title of invisible characters falls back to the checked name.
    assert.equal(item({ title: "\u202e\u202e" }).title, "sql-adapter");
    for (const folder of ["C:\\Users\\you\\.nexus\\x", "\\\\server\\share\\x", "/home/you/x"]) assert.equal(item({ folder }).folder, folder);
    for (const folder of ["home/you", "C:x", "~/.nexus", 5, null, "javascript:alert(1)"]) assert.equal(item({ folder }).folder, "", String(folder));
  });

  it("drops a use without an id or with an unknown state, and keeps at most 32", () => {
    const uses = (u: unknown) => item({ uses: u }).uses;
    assert.deepEqual(uses([null, {}, { target: "a" }, { target: "a", state: "constructor" }, { target: "", state: "off" }, { target: 5, state: "off" }]), []);
    assert.deepEqual(uses([{ target: "a", state: "off" }]), [{ target: "a", label: "a", enabled: false, state: "off", reason: null, strongestPercent: null }]);
    assert.equal(uses(Array.from({ length: 100 }, (_, n) => ({ target: `m${n}`, state: "off" }))).length, 32);
    for (const p of [-1, Number.NaN, Number.POSITIVE_INFINITY, 1e9, "6.7", null]) assert.equal(uses([{ target: "a", state: "applied", strongest_percent: p }])[0].strongestPercent, null, String(p));
  });

  it("decides by the kind what an item can be used as", () => {
    // SECURITY: the answer can only take a use away, never give a kind another one (CWE-345).
    const way = (kind: string, u: unknown) => item({ kind, use: u }).way;
    assert.deepEqual([way("lora", "adapter"), way("quorum", "quorum"), way("skill", "skill"), way("model", "model")], ["adapter", "quorum", "skill", "model"]);
    for (const k of SHARE_KINDS) for (const u of ["adapter", "quorum", "skill", "model", "none", "x", null, 5]) {
      const right = ({ lora: "adapter", quorum: "quorum", skill: "skill", model: "model" } as Record<string, string>)[k];
      assert.equal(way(k, u), right !== undefined && u === right ? right : "none", `${k} ${u}`);
    }
  });

  it("reads only real requests and results", () => {
    const job = (over: Record<string, unknown>) => parseUseJob({ state: "done", cid: CID, kind: "lora", ...over });
    for (const bad of [null, {}, { state: "done" }, { state: "ok", cid: CID }, { state: "done", cid: "x" }]) assert.equal(parseUseJob(bad), null, JSON.stringify(bad));
    assert.equal(job({ kind: "app" })?.kind, null);
    assert.deepEqual(job({ kind: "quorum", result: { kind: "quorum", quorum: "hub-a-1a2b3c4d", name: "A" } })?.result, { kind: "quorum", quorum: "hub-a-1a2b3c4d", name: "A", kept: [] });
    assert.deepEqual(job({ kind: "skill", result: { kind: "skill", name: "a", folder: "../x", kept: ["/k/a-1", 5, ""] } })?.result, { kind: "skill", name: "a", folder: "", kept: ["/k/a-1"] });
    assert.deepEqual(job({ kind: "model", result: { kind: "model", models: ["hub--a", 5, ""] } })?.result, { kind: "model", models: ["hub--a"] });
    for (const bad of [null, { kind: "x" }, { kind: "lora", model: "m", state: "off" }, { kind: "lora", state: "applied" }, { kind: "quorum" }, { kind: "skill" }, { kind: "model", models: [] }, { kind: "model", models: "m" }])
      assert.equal(job({ result: bad })?.result, null, JSON.stringify(bad));
  });
});

describe("refusals in plain words", () => {
  /** Every code of the runtime's routes and of its adapter converter. */
  const CODES = [
    "bad_cid", "bad_manifest", "not_installed", "withdrawn", "busy", "files_changed", "needs_model", "bad_model", "no_such_model", "model_unreadable", "no_identity",
    "does_not_fit:incompatible", "does_not_fit:unknown", "no_use_for_kind", "name_taken", "not_in_use", "too_strong:61.2", "no_room", "use_failed",
    "update_refused:bad_signature", "bad_adapter_config:r", "option_unsupported:use_dora", "base_changed_by_training:pissa", "adapter_unreadable", "not_plain_lora", "layer_unknown",
    "layer_not_allowed", "layer_missing", "shape_mismatch", "rank_mismatch", "rank_too_high:256", "row_order_unknown", "too_many_layers", "adapter_too_large:900", "bad_strength",
    "base_changed", "wrong_base", "hash_mismatch", "generation_unreadable",
    "files_in_use", "bad_quorum", "direct_load_off", "stale_adapters", "used_unreadable", "hub_settings_unreadable", "revocations_unreadable", "not_an_update",
  ];

  it("has a sentence of its own for every code", () => {
    for (const code of CODES) {
      const s = itemRefusal(code);
      assert.match(s, /^[A-Z].*\.$/, code);
      assert.ok(!s.startsWith("NEXUS refused this"), `${code}: ${s}`);
      // The code itself is for logs, not for the person.
      const [id] = code.split(":");
      if (id.includes("_")) assert.ok(!s.includes(id), `${code}: ${s}`);
      // The same sentence when the shell adds its 404 note.
      assert.equal(itemRefusal(`${code} (this version of the service may not have that feature)`), s, code);
    }
  });

  it("puts the detail where it helps", () => {
    assert.match(itemRefusal("does_not_fit:incompatible"), /The check says: Does not fit this model\.$/);
    assert.match(itemRefusal("does_not_fit:constructor"), /^This adapter cannot be used with this model\.$/);
    assert.match(itemRefusal("too_strong:61.2"), /by 61\.2 percent\. The limit is 50 percent/);
    assert.match(itemRefusal("too_strong:<b>"), /by too much\. The limit/);
    assert.match(itemRefusal("rank_too_high:256"), /rank 256\. The limit is rank 128\./);
    assert.match(itemRefusal("adapter_too_large:900"), /900 MiB/);
    assert.match(itemRefusal("option_unsupported:use_dora"), /\(use_dora\)/);
    // A long text after the colon stays out of the sentence.
    assert.equal(itemRefusal("adapter_unreadable: header is 9 bytes too long"), "The adapter file could not be read.");
  });

  it("falls back to a plain sentence for a code it does not know, and shows other text as it is", () => {
    assert.equal(itemRefusal("solar_flare"), "NEXUS refused this (solar_flare).");
    assert.equal(itemRefusal("solar_flare:x"), "NEXUS refused this (solar_flare:x).");
    // SECURITY: names of the object prototype are no codes (CWE-1321).
    for (const p of ["constructor", "valueof", "hasownproperty", "tostring"]) assert.equal(itemRefusal(p), `NEXUS refused this (${p}).`);
    assert.equal(itemRefusal("nexus-runtime is not running"), "nexus-runtime is not running");
    for (const none of [null, undefined, "", "\u202e"]) assert.equal(itemRefusal(none), "NEXUS gave no reason.");
    assert.ok(itemRefusal(`x${"y".repeat(5000)}`).length <= 340);
    assert.ok(!/[\u0000-\u001f\u202e]/.test(itemRefusal("layer_missing:blk\u0007.0\u202e")));
  });

  it("sees a refusal in an answer that is not ok", () => {
    assert.equal(bodyRefusal({ ok: true }), null);
    assert.equal(bodyRefusal({ ok: false, error: "busy" }), "busy");
    for (const bad of [null, "x", {}, { ok: "true" }]) assert.equal(bodyRefusal(bad), "use_failed");
  });
});

describe("texts of an item", () => {
  it("says what each use means", () => {
    assert.deepEqual(stateBadge("adapter", use()), { text: "In use", tone: "ok" });
    assert.equal(stateBadge("adapter", use({ state: "next_load" })).text, "Starts at the next load");
    assert.equal(stateBadge("adapter", use({ state: "refused" })).tone, "warn");
    assert.deepEqual((["quorum", "skill", "model", "none"] as const).map((w) => stateBadge(w, use({ state: "ready" })).text), ["In your quorums", "In your skills", "In My Models", "Ready"]);
    assert.equal(stateText("adapter", use()), "This model answers with the adapter. Strongest change to one layer: 6.7 percent.");
    assert.equal(stateText("adapter", use({ strongestPercent: null })), "This model answers with the adapter.");
    assert.match(stateText("adapter", use({ state: "refused", reason: "base_changed" })), /^This model answers without the adapter\. The file of the model has changed/);
    assert.equal(stateText("adapter", use({ state: "off" })), "This model answers without the adapter.");
    assert.equal(canStop(use({ state: "off" })), false);
    for (const state of ["applied", "next_load", "refused", "ready"] as const) assert.equal(canStop(use({ state })), true, state);
  });

  it("notes a strong change only above the limit and only for a use that counts", () => {
    assert.equal(isStrong(use({ strongestPercent: STRONG_PERCENT })), false);
    assert.equal(isStrong(use({ strongestPercent: STRONG_PERCENT + 0.1 })), true);
    assert.equal(isStrong(use({ strongestPercent: 45, state: "next_load" })), true);
    assert.equal(isStrong(use({ strongestPercent: 45, state: "off" })), false);
    assert.equal(isStrong(use({ strongestPercent: null })), false);
  });

  it("has words for every kind, way and result", () => {
    for (const k of SHARE_KINDS) assert.ok(KIND_TEXT[k].length > 3, k);
    for (const t of Object.values(WAY_TEXT)) assert.match(t, /^[A-Z].*[.:]$/);
    assert.match(itemFacts(item(), "9.0 MiB"), /^LoRA adapter · 9\.0 MiB · Apache-2\.0 · publisher key efefefefefefefef… · installed /);
    assert.equal(itemFacts(item({ publisher: null, licence: null, installed_at: 0 }), "1 B"), "LoRA adapter · 1 B · publisher not known");
    const job = (kind: CommunityItem["kind"] | null, model: string | null = null) => workingText({ state: "running", cid: CID, kind, model, error: null, result: null });
    assert.match(job("lora", "a.gguf"), /^Fitting the adapter to a\.gguf\./);
    for (const k of ["lora", "quorum", "skill", "model", "dataset", null] as const) assert.match(job(k), /^[A-Z].*\.$/);
    assert.deepEqual(doneText({ kind: "lora", model: "m", label: "l", layers: 48, rank: 16, strongestPercent: 6.7, state: "applied" }), { title: "m now uses the adapter", detail: "48 layers are changed. The strongest change to one layer is 6.7 percent." });
    assert.match(doneText({ kind: "lora", model: "m", label: "l", layers: 48, rank: 16, strongestPercent: null, state: "next_load" }).detail, /as soon as the model is loaded again\.$/);
    assert.deepEqual(doneText({ kind: "quorum", quorum: "hub-a", name: "A", kept: [] }), { title: "Added to your quorums", detail: "A is in Runtime › Quorums." });
    assert.match(doneText({ kind: "quorum", quorum: "hub-a", name: "A", kept: ["mine-a-1"] }).detail, /your copy stays there as mine-a-1\.$/);
    assert.equal(doneText({ kind: "skill", name: "a", folder: "/x", kept: [] }).title, "Added to your skills");
    assert.match(doneText({ kind: "skill", name: "a", folder: "/x", kept: [] }).detail, /to use it in a chat\.$/);
    assert.match(doneText({ kind: "skill", name: "a", folder: "/x", kept: ["/k/a-1"] }).detail, /your copy is kept in \/k\/a-1\.$/);
    assert.equal(doneText({ kind: "model", models: ["a", "b"] }).detail, "a, b");
    assert.equal(doneText(null).title, "Done");
  });
});

describe("what stays because the person changed it", () => {
  it("is named after a stop or a removal", () => {
    assert.equal(keptText("skill", []), "");
    assert.equal(keptText("quorum", ["hub-a-1a2b3c4d"]), "You have changed this quorum, so it stays in Runtime › Quorums as hub-a-1a2b3c4d.");
    assert.equal(keptText("skill", ["/home/you/skills-kept/a-1"]), "You have changed files of this skill, so your copy is kept in /home/you/skills-kept/a-1.");
    assert.equal(keptText("model", ["hub--a.nexus", "hub--b.nexus"]), "NEXUS did not put this there, so it stays in your models folder: hub--a.nexus, hub--b.nexus.");
  });

  it("is read as clean, capped texts only", () => {
    // SECURITY: a folder name can hold control characters (CWE-150); a long list is cut (CWE-400).
    assert.deepEqual(parseKept(["a\u0007b\u202e", 5, null, {}, "", "\u202e"]), ["ab"]);
    for (const none of [undefined, null, "x", {}, 5]) assert.deepEqual(parseKept(none), []);
    assert.equal(parseKept(Array.from({ length: 100 }, (_, n) => `k${n}`)).length, 32);
  });
});

describe("routes and confirmations", () => {
  it("passes only the documented keys", () => {
    const all = { cid: CID, manifest: "{}", model: "a.gguf", path: "/etc/passwd", force: true };
    const call = (a: string) => resolveEndpoint(RUNTIME_ENDPOINTS, a, all);
    assert.deepEqual([call("shareInstalled").method, call("shareInstalled").path], ["GET", "/v1/nexus/swarm/share/installed"]);
    for (const [action, path, body] of [
      ["shareUse", "use", { manifest: "{}", model: "a.gguf" }],
      ["shareStopUse", "stop", { cid: CID, model: "a.gguf" }],
      ["shareRemove", "remove", { cid: CID }],
    ] as const) {
      const c = call(action);
      assert.deepEqual([c.method, c.path, c.body], ["POST", `/v1/nexus/swarm/share/${path}`, body], action);
    }
    assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "shareUse", { manifest: "{}" }).body, { manifest: "{}" });
  });

  it("asks before using and removing, not before listing and stopping", () => {
    for (const a of ["shareInstalled", "shareUse", "shareStopUse", "shareRemove"] as const) assert.ok(RUNTIME_ACTIONS.includes(a), a);
    const sensitive = SENSITIVE_RUNTIME_ACTIONS as readonly string[];
    assert.deepEqual(["shareInstalled", "shareUse", "shareStopUse", "shareRemove"].filter((a) => sensitive.includes(a)), ["shareUse", "shareRemove"]);
  });
});

describe("the demo", () => {
  /** A fresh demo with its runtime started. */
  const demo = async () => {
    const b = createMockBridge();
    await b.services.start("runtime");
    return b;
  };
  const read = async (b: Bridge) => {
    const r = await b.runtime.call("shareInstalled");
    assert.ok(r.ok);
    const a = parseInstalled(r.data);
    assert.ok(a);
    return a;
  };
  const find = async (b: Bridge, name: string) => (await read(b)).items.find((i) => i.name === name) as CommunityItem;
  /** Asks to use an item the way the card does: its listing first, then the request. */
  const start = async (b: Bridge, cid: string, model?: string) => {
    const m = await b.runtime.call("shareManifest", { cid });
    assert.ok(m.ok);
    const d = parseDetail(m.data);
    assert.ok(d);
    return b.runtime.call("shareUse", model === undefined ? { manifest: d.manifest } : { manifest: d.manifest, model });
  };
  const refused = async (p: Promise<{ ok: boolean; error?: string }>) => {
    const r = await p;
    assert.equal(r.ok, false);
    return itemRefusal(r.error);
  };
  /** Waits until nothing is running and gives the end of the last request. */
  const ended = async (b: Bridge) => {
    for (let n = 0; n < 60; n++) {
      const { last } = await read(b);
      if (last?.state !== "running") return last;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error("the demo request never ended");
  };

  it("starts with every kind of row the card can show", async () => {
    const a = await read(await demo());
    assert.equal(a.last, null);
    assert.deepEqual(a.items.map((i) => [i.kind, i.way, i.uses.length, i.withdrawn]), [["lora", "adapter", 1, false], ["quorum", "quorum", 0, false], ["skill", "skill", 0, false], ["skill", "skill", 1, true], ["prompt", "none", 0, false]]);
    assert.ok(a.items.every((i) => i.folder.startsWith("/") && i.publisher !== null && i.version !== "?"));
  });

  it("stops an adapter, refuses a model that does not fit, and uses it again", async () => {
    const b = await demo();
    const stopped = await b.runtime.call("shareStopUse", { cid: DEMO_LORA_CID, model: "demo-small-0.5b-q4" });
    assert.ok(stopped.ok);
    assert.deepEqual((stopped.data as { kept: unknown }).kept, []);
    assert.deepEqual((await find(b, "sql-adapter")).uses, []);
    assert.match(await refused(b.runtime.call("shareStopUse", { cid: DEMO_LORA_CID })), /not in use/);
    assert.match(await refused(start(b, DEMO_LORA_CID)), /Choose the model/);
    assert.match(await refused(start(b, DEMO_LORA_CID, "demo-mid-1.5b-q4.gguf")), /cannot be used with this model/);
    assert.match(await refused(start(b, DEMO_LORA_CID, "gone.gguf")), /not on this computer any more/);
    assert.equal((await start(b, DEMO_LORA_CID, "demo-small-0.5b-q4.gguf")).ok, true);
    const running = (await read(b)).last;
    assert.deepEqual([running?.state, running?.kind, running?.model], ["running", "lora", "demo-small-0.5b-q4.gguf"]);
    // One request at a time, also for stopping and removing.
    assert.match(await refused(start(b, DEMO_SHARE_CID)), /still working/);
    assert.match(await refused(b.runtime.call("shareRemove", { cid: DEMO_LORA_CID })), /still working/);
    const last = await ended(b);
    assert.deepEqual([last?.state, last?.result?.kind], ["done", "lora"]);
    assert.deepEqual((await find(b, "sql-adapter")).uses.map((u) => u.state), ["applied"]);
  });

  it("adds a quorum to the quorum list and takes it out again", async () => {
    const b = await demo();
    const quorums = async () => {
      const r = await b.runtime.call<{ quorums: { id: string; name: string; is_community?: boolean }[] }>("quorumsList");
      assert.ok(r.ok);
      return r.data.quorums;
    };
    const before = (await quorums()).length;
    const cid = (await find(b, "release-review")).cid;
    assert.equal((await start(b, cid)).ok, true);
    const last = await ended(b);
    assert.ok(last?.result?.kind === "quorum");
    const id = last.result.quorum;
    const added = (await quorums()).find((q) => q.id === id);
    assert.deepEqual([added?.name, added?.is_community], ["Release review quorum", true]);
    assert.deepEqual((await find(b, "release-review")).uses.map((u) => u.target), [id]);
    assert.equal((await b.runtime.call("shareRemove", { cid })).ok, true);
    assert.equal((await quorums()).length, before);
    assert.equal(await find(b, "release-review"), undefined);
    assert.match(await refused(b.runtime.call("shareRemove", { cid })), /not on this computer any more/);
  });

  it("copies a skill to its folder, which Develop can attach on its own", async () => {
    const b = await demo();
    assert.equal((await start(b, DEMO_SHARE_CID)).ok, true);
    assert.equal((await ended(b))?.state, "done");
    const folder = (await find(b, "sql-helper")).uses[0].target;
    const w = await b.workspace.attach(folder);
    assert.ok(w.ok);
    assert.deepEqual([w.workspace.name, w.workspace.path], ["sql-helper", folder]);
    const files = await b.workspace.files(w.workspace.id);
    assert.ok(files.ok);
    assert.deepEqual(files.files.map((f) => f.path), ["SKILL.md"]);
  });

  it("never uses a withdrawn item or a kind without a use, but stops and removes them", async () => {
    const b = await demo();
    const gone = await find(b, "page-scraper");
    assert.match(await refused(start(b, gone.cid)), /has withdrawn this item/);
    assert.equal((await b.runtime.call("shareStopUse", { cid: gone.cid })).ok, true);
    assert.deepEqual((await find(b, "page-scraper")).uses, []);
    assert.equal((await b.runtime.call("shareRemove", { cid: gone.cid })).ok, true);
    assert.match(await refused(start(b, (await find(b, "careful-reviewer")).cid)), /cannot use this kind of item/);
    assert.match(await refused(b.runtime.call("shareUse", { manifest: "not json" })), /listing of this item could not be read/);
    assert.match(await refused(b.runtime.call("shareUse", { manifest: "{}" })), /not on this computer any more/);
  });

  it("keeps every bridge on its own", async () => {
    const a = await demo();
    assert.equal((await a.runtime.call("shareRemove", { cid: DEMO_LORA_CID })).ok, true);
    assert.equal((await read(a)).items.length, 4);
    assert.equal((await read(await demo())).items.length, 5);
  });
});

describe("the fit list of an installed adapter", () => {
  it("starts by itself only when a model can be chosen; a search result still asks first", async () => {
    const { renderToStaticMarkup } = await import("react-dom/server");
    const { createElement } = await import("react");
    const { ShareFit } = await import("../src/components/ShareFit");
    const { BridgeProvider } = await import("../src/lib/bridge-context");
    const html = (props: Parameters<typeof ShareFit>[0]) => renderToStaticMarkup(createElement(BridgeProvider, { bridge: createMockBridge(), children: createElement(ShareFit, props) }));
    assert.match(html({ cid: CID }), /^<button[^>]*>Check against my models<\/button>$/);
    assert.match(html({ cid: CID, onUse: () => undefined }), /^<p[^>]*>Checking your models…<\/p>$/);
  });
});
