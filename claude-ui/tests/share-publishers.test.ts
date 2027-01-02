/**
 * File: claude-ui/tests/share-publishers.test.ts
 * Purpose: tests of trusted publishers and the publisher page (community sharing hub plan rows CSH-54, CSH-57) and of
 *          "It works here" votes (CSH-50): parsing, sentences, routes, views and the demo.
 * Security: hostile answers and texts of strangers (CWE-20, CWE-79, CWE-345), allow-listed routes (CWE-74, CWE-915),
 *           what needs a confirmation (CWE-862), and that a vote names the model file only by its fingerprint (CWE-359).
 * Inputs: made-up answers and the mock bridge. Outputs: node:test results. No network.
 * Dependencies: node:test, node:assert, react-dom/server.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createMockBridge } from "../src/bridge/mock";
import { DEMO_ATLAS_CID, DEMO_LORA_CID, DEMO_SHARE_CID } from "../src/bridge/mockCommunity";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";
import { itemRefusal } from "../src/lib/communityItems";
import { NO_FILTERS, activeFilterCount, searchArgs } from "../src/lib/shareFit";
import { calledPublisher, factsText, freshBadge, labelProblem, parsePublisherPage, parsePublishers, shortKey } from "../src/lib/sharePublishers";
import { askedText, countText, noteProblem, ownVote, parseVotes, voteRefusal, withText } from "../src/lib/shareVotes";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";

type Row = Record<string, unknown>;
const KEY = "ab".repeat(32);
const FILE = `sha256:${"12".repeat(32)}`;
const listing = (o: Row = {}): Row => ({
  cid: DEMO_SHARE_CID, publisher: KEY, pq: true, name: "sql-helper", version: "1.2.0", kind: "skill", title: "SQL helper", summary: "Writes SQL.", licence: "MIT", bytes: 1,
  family: null, mature: false, contains_scripts: false, pointer_only: false, created_at: "2026-12-20T10:00:00Z", categories: [], tags: [], ...o,
});
const page = (o: Row = {}): Row => ({
  ok: true, key: KEY, trusted: true, name: "Tools", withdrawn: false, listings: [listing()],
  facts: { versions: 3, items: 2, mature: 1, first_seen: "2026-12-20T10:00:00Z", last_seen: null, conflicts: [] }, ...o,
});
const votes = (o: Row = {}): Row => ({
  ok: true, cid: DEMO_LORA_CID, tried: [{ with: FILE, label: "small.gguf" }], given: [{ works: true, with: FILE, at: 1_798_000_000 }], counts: [{ with: FILE, works: 11, broken: 1 }], asked: 1_798_000_000, why_not: null, ...o,
});

describe("publishers", () => {
  it("reads the list and leaves out what is no key or no item", () => {
    const fresh = { cid: DEMO_SHARE_CID, kind: "skill", name: "x", version: "1.0.0", title: "A\u202eB" };
    const got = parsePublishers({ ok: true, trusted: [{ key: KEY, name: " Tools ", items: 4, new: [fresh, { ...fresh, cid: "../x" }, null], new_total: 7, withdrawn: null }, { key: "AB".repeat(32) }, "x", null] });
    assert.equal(got?.length, 1);
    const [p] = got!;
    assert.deepEqual([p.name, p.items, p.fresh.length, p.freshTotal, p.withdrawn], ["Tools", 4, 1, 7, null]);
    assert.ok(!p.fresh[0].title.includes("\u202e"));
    assert.equal(freshBadge(p), "7 new");
    assert.equal(freshBadge({ ...p, freshTotal: 200 }), "200 or more new");
    assert.equal(freshBadge({ ...p, freshTotal: 0 }), null);
    assert.equal(calledPublisher(p), "Tools");
    assert.equal(calledPublisher({ key: KEY, name: "" }), `Publisher ${shortKey(KEY)}`);
    for (const bad of [null, {}, { ok: false, trusted: [] }, { ok: true }, { ok: true, trusted: "x" }]) assert.equal(parsePublishers(bad), null);
  });

  it("never shows an answer about another key, nor another key's items", () => {
    assert.equal(parsePublisherPage(page({ key: "cd".repeat(32) }), KEY), null);
    const p = parsePublisherPage(page({ listings: [listing(), listing({ publisher: "cd".repeat(32) })] }), KEY)!;
    assert.equal(p.listings.length, 1);
    assert.equal(factsText(p), "2 items in 3 versions listed on this computer. This computer first saw the key on 2026-12-20.");
    assert.equal(factsText({ ...p, versions: 0 }), "No item of this key is listed on this computer.");
    // A missing answer about a withdrawal is not a "no".
    assert.equal(parsePublisherPage(page({ withdrawn: "false" }), KEY)?.withdrawn, null);
  });

  it("takes a short label and refuses line breaks and direction characters", () => {
    for (const good of ["", "Tools", "é".repeat(60)]) assert.equal(labelProblem(good), null, good);
    for (const bad of ["x".repeat(61), "a\nb", "a\u202eb", "a\u0007"]) assert.match(labelProblem(bad) ?? "", /at most 60/);
  });
});

describe("votes", () => {
  it("reads counts, own votes and what the item was used with", () => {
    const v = parseVotes(votes(), DEMO_LORA_CID)!;
    assert.equal(withText(FILE, v.tried), "small.gguf");
    assert.equal(withText(`sha256:${"9a".repeat(32)}`, v.tried), "a model file that is not named here (9a9a9a9a9a9a…)");
    assert.equal(withText(null, v.tried), "The item itself");
    assert.equal(countText(v.counts[0]), "11 of 12 keys say it works.");
    assert.equal(countText({ with: null, works: 0, broken: 1 }), "1 key says it does not work.");
    assert.match(ownVote(v, FILE) ?? "", /^You voted: it works \(2026-12-\d\d\)\. A new vote replaces it\.$/);
    assert.equal(ownVote(v, null), null);
    assert.match(askedText(v), /^Votes on your hub, read on 2026-12-\d\d\.$/);
    assert.match(askedText({ ...v, counts: [] }), /^Nobody had voted/);
    assert.match(askedText({ ...v, asked: null }), /not asked your hub/);
  });

  it("does not turn an unknown target into the item itself, and refuses other answers", () => {
    const v = parseVotes(votes({ tried: [{ with: "x y" }, { with: 5 }], given: [{ with: "../x", works: true, at: 1 }, { works: "yes", at: 1 }], counts: [{ works: 0, broken: 0 }, { works: -1, broken: 1.5 }] }), DEMO_LORA_CID)!;
    assert.deepEqual([v.tried, v.given, v.counts], [[], [], []]);
    for (const bad of [null, {}, votes({ ok: false }), votes({ cid: DEMO_SHARE_CID })]) assert.equal(parseVotes(bad, DEMO_LORA_CID), null);
    assert.equal(parseVotes(votes({ why_not: "own_item" }), DEMO_LORA_CID)?.whyNot, "own_item");
  });

  it("says every refusal in plain words", () => {
    for (const code of ["scored_by_replays", "own_item", "not_used_here", "bad_with", "bad_note", "votes_unreadable", "votes_unavailable", "bad_votes", "bad_key", "bad_name", "not_trusted", "too_many_publishers", "publishers_unreadable", "publishers_unavailable", "no_identity"]) {
      for (const s of [itemRefusal(code), voteRefusal(code)]) {
        assert.match(s, /^[A-Z].*\.$/, code);
        assert.ok(!s.startsWith("NEXUS refused this") && !s.includes(code), `${code}: ${s}`);
      }
    }
    assert.match(voteRefusal("hub_refused:404:not_found"), /does not list this item/);
    assert.match(voteRefusal("hub_unreachable"), /did not answer/);
    assert.match(voteRefusal("no hub is set"), /Set up a hub first/);
    assert.match(voteRefusal("offline mode is on"), /Offline Mode is on/);
    assert.match(voteRefusal("hub_refused:409:own_item"), /cannot vote for it/);
    assert.equal(noteProblem("fine"), null);
    for (const bad of ["x".repeat(281), "a\nb"]) assert.match(noteProblem(bad) ?? "", /at most 280/);
  });
});

describe("routes", () => {
  const call = (a: string, b: Row) => resolveEndpoint(RUNTIME_ENDPOINTS as never, a, b) as { method: string; path: string; body?: unknown };
  const at = (p: string) => `/v1/nexus/swarm/share/${p}`;

  it("encode queries and pass only the named keys", () => {
    assert.equal(call("sharePublisher", { key: "a&mature=true" }).path, at("publisher?key=a%26mature%3Dtrue"));
    assert.equal(call("sharePublisher", { key: KEY, mature: true }).path, at(`publisher?key=${KEY}&mature=true`));
    assert.equal(call("shareVotes", { cid: "../x#" }).path, at("votes?cid=..%2Fx%23"));
    const all = { key: "k", action: "trust", name: "n", cid: "c", works: true, with: "w", note: "t", at: 5, force: true };
    assert.deepEqual(call("sharePublisherSet", all), { method: "POST", path: at("publishers"), body: { key: "k", action: "trust", name: "n" } });
    assert.deepEqual(call("shareVotesAsk", all), { method: "POST", path: at("votes"), body: { cid: "c" } });
    assert.deepEqual(call("shareVote", all), { method: "POST", path: at("vote"), body: { cid: "c", works: true, with: "w", note: "t" } });
  });

  it("ask the person before a public vote, and only then", () => {
    const names = ["sharePublishers", "sharePublisherSet", "sharePublisher", "shareVotes", "shareVotesAsk", "shareVote"];
    for (const a of names) assert.ok((RUNTIME_ACTIONS as readonly string[]).includes(a), a);
    assert.deepEqual(names.filter((a) => (SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes(a)), ["shareVote"]);
  });

  it("filter by trusted publishers only as a real yes", () => {
    const f = { ...NO_FILTERS, trustedOnly: true };
    assert.deepEqual(searchArgs(f), { ok: true, args: { q: "", trusted: true } });
    assert.equal(activeFilterCount(f), 1);
    assert.match(call("shareSearch", { q: "x", trusted: true }).path, /&trusted=true$/);
    for (const no of [false, "true", 1, null]) assert.doesNotMatch(call("shareSearch", { q: "x", trusted: no }).path, /trusted/);
  });
});

describe("the views", () => {
  const html = async (what: "page" | "counts" | "button" | "votes", v?: Row) => {
    const { renderToStaticMarkup } = await import("react-dom/server");
    const { createElement: el } = await import("react");
    const { PublisherView, SharePublisher } = await import("../src/components/SharePublisher");
    const { ShareVotes, VoteCounts } = await import("../src/components/ShareVotes");
    const { BridgeProvider } = await import("../src/lib/bridge-context");
    const view =
      what === "page" ? el(PublisherView, { p: parsePublisherPage(v, KEY)! })
      : what === "counts" ? el(VoteCounts, { v: parseVotes(v, DEMO_LORA_CID)! })
      : what === "button" ? el(SharePublisher, { publisher: KEY, title: "SQL helper" })
      : el(ShareVotes, { cid: DEMO_LORA_CID, title: "SQL adapter" });
    return renderToStaticMarkup(el(BridgeProvider, { bridge: createMockBridge(), children: view }));
  };

  it("are closed at first and name their item", async () => {
    assert.match(await html("button"), /aria-expanded="false" aria-label="About the publisher: SQL helper"/);
    assert.match(await html("votes"), /aria-expanded="false" aria-label="Does it work\? SQL adapter"/);
  });

  it("show the whole key and every warning, and strangers' text as text", async () => {
    const h = await html("page", page({ withdrawn: true, listings: [listing({ title: "<b>x</b>" })], facts: { versions: 1, items: 1, mature: 1, conflicts: [{ name: "a", version: "1.0.0", seen_at: "2026-12-21T00:00:00Z" }] } }));
    assert.ok(h.includes(KEY));
    assert.match(h, /This publisher was withdrawn/);
    assert.match(h, /a 1\.0\.0 \(seen on 2026-12-21\)/);
    assert.match(h, /1 of the items is marked as adult content/);
    assert.ok(h.includes("&lt;b&gt;x") && !h.includes("<b>x"));
    assert.match(await html("page", page({ withdrawn: null })), /cannot tell whether this key was withdrawn/);
  });

  it("call votes a hint", async () => {
    assert.match(await html("counts", votes()), /small\.gguf.*11 of 12 keys say it works\..*a hint, not a proof/);
    assert.doesNotMatch(await html("counts", votes({ counts: [] })), /a hint/);
  });
});

describe("the demo", () => {
  const demo = async () => {
    const b = createMockBridge();
    await b.services.start("runtime");
    const data = async (a: string, body?: Row) => {
      const r = await b.runtime.call<unknown>(a as never, body);
      return r.ok ? (r.data as unknown) : String(r.error);
    };
    return { data };
  };

  it("trusts, names, marks as seen and forgets a publisher, and the search follows", async () => {
    const { data } = await demo();
    const mine = async () => parsePublishers(await data("sharePublishers"))!.map((p) => [p.key.slice(0, 2), p.name, p.freshTotal]);
    const found = async () => ((await data("shareSearch", { trusted: true })) as { listings: { publisher: string }[] }).listings.map((l) => l.publisher.slice(0, 2));
    assert.deepEqual(await mine(), [["ab", "Release tools team", 1]]);
    assert.deepEqual(await found(), ["ab"]);
    await data("sharePublisherSet", { key: KEY, action: "seen" });
    await data("sharePublisherSet", { key: "cd".repeat(32), action: "trust", name: "Atlas" });
    assert.deepEqual(await mine(), [["ab", "Release tools team", 0], ["cd", "Atlas", 0]]);
    assert.deepEqual(await found(), ["ab", "cd"]);
    const p = parsePublisherPage(await data("sharePublisher", { key: "cd".repeat(32) }), "cd".repeat(32))!;
    assert.deepEqual([p.trusted, p.name, p.signedTwice.length, p.listings.map((l) => l.cid)], [true, "Atlas", 1, [DEMO_ATLAS_CID]]);
    await data("sharePublisherSet", { key: KEY, action: "forget" });
    assert.deepEqual(await found(), ["cd"]);
    assert.match(itemRefusal(String(await data("sharePublisherSet", { key: KEY, action: "forget" }))), /not on your list any more/);
  });

  it("takes a vote only with a hub, after a use, for a model that was used", async () => {
    const { data } = await demo();
    const body = { cid: DEMO_LORA_CID, works: false, with: FILE };
    assert.match(String(await data("shareVote", body)), /no hub is set/);
    assert.equal(parseVotes(await data("shareVotes", { cid: DEMO_SHARE_CID }), DEMO_SHARE_CID)?.whyNot, "not_used_here");
    await data("shareHubSettings", { url: "https://hub.example.org" });
    const asked = parseVotes(await data("shareVotesAsk", { cid: DEMO_LORA_CID }), DEMO_LORA_CID)!;
    assert.deepEqual(asked.counts.map((c) => [c.works, c.broken]), [[11, 1], [2, 3]]);
    assert.equal(asked.tried[0].with, FILE);
    assert.match(String(await data("shareVote", { ...body, with: undefined })), /^bad_with/);
    assert.match(String(await data("shareVote", { ...body, cid: DEMO_SHARE_CID })), /^not_used_here/);
    for (const works of [false, false, true]) await data("shareVote", { ...body, works });
    const v = parseVotes(await data("shareVotes", { cid: DEMO_LORA_CID }), DEMO_LORA_CID)!;
    assert.deepEqual([v.given.length, v.counts[0].works, v.counts[0].broken], [1, 12, 1], "a new vote replaces the old one");
  });
});
