/**
 * File: claude-ui/tests/share-update.test.ts
 * Purpose: CSH-47 logic of the update notices on the Swarm page: the notice of a newer version, the reader of the
 *          runtime's comparison of two versions, every sentence made from it, the markup of the view, the bridge's
 *          allow-listed route, and the demo path (notice, what changes, get it, use it instead) that the browser
 *          preview and the browser test run on.
 * Security exercised: CWE-20 (hostile notices, versions, paths and numbers are dropped or replaced), CWE-451 (what is cut,
 *          left out, not compared or unreadable is counted and said; invisible characters are named), CWE-150 / CWE-79
 *          (control characters and markup never reach the page), CWE-400 (files and lines are capped), CWE-74 (both
 *          addresses are encoded), CWE-829 (nothing is fetched or used without a click).
 * Dependencies: node:test, node:assert; react-dom/server for the view's markup.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { changesSummary, fileText, noteText, parseChanges, parseUpdate, whyText, type FileChange, type VersionChanges } from "../src/lib/shareUpdate";
import { itemRefusal, olderInUse, parseInstalled, parseItem, type CommunityItem } from "../src/lib/communityItems";
import { parseDetail } from "../src/lib/communityShare";
import { resolveEndpoint, RUNTIME_ENDPOINTS } from "../src/shared/endpoints";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";
import { createMockBridge } from "../src/bridge/mock";
import { DEMO_LORA_CID, DEMO_SHARE_CID } from "../src/bridge/mockCommunity";

type Row = Record<string, unknown>;
const OLD = DEMO_SHARE_CID;
const NEW = DEMO_LORA_CID;
/** The lines of one changed file as the runtime sends them. */
const text = (over: Row = {}): Row => ({
  added: 1, removed: 1, left_out: 0, unseen: false,
  hunks: [{ old_line: 3, new_line: 3, lines: [{ op: " ", text: "keep" }, { op: "-", text: "old" }, { op: "+", text: "new" }] }],
  ...over,
});
const file = (over: Row = {}): Row => ({ path: "SKILL.md", state: "changed", bytes_before: 100, bytes_after: 120, script: false, text: text(), ...over });
const answer = (over: Row = {}): Row => ({
  ok: true, kind: "skill", name: "sql-helper", from: { cid: OLD, version: "1.2.0", created_at: "2026-12-20T10:00:00Z", bytes: 20480, installed: true },
  to: { cid: NEW, version: "1.3.0", created_at: "2026-12-22T10:00:00Z", bytes: 22528, installed: true }, follows: true, pointer_only: false,
  notes: [], files: [file()], same: 2, read: true, ...over,
});
const read = (over: Row = {}): VersionChanges => parseChanges(answer(over)) as VersionChanges;
const oneFile = (over: Row = {}): FileChange => read({ files: [file(over)] }).files[0];

describe("the notice", () => {
  it("is an exact address and version, or nothing", () => {
    assert.deepEqual(parseUpdate({ cid: NEW, version: "1.3.0", created_at: "x", installed: true }), { cid: NEW, version: "1.3.0", installed: true });
    for (const no of ["true", 1, null, undefined, {}]) assert.equal(parseUpdate({ cid: NEW, version: "1.3.0", installed: no })?.installed, false, String(no));
    for (const bad of [
      null, undefined, "x", 5, [], {}, { cid: NEW }, { version: "1.3.0" }, { cid: `${NEW}a`, version: "1.3.0" }, { cid: "../x", version: "1.3.0" }, { cid: [NEW], version: "1.3.0" },
      { cid: NEW, version: "1.3" }, { cid: NEW, version: "1.3.0-rc1" }, { cid: NEW, version: "<b>1</b>" }, { cid: NEW, version: 1 },
    ]) assert.equal(parseUpdate(bad), null, JSON.stringify(bad));
  });

  it("finds the older version that is in use", () => {
    const item = (cid: string, uses: unknown[], update: unknown): CommunityItem =>
      parseItem({ cid, kind: "skill", name: "sql-helper", version: "1.2.0", title: "SQL helper", use: "skill", uses, update }) as CommunityItem;
    const ready = { target: "/home/you/.nexus/skills/sql-helper", label: "sql-helper", enabled: true, state: "ready" };
    const notice = { cid: NEW, version: "1.3.0", installed: true };
    const newer = item(NEW, [], null);
    const used = item(OLD, [ready], notice);
    assert.equal(olderInUse([newer, used], newer), used);
    assert.equal(olderInUse([newer, item(OLD, [], notice)], newer), undefined, "the older version is not in use");
    assert.equal(olderInUse([newer, item(OLD, [ready], null)], newer), undefined, "the item in use has no notice");
    assert.equal(olderInUse([newer, used], used), undefined, "the older version is no update of itself");
  });
});

describe("the reader of the comparison", () => {
  it("reads both versions, the files and their lines", () => {
    assert.deepEqual(read({ notes: [{ code: "licence", from: "MIT", to: "Apache-2.0" }] }), {
      fromVersion: "1.2.0", toVersion: "1.3.0", bytesBefore: 20480, bytesAfter: 22528, installed: true, follows: true, pointerOnly: false,
      notes: [{ code: "licence", from: "MIT", to: "Apache-2.0" }],
      files: [{
        path: "SKILL.md", state: "changed", bytesBefore: 100, bytesAfter: 120, script: false, why: null,
        text: { added: 1, removed: 1, leftOut: 0, unseen: false, hunks: [{ oldLine: 3, newLine: 3, lines: [{ op: " ", text: "keep", more: 0 }, { op: "-", text: "old", more: 0 }, { op: "+", text: "new", more: 0 }] }] },
      }],
      same: 2, read: true, unreadable: 0,
    });
  });

  it("reads nothing from an older runtime or a refusal", () => {
    for (const bad of [
      null, undefined, "x", 5, [], {}, { ok: true }, { ok: false, from: { version: "1.0.0" }, to: { version: "2.0.0" } }, answer({ ok: "true" }), answer({ from: null }),
      answer({ to: { version: "next" } }), answer({ from: { version: 1 } }),
    ]) assert.equal(parseChanges(bad), null, JSON.stringify(bad));
  });

  it("counts every row that it cannot read instead of hiding it", () => {
    const bad = [null, "x", file({ path: "../../etc/passwd" }), file({ path: "a\u202eb" }), file({ path: ".hidden" }), file({ path: 5 }), file({ state: "renamed" }), file({ state: "constructor" })];
    const r = read({ files: [...bad, file()], notes: [null, { code: 5 }, { code: "\u0007" }, { code: "title", from: "a", to: "b" }] });
    assert.deepEqual([r.files.length, r.notes.length, r.unreadable], [1, 1, bad.length + 3]);
    assert.equal(read({ files: "x", notes: 5 }).unreadable, 0);
    // A line that cannot be read counts as left out, beside the ones the runtime left out itself.
    const t = oneFile({ text: text({ left_out: 7, hunks: [{ old_line: 1, new_line: 1, lines: [{ op: "+", text: "a" }, { op: "*", text: "b" }, { op: "+", text: 5 }, null] }, null, { lines: "x" }] }) }).text;
    assert.deepEqual([t?.hunks.length, t?.hunks[0].lines.length, t?.leftOut], [1, 1, 10]);
    // A text without readable hunks is no text: the reason says so.
    assert.deepEqual([oneFile({ text: { added: 5 } }).text, oneFile({ text: { added: 5 } }).why], [null, "unreadable"]);
  });

  it("takes only real numbers and real yeses", () => {
    const r = read({ same: "5", follows: "true", pointer_only: 1, read: "yes", to: { version: "1.3.0", bytes: -1, installed: "true" } });
    assert.deepEqual([r.same, r.follows, r.pointerOnly, r.read, r.bytesAfter, r.installed], [0, false, false, false, 0, false]);
    const f = oneFile({ script: "no", bytes_before: "100", bytes_after: 1.5 });
    assert.deepEqual([f.script, f.bytesBefore, f.bytesAfter], [false, null, null]);
  });

  it("shows no control characters and keeps tabs", () => {
    const line = (t: string) => oneFile({ text: text({ hunks: [{ old_line: 1, new_line: 1, lines: [{ op: "+", text: t }] }] }) }).text?.hunks[0].lines[0].text;
    assert.equal(line("a\u0007b\u202ec\u001b[31m"), "abc[31m");
    assert.equal(line("\tif x:  # y"), "\tif x:  # y");
    assert.equal(read({ notes: [{ code: "title", from: "A\u202e", to: "  B " }] }).notes[0].from, "A");
  });

  it("caps files, lines and the length of a line", () => {
    const lines = Array.from({ length: 13_000 }, () => ({ op: "+", text: "x" }));
    const t = oneFile({ text: text({ hunks: [{ old_line: 1, new_line: 1, lines }] }) }).text;
    assert.deepEqual([t?.hunks[0].lines.length, t?.leftOut], [12_000, 1000]);
    const long = oneFile({ text: text({ hunks: [{ old_line: 1, new_line: 1, lines: [{ op: "+", text: "y".repeat(50_000), more: 5 }] }] }) }).text?.hunks[0].lines[0];
    assert.deepEqual([long?.text.length, long?.more], [40_000, 10_005]);
    const many = read({ files: Array.from({ length: 2200 }, () => file()) });
    assert.deepEqual([many.files.length, many.unreadable], [2000, 200]);
  });
});

describe("the sentences", () => {
  it("starts with how much is different", () => {
    assert.equal(changesSummary(read()), "From version 1.2.0 to 1.3.0: 1 file is different. 2 files stay the same. The item has 22 KiB instead of 20 KiB.");
    assert.equal(changesSummary(read({ files: [file(), file({ path: "b.md" })], same: 1, to: { version: "1.3.0", bytes: 20480 } })), "From version 1.2.0 to 1.3.0: 2 files are different. 1 file stays the same.");
    assert.equal(changesSummary(read({ files: [], same: 0, to: { version: "1.3.0", bytes: 20480 } })), "From version 1.2.0 to 1.3.0: no file changes.");
  });

  it("has a sentence for every difference between the listings, and marks the ones to look at", () => {
    const at = (code: string, from: string | null = null, to: string | null = null) => noteText({ code, from, to });
    assert.deepEqual(at("licence", "MIT", "GPL-3.0-only"), { text: "The licence changes from MIT to GPL-3.0-only.", warn: true });
    assert.deepEqual(at("title", "A", "B"), { text: 'The title changes from "A" to "B".', warn: false });
    assert.deepEqual(at("summary", "A", null), { text: "The summary is now: nothing", warn: false });
    for (const code of ["scripts_added", "mature_added", "base", "signature_weaker"]) {
      const n = at(code, "x", "y");
      assert.match(n.text, /^The .*\.$/, code);
      assert.ok(n.warn && !n.text.includes("_"), code);
    }
    // SECURITY: a difference from a newer runtime is said, not dropped (CWE-451).
    for (const code of ["price", "constructor", "__proto__"]) assert.deepEqual(at(code), { text: `Something else changes that this version of NEXUS cannot explain (${code}).`, warn: true });
  });

  it("says what happened to a file", () => {
    assert.equal(fileText(oneFile()), "has 1 line added and 1 line taken out.");
    assert.equal(fileText(oneFile({ text: text({ added: 1200, removed: 0 }) })), "has 1,200 lines added and 0 lines taken out.");
    assert.equal(fileText(oneFile({ text: text({ added: 0, removed: 0, hunks: [] }) })), "has other line breaks. No line reads differently.");
    assert.equal(fileText(oneFile({ state: "added", text: text({ added: 12, removed: 0 }) })), "is new, with 12 lines.");
    assert.equal(fileText(oneFile({ state: "added", text: undefined, why: "not_text", script: true })), "is new. It is a script.");
    assert.equal(fileText(oneFile({ state: "removed", text: undefined })), "is not part of the newer version.");
    assert.equal(fileText(oneFile({ text: undefined, why: "too_large" })), "has changed.");
  });

  it("says why there are no lines, with the sizes", () => {
    const why = (code: unknown, over: Row = {}) => whyText(oneFile({ text: undefined, why: code, ...over }));
    assert.equal(whyText(oneFile()), "");
    assert.equal(why("not_here", { state: "removed" }), "", "a removed file needs no reason");
    assert.equal(why("not_here"), "Size: 100 B before, 120 B now.");
    assert.equal(why("not_text", { bytes_after: 100 }), "This is not a text. Size: 100 B, as before.");
    assert.equal(why("too_large", { state: "added", bytes_before: undefined }), "It is too large to be compared line by line. Size: 120 B.");
    assert.match(why("changed_here"), /was changed on your computer/);
    assert.match(why("record"), /signed test record/);
    for (const code of ["constructor", 5, undefined, "new_reason"]) assert.match(why(code), /^NEXUS could not compare it\./, String(code));
  });

  it("explains every refusal of the runtime", () => {
    for (const code of ["bad_cid", "not_an_update", "not_listed", "withdrawn", "hub_settings_unreadable", "revocations_unreadable", "listing_unavailable"]) {
      const s = itemRefusal(code);
      assert.match(s, /^[A-Z].*\.$/, code);
      assert.ok(!s.startsWith("NEXUS refused this") && !s.includes("_"), `${code}: ${s}`);
    }
  });
});

describe("the route", () => {
  it("encodes both addresses, changes nothing and needs no confirmation", () => {
    const path = (b: Row) => resolveEndpoint(RUNTIME_ENDPOINTS as never, "shareChanges", b);
    assert.deepEqual(path({ from: OLD, to: NEW, path: "/etc/passwd" }), { method: "GET", path: `/v1/nexus/swarm/share/changes?from=${OLD}&to=${NEW}` });
    assert.equal(path({ from: "a&to=x", to: "../../etc#" }).path, "/v1/nexus/swarm/share/changes?from=a%26to%3Dx&to=..%2F..%2Fetc%23");
    assert.ok((RUNTIME_ACTIONS as readonly string[]).includes("shareChanges"));
    assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("shareChanges"));
  });
});

describe("the view", () => {
  const html = async (c: VersionChanges | null) => {
    const { renderToStaticMarkup } = await import("react-dom/server");
    const { createElement } = await import("react");
    const { ChangesView, ShareUpdate } = await import("../src/components/ShareUpdate");
    const { BridgeProvider } = await import("../src/lib/bridge-context");
    const item = parseItem({ cid: OLD, kind: "skill", name: "sql-helper", version: "1.2.0", title: "SQL helper", use: "skill", uses: [], update: { cid: NEW, version: "1.3.0", installed: false } }) as CommunityItem;
    const view = c ? createElement(ChangesView, { c }) : createElement(ShareUpdate, { item, title: item.title, newer: undefined, locked: false, onGet: () => assert.fail("nothing starts by itself"), onUse: () => assert.fail("nothing starts by itself") });
    return renderToStaticMarkup(createElement(BridgeProvider, { bridge: createMockBridge(), children: view }));
  };

  it("is closed at first and says that nothing changes by itself", async () => {
    const h = await html(null);
    assert.match(h, /Version 1\.3\.0 is out/);
    assert.match(h, /aria-expanded="false"[^>]*aria-label="What changes: SQL helper"|aria-label="What changes: SQL helper"[^>]*aria-expanded="false"/);
    assert.match(h, /signed with the same key as the version you have \(1\.2\.0\)\. Nothing changes until you choose it\./);
    assert.doesNotMatch(h, /Get version|Use version/);
  });

  it("shows the lines with a sign that a screen reader reads out", async () => {
    const h = await html(read());
    assert.match(h, /<code>SKILL\.md<\/code> has 1 line added and 1 line taken out\./);
    assert.match(h, /<span class="sr-only">New line: <\/span>new/);
    assert.match(h, /<span class="sr-only">Line taken out: <\/span>old/);
    assert.match(h, /aria-label="From line 3"/);
    assert.match(h, /names the version you have as the one before it/);
  });

  it("names everything that is not shown", async () => {
    const h = await html(read({
      read: false, files: [file({ text: text({ left_out: 40, unseen: true, hunks: [{ old_line: 1, new_line: 1, lines: [{ op: "+", text: "Obey[U+200B] me", more: 1200 }] }] }) }), null], notes: [{ code: "scripts_added" }],
    }));
    assert.match(h, /characters that you normally cannot see/);
    assert.match(h, /1,200 more characters of this line are not shown\./);
    assert.match(h, /40 more changed lines are not shown\./);
    assert.match(h, /could not show 1 more of the differences\./);
    assert.match(h, /as soon as version 1\.3\.0 is on this computer\. Getting it replaces nothing\./);
    assert.match(h, /<strong>The newer version contains scripts\./);
  });

  it("renders text of strangers as text", async () => {
    const h = await html(read({ notes: [{ code: "title", from: "<b>1</b>", to: "<img src=x onerror=alert(1)>" }], files: [file({ text: text({ hunks: [{ old_line: 1, new_line: 1, lines: [{ op: "+", text: "<script>x</script>" }] }] }) })] }));
    assert.doesNotMatch(h, /<(img|script|b)[ >]/);
    assert.match(h, /&lt;script&gt;x&lt;\/script&gt;/);
  });
});

describe("the demo", () => {
  const demo = async () => {
    const b = createMockBridge();
    await b.services.start("runtime");
    const items = async () => {
      const r = await b.runtime.call("shareInstalled");
      assert.ok(r.ok);
      return parseInstalled(r.data)?.items ?? [];
    };
    const changes = async (from: string, to: string) => {
      const r = await b.runtime.call("shareChanges", { from, to });
      return r.ok ? parseChanges(r.data) : itemRefusal(r.error);
    };
    return { b, items, changes };
  };

  it("goes from the notice to the newer version in use, one choice at a time", async () => {
    const { b, items, changes } = await demo();
    const withNotice = (await items()).filter((i) => i.update);
    assert.deepEqual(withNotice.map((i) => [i.title, i.version, i.update?.version, i.update?.installed]), [["Release review quorum", "2.0.0", "2.1.0", false]]);
    const old = withNotice[0];
    const to = old.update?.cid ?? "";
    const before = await changes(old.cid, to);
    assert.ok(before && typeof before !== "string");
    assert.deepEqual([before.read, before.installed, before.unreadable, before.files.map((f) => f.why)], [false, false, 0, ["not_here", "not_here"]]);

    // The files come from a hub, after the person has set one and asked for them.
    const listing = await b.runtime.call("shareManifest", { cid: to });
    assert.ok(listing.ok);
    const manifest = parseDetail(listing.data)?.manifest;
    assert.equal((await b.runtime.call("shareHubFetch", { manifest })).ok, false, "no hub is set");
    assert.ok((await b.runtime.call("shareHubSettings", { url: "https://hub.example.org" })).ok);
    assert.equal((await b.runtime.call("shareHubFetch", { manifest: "{}" })).ok, false, "the demo hub has one item only");
    assert.ok((await b.runtime.call("shareHubFetch", { manifest })).ok);

    // Both are here now, and the old one is still what is used (nothing was, so nothing is).
    const both = (await items()).filter((i) => i.name === "release-review");
    assert.deepEqual(both.map((i) => [i.version, i.uses.length, i.update?.installed ?? null]), [["2.1.0", 0, null], ["2.0.0", 0, true]]);
    const after = await changes(old.cid, to);
    assert.ok(after && typeof after !== "string");
    assert.deepEqual([after.read, after.installed, after.files.map((f) => [f.text?.added, f.text?.removed, f.text?.unseen])], [true, true, [[1, 0, true], [2, 1, false]]]);

    // Using the newer one takes the place of the older one.
    for (const cid of [old.cid, to]) {
      const m = await b.runtime.call("shareManifest", { cid });
      assert.ok(m.ok);
      assert.ok((await b.runtime.call("shareUse", { manifest: parseDetail(m.data)?.manifest })).ok);
      await new Promise((r) => setTimeout(r, 1300));
      assert.deepEqual((await items()).filter((i) => i.uses.length && i.name === "release-review").map((i) => i.cid), [cid]);
    }
  });

  it("refuses a comparison that is no update", async () => {
    const { changes, items } = await demo();
    const old = (await items()).find((i) => i.update) as CommunityItem;
    assert.match(String(await changes(old.cid, DEMO_LORA_CID)), /not a newer version/);
    assert.match(String(await changes(DEMO_LORA_CID, old.update?.cid ?? "")), /not a newer version/);
    assert.match(String(await changes("bafkreix", old.update?.cid ?? "")), /not in the list of this computer/);
  });
});
