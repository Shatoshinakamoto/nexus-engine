/**
 * File: claude-ui/tests/nxdb.test.ts
 * Purpose: Checks the NXDB stores helpers (src/lib/nxdb.ts) and the `nxdb*` endpoint builders (NXDB-39b): the window
 *          applies the runtime's store name, path, model, budget and question rules, builds exact `nxdbConfigSet`
 *          patches (a switch never sends `stores`, so the saved list is kept) and refuses hostile input (relative
 *          paths, traversal, control characters, duplicate names, extra keys) before any request is built.
 * Security: CWE-20 / CWE-22 allow-lists, CWE-400 caps, CWE-915 mass assignment.
 * Dependencies: node:test, node:assert (run with tsx, see package.json "test").
 */
import test from "node:test";
import assert from "node:assert/strict";
import { addStoreBody, bareModelName, budgetProblem, explainNxdbError, MAX_STORES, previewBody, removeStoreBody, storeNameProblem, storePathProblem } from "../src/lib/nxdb";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";

test("store names, paths, models and budgets follow the runtime's rules", () => {
  assert.equal(storeNameProblem("wiki_1-a"), null);
  for (const bad of ["", "Wiki", "../x", "a/b", "x".repeat(49), "wiki.nxdb"]) assert.notEqual(storeNameProblem(bad), null, bad);
  for (const good of ["/home/u/stores/wiki", "C:\\stores\\wiki", "D:/stores/wiki", "\\\\server\\share\\wiki"]) assert.equal(storePathProblem(good), null, good);
  for (const bad of ["", "stores/wiki", "./wiki", "/a/../b", "C:\\a\\..\\b", "/a\nb", "/a\u0085b", "/" + "x".repeat(4096), "C:wiki"]) {
    assert.notEqual(storePathProblem(bad), null, JSON.stringify(bad));
  }
  assert.equal(bareModelName("C:\\models\\qwen.nxm"), "qwen");
  assert.equal(bareModelName("tiny.dbrt"), "tiny");
  assert.equal(budgetProblem(1024), null);
  for (const bad of [63, 8193, 100.5, Number.NaN]) assert.notEqual(budgetProblem(bad), null, String(bad));
});

test("adding and removing stores builds the whole new list and nothing else", () => {
  const saved = [{ name: "wiki", path: "/s/wiki", model: "qwen", ok: true } as { name: string; path: string; model?: string }];
  assert.deepEqual(addStoreBody(saved, " notes ", " /s/notes ", ""), { body: { stores: [{ name: "wiki", path: "/s/wiki", model: "qwen" }, { name: "notes", path: "/s/notes" }] } });
  assert.deepEqual(addStoreBody([], "notes", "/s/notes", "/m/tiny.nxm"), { body: { stores: [{ name: "notes", path: "/s/notes", model: "tiny" }] } });
  assert.ok("problem" in addStoreBody(saved, "wiki", "/s/other", ""), "duplicate name");
  assert.ok("problem" in addStoreBody(saved, "x", "relative", ""), "relative path");
  assert.ok("problem" in addStoreBody(saved, "x", "/s/x", "bad model!"), "model name");
  const full = Array.from({ length: MAX_STORES }, (_, i) => ({ name: `s${i}`, path: "/s" }));
  assert.ok("problem" in addStoreBody(full, "x", "/s/x", ""), "64 stores at most");
  // Removing keeps the others with only their documented keys (the runtime refuses unknown keys).
  assert.deepEqual(removeStoreBody([...saved, { name: "notes", path: "/s/notes" }], "wiki"), { stores: [{ name: "notes", path: "/s/notes" }] });
});

test("previews name a store and a bounded question", () => {
  assert.deepEqual(previewBody("wiki", "Who is X?"), { body: { store: "wiki", question: "Who is X?" } });
  assert.ok("problem" in previewBody("", "q"));
  assert.ok("problem" in previewBody("../wiki", "q"));
  assert.ok("problem" in previewBody("wiki", "  "));
  assert.ok("problem" in previewBody("wiki", "x".repeat(64 * 1024 + 1)));
});

test("nxdb endpoints keep documented keys only; a switch never sends stores", () => {
  const call = (action: string, body: unknown) => resolveEndpoint(RUNTIME_ENDPOINTS, action, body);
  assert.deepEqual(call("nxdbConfigSet", { enabled: true, path: "/etc" }), { method: "POST", path: "/v1/nexus/nxdb/config", body: { enabled: true } });
  assert.deepEqual(call("nxdbConfigSet", { stores: [{ name: "wiki", path: "/s/wiki", model: "q", extra: 1 }], budget_tokens: 512 }).body, {
    budget_tokens: 512,
    stores: [{ name: "wiki", path: "/s/wiki", model: "q" }],
  });
  for (const stores of ["wiki", [1], [["wiki"]], [null], Array.from({ length: 65 }, () => ({}))]) {
    assert.throws(() => call("nxdbConfigSet", { stores }), /Invalid stores/, JSON.stringify(stores).slice(0, 40));
  }
  assert.deepEqual(call("nxdbContext", { store: "wiki", question: "q", path: "/etc/passwd" }), { method: "POST", path: "/v1/nexus/nxdb/context", body: { store: "wiki", question: "q" } });
  assert.deepEqual(call("nxdbList", { x: 1 }), { method: "GET", path: "/v1/nexus/nxdb/list" });
  assert.deepEqual(call("nxdbConfig", null), { method: "GET", path: "/v1/nexus/nxdb/config" });
  // The config change is confirmed natively and audited; reads and previews are not.
  assert.ok(SENSITIVE_RUNTIME_ACTIONS.includes("nxdbConfigSet"));
  for (const a of ["nxdbConfig", "nxdbList", "nxdbContext"] as const) {
    assert.ok(RUNTIME_ACTIONS.includes(a));
    assert.ok(!SENSITIVE_RUNTIME_ACTIONS.includes(a), a);
  }
});

test("runtime error codes become plain words", () => {
  assert.match(explainNxdbError("upstream 503: store_missing"), /router\.nxdbp/);
  assert.match(explainNxdbError("nxdb_unavailable"), /NEXUS_NXDB_BIN/);
  assert.equal(explainNxdbError("something else"), "something else");
});

// NXDB-52: store changes from the card (teach, forget, research cache, Teach a file, browse).
import { forgetBody, importBody, lookupBody, nxdbOpErrorText, passagesBody, rememberBody, teachBody, topicProblem } from "../src/lib/nxdb";
import { NXDB_OPS } from "../src/shared/endpoints";

test("NXDB-52 store change bodies follow nxdb store op's rules", () => {
  assert.equal(topicProblem("docs/setup_1"), null);
  for (const bad of ["", "docs/", "/docs", "a//b", "a-b", "a b", "../x", "a/b/c/d/e/f/g", "x".repeat(257)]) assert.notEqual(topicProblem(bad), null, bad);
  assert.deepEqual(teachBody("wiki", " docs/setup ", "Run nxdb.", " https://x.test/a "), {
    body: { store: "wiki", op: "teach", topic: "docs/setup", text: "Run nxdb.", source: "https://x.test/a" },
  });
  assert.deepEqual(teachBody("wiki", "docs", "Run nxdb.", ""), { body: { store: "wiki", op: "teach", topic: "docs", text: "Run nxdb." } });
  assert.ok("problem" in teachBody("wiki", "docs", " ... ", ""), "no words");
  assert.ok("problem" in teachBody("wiki", "docs", "x".repeat(64 * 1024 + 1), ""), "64 KiB cap");
  assert.ok("problem" in teachBody("../x", "docs", "text", ""), "store is a name, never a path");
  assert.ok("problem" in teachBody("wiki", "docs", "text", "a\nb"), "one-line source");
  assert.deepEqual(forgetBody("wiki", 7), { body: { store: "wiki", op: "forget", id: 7 } });
  for (const bad of [-1, 1.5, Number.NaN, 2 ** 60]) assert.ok("problem" in forgetBody("wiki", bad), String(bad));
  assert.deepEqual(passagesBody("wiki", "", 2), { body: { store: "wiki", op: "passages", limit: 20, offset: 40 } });
  assert.deepEqual(passagesBody("wiki", "docs", 0), { body: { store: "wiki", op: "passages", limit: 20, offset: 0, topic: "docs" } });
  assert.deepEqual(lookupBody("wiki", " https://x.test/a "), { body: { store: "wiki", op: "research_lookup", url: "https://x.test/a" } });
  for (const bad of ["file:///etc/passwd", "javascript:alert(1)", "https://u:p@x.test/", "not a link", ""]) assert.ok("problem" in lookupBody("wiki", bad), bad);
  assert.deepEqual(rememberBody("wiki", "https://x.test/a", " A ", "Page text.", "web"), {
    body: { store: "wiki", op: "research_remember", url: "https://x.test/a", title: "A", text: "Page text.", topic: "web" },
  });
  assert.ok("problem" in rememberBody("wiki", "https://x.test/a", "A", "", "web"), "empty page");
  // Teach a file: only the base name leaves the window (CWE-200); Markdown / text only; 200 KiB cap.
  assert.deepEqual(importBody("wiki", "docs", "C:\\Users\\me\\notes.md", "# Notes\n\nhello"), {
    body: { store: "wiki", op: "import", topic: "docs", name: "notes.md", markdown: "# Notes\n\nhello" },
  });
  assert.ok("problem" in importBody("wiki", "docs", "/home/me/run.exe", "MZ"), "binary refused");
  assert.ok("problem" in importBody("wiki", "docs", "big.txt", "a".repeat(200 * 1024 + 1)), "200 KiB cap");
  assert.match(nxdbOpErrorText("upstream 503: jail_unavailable"), /Landlock/);
});

test("NXDB-52 nxdbOp is an allow-listed, non-path runtime action", () => {
  assert.ok(RUNTIME_ACTIONS.includes("nxdbOp"));
  assert.deepEqual([...NXDB_OPS].sort(), ["forget", "import", "passages", "research_lookup", "research_remember", "stats", "teach"]);
  const call = resolveEndpoint(RUNTIME_ENDPOINTS, "nxdbOp", { store: "wiki", op: "teach", topic: "a", text: "b", path: "/etc", __proto__x: 1 });
  assert.equal(call.method, "POST");
  assert.equal(call.path, "/v1/nexus/nxdb/op");
  assert.deepEqual(call.body, { store: "wiki", op: "teach", topic: "a", text: "b" });
  for (const bad of ["delete_all", "compact", "", 7]) assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, "nxdbOp", { store: "wiki", op: bad }), String(bad));
});
