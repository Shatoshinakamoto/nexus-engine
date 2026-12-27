/**
 * File: claude-ui/tests/share-report.test.ts
 * Purpose: tests of "Report" for community items (community sharing hub plan row CSH-55): the check of the note, the
 *          strict reading of the answer, the sentences, what the bridge passes on, the view and the demo.
 * Security: hostile answers (CWE-20), log injection (CWE-117), mass assignment (CWE-915), consent (CWE-862), escaped
 *           text (CWE-79). NIST SA-11.
 * Inputs/outputs: made-up answers; reads the reasons in crates/nexus-share/src/hub.rs; no network.
 * Dependencies: node:test, react-dom/server (dev), the modules under test.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { createMockBridge } from "../src/bridge/mock";
import { DEMO_LORA_CID, DEMO_SHARE_CID } from "../src/bridge/mockCommunity";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";
import { parseReport, REASON_TEXT, REPORT_REASONS, reportNoteProblem, reportRefusal, reportText } from "../src/lib/shareReport";
import { RUNTIME_ENDPOINTS } from "../src/shared/endpoints";

describe("a report", () => {
  it("offers exactly the reasons the runtime takes", () => {
    const src = readFileSync(new URL("../../crates/nexus-share/src/hub.rs", import.meta.url), "utf8");
    const list = /REPORT_REASONS: \[&str; \d+\] = \[([^\]]+)\]/.exec(src)![1];
    assert.deepEqual([...list.matchAll(/"([a-z_]+)"/g)].map((m) => m[1]), [...REPORT_REASONS]);
    assert.deepEqual(Object.keys(REASON_TEXT), [...REPORT_REASONS]);
  });

  it("takes a short plain note only", () => {
    for (const good of ["", "  It asks for my password. ", "x".repeat(500), "é".repeat(400)]) assert.equal(reportNoteProblem(good), null);
    for (const bad of ["a\nb", "a\u2028b", "a\u0007b", "x".repeat(501), "中".repeat(400)]) assert.ok(reportNoteProblem(bad));
  });

  it("reads only the answer about its own item", () => {
    const a = { ok: true, cid: DEMO_LORA_CID, counted: true, status: "open", x: "<b>" };
    assert.deepEqual(parseReport(a, DEMO_LORA_CID), { counted: true, status: "open" });
    assert.equal(parseReport(a, DEMO_SHARE_CID), null);
    for (const bad of [null, [], "x", { ...a, ok: 1 }, { ...a, counted: "true" }, { ...a, status: "fine" }]) assert.equal(parseReport(bad, DEMO_LORA_CID), null);
  });

  it("says what happens next, and refusals without internals", () => {
    assert.match(reportText({ counted: true, status: "open" }), /with the moderators/);
    assert.match(reportText({ counted: false, status: "open" }), /before/);
    assert.match(reportText({ counted: true, status: "revoked" }), /withdrawn/);
    assert.match(reportText({ counted: true, status: "dismissed" }), /left it/);
    assert.match(reportRefusal("no_authority"), /names? no authority/);
    assert.match(reportRefusal("hub_refused:429"), /tomorrow/);
    assert.match(reportRefusal("hub_refused:404 (this version of the service may not have that feature)"), /does not take reports/);
    assert.match(reportRefusal("hub_unreachable"), /Nothing was reported/);
    assert.match(reportRefusal("no hub is set"), /hub/);
    assert.doesNotMatch(reportRefusal("constructor"), /function/);
  });

  it("passes only the named keys and always needs a yes", () => {
    const all = { cid: "c", reason: "spam", note: "n", key: "k", reporter: "me" };
    assert.deepEqual(RUNTIME_ENDPOINTS.shareReport(all), { method: "POST", path: "/v1/nexus/swarm/share/report", body: { cid: "c", reason: "spam", note: "n" } });
    assert.ok((SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("shareReport"));
  });

  it("starts closed and names its item", async () => {
    const { renderToStaticMarkup } = await import("react-dom/server");
    const { createElement: el } = await import("react");
    const { ShareReport } = await import("../src/components/ShareReport");
    const { BridgeProvider } = await import("../src/lib/bridge-context");
    const h = renderToStaticMarkup(el(BridgeProvider, { bridge: createMockBridge(), children: el(ShareReport, { cid: DEMO_LORA_CID, title: "<b>x" }) }));
    assert.match(h, /aria-expanded="false" aria-label="Report: &lt;b&gt;x"/);
  });

  it("works in the demo once a hub is set", async () => {
    const b = createMockBridge();
    await b.services.start("runtime");
    const body = { cid: DEMO_LORA_CID, reason: "spam", note: "" };
    const none = await b.runtime.call("shareReport", body);
    assert.match(none.ok ? "" : String(none.error), /no hub is set/);
    await b.runtime.call("shareHubSettings", { url: "https://hub.example.org" });
    const send = async (x: object) => {
      const r = await b.runtime.call<unknown>("shareReport", x as never);
      return r.ok ? parseReport(r.data, DEMO_LORA_CID) : String(r.error);
    };
    assert.deepEqual(await send(body), { counted: true, status: "open" });
    assert.deepEqual(await send(body), { counted: false, status: "open" });
    assert.match(String(await send({ ...body, reason: "rude" })), /^bad_reason/);
  });
});
