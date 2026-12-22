/**
 * File: claude-ui/tests/community-hub.test.ts
 * Purpose: CSH-10 / CSH-18 hub helpers of the desktop Community card: address and key checks, the settings request
 *          (the access key only when typed), the status reader, plain sentences for hub codes, and the bridge's
 *          allow-listed paths and bodies.
 * Security exercised: CWE-918 (only https names or this computer), CWE-522 (the key is never read back), CWE-150
 *          (control characters in shown text), CWE-915 (unknown body keys dropped), sensitive-action list.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { EMPTY_HUB, hubAddressOk, hubBody, hubProblem, hubReady, hubRefusal, parseHubStatus, type HubForm } from "../src/lib/communityHub";
import { resolveEndpoint, RUNTIME_ENDPOINTS } from "../src/shared/endpoints";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";

const good: HubForm = { ...EMPTY_HUB, url: "https://hub.example.org/" };

describe("hub form", () => {
  it("allows https names and this computer only", () => {
    for (const ok of ["https://hub.example.org", "https://hub.example.org/p2p/", "http://127.0.0.1:8080", "http://localhost:9000"]) assert.ok(hubAddressOk(ok), ok);
    for (const bad of [
      "http://hub.example.org",
      "https://10.0.0.1",
      "https://169.254.169.254/latest",
      "http://192.168.1.5:8080",
      "https://user:pw@hub.example.org",
      "https://hub.example.org/?x=1",
      "https://hub.example.org/a/../b",
      "https://hub.example.org/a//b",
      "file:///etc/passwd",
      "javascript:alert(1)",
      "https://hub.example.org/ x",
      "",
    ])
      assert.ok(!hubAddressOk(bad), bad);
  });

  it("explains what is missing", () => {
    assert.equal(hubProblem(good), null);
    const bad: [Partial<HubForm>, RegExp][] = [
      [{ url: " " }, /address/],
      [{ url: "http://hub.example.org" }, /https/],
      [{ accessKey: "short" }, /8 to 512/],
      [{ accessKey: "has a space in it" }, /without spaces/],
      [{ revocationsUrl: "https://master.example.org" }, /both/],
      [{ revocationsKey: "ab".repeat(32) }, /both/],
      [{ revocationsUrl: "http://master.example.org", revocationsKey: "ab".repeat(32) }, /https/],
      [{ revocationsUrl: "https://master.example.org", revocationsKey: "AB".repeat(32) }, /64 characters/],
    ];
    for (const [change, re] of bad) assert.match(hubProblem({ ...good, ...change }) ?? "", re, JSON.stringify(change));
  });

  it("sends the access key only when one was typed", () => {
    assert.deepEqual(hubBody(good), { url: "https://hub.example.org", mature: false });
    const full = hubBody({ url: "https://hub.example.org", accessKey: " sk-12345678 ", mature: true, revocationsUrl: "https://m.example.org/", revocationsKey: "ab".repeat(32) });
    assert.deepEqual(full, { url: "https://hub.example.org", mature: true, access_key: "sk-12345678", revocations_url: "https://m.example.org", revocations_key: "ab".repeat(32) });
  });
});

describe("hub status", () => {
  it("reads a full answer and never holds a key", () => {
    const cid = "bafkreifcf7j3ayrohui6g62ge63t2yoj4jvjoiofsjeqr7f5c27pmauxmq";
    const s = parseHubStatus({
      set: true,
      url: "https://hub.example.org",
      access_key: "saved",
      mature: false,
      offline_mode: false,
      busy: false,
      authority: { url: "https://m.example.org", key: "ab".repeat(32), checked: 1797000000000, items: 2, publishers: 1 },
      revoked_installed: [cid, "../../etc", 7],
      last: { job: "sync", state: "done", result: { added: 3, known: 1, refused: 2, revoked: 0, more: true, revocations_error: "revocations_signature" } },
    });
    assert.ok(s && hubReady(s));
    assert.equal(s.accessKey, "saved");
    assert.deepEqual(s.revokedInstalled, [cid]);
    assert.match(s.last?.text ?? "", /3 new, 1 already known, 2 refused, 0 withdrawn; there are more/);
    assert.match(s.last?.text ?? "", /not signed with the key you entered/);
    assert.ok(!JSON.stringify(s).includes("sk-"));
  });

  it("is not ready when unset, damaged or offline, and null for other answers", () => {
    assert.equal(parseHubStatus({ ok: false }), null);
    assert.equal(parseHubStatus(null), null);
    assert.equal(hubReady(parseHubStatus({ set: false })), false);
    assert.equal(hubReady(parseHubStatus({ set: true, url: "https://h.example.org", offline_mode: true })), false);
    const broken = parseHubStatus({ set: false, error: "hub_settings_unreadable" });
    assert.match(broken?.error ?? "", /damaged/);
    assert.equal(hubReady(broken), false);
  });

  it("puts codes into plain words and cleans unknown text", () => {
    assert.match(hubRefusal("revoked"), /withdrawn/);
    assert.match(hubRefusal("not_mirrored"), /does not hold its files/);
    assert.match(hubRefusal("hub_refused:401:invalid_api_key"), /access key/);
    assert.match(hubRefusal("hub_refused:307"), /redirect/);
    assert.match(hubRefusal("hub_unreachable"), /did not answer/);
    assert.equal(hubRefusal("odd\u202e\u0007code"), "oddcode");
    const failed = parseHubStatus({ set: true, last: { job: "fetch", state: "failed", error: "not_mirrored" } });
    assert.match(failed?.last?.text ?? "", /does not hold its files/);
    const listed = parseHubStatus({ set: true, last: { job: "publish", state: "done", result: { listed: true, mirrored: false, mirror_error: "hub_refused:403:forbidden" } } });
    assert.match(listed?.last?.text ?? "", /listed; files not uploaded: The hub did not accept the access key/);
  });
});

describe("hub bridge calls", () => {
  it("uses fixed paths and drops unknown keys", () => {
    const set = resolveEndpoint(RUNTIME_ENDPOINTS as never, "shareHubSettings", { ...hubBody(good), swarm_dir: "/tmp", key_file: "/etc/passwd" }) as { path: string; body: Record<string, unknown> };
    assert.equal(set.path, "/v1/nexus/swarm/share/hub/settings");
    assert.deepEqual(Object.keys(set.body).sort(), ["mature", "url"]);
    const pub = resolveEndpoint(RUNTIME_ENDPOINTS as never, "shareHubPublish", { package: "demo-1.0.0", files: true, url: "https://evil.example" }) as { path: string; body: Record<string, unknown> };
    assert.deepEqual(pub.body, { package: "demo-1.0.0", files: true });
    const sync = resolveEndpoint(RUNTIME_ENDPOINTS as never, "shareHubSync", { url: "https://evil.example" }) as { body: Record<string, unknown> };
    assert.deepEqual(sync.body, {});
  });

  it("asks before every hub action that sends or changes something", () => {
    for (const a of ["shareHubSettings", "shareHubSync", "shareHubFetch", "shareHubPublish"]) assert.ok((SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes(a), a);
    assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("shareHubStatus"));
  });
});
