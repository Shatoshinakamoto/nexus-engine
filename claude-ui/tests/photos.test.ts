/**
 * File: claude-ui/tests/photos.test.ts
 * Purpose: UIX-14, UIX-17 and UIX-23: photos from outside, the consent each one needs, text from a scan and the memory limit.
 * Inputs: made-up answers and the demo bridge. Outputs: node:test results.
 * Security: an outside photo never goes without a consent, an unwritten consent is refused, and hostile answers read as empty.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { createStudioDemo } from "../src/bridge/mockStudio.ts";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";
import { NEW_PICTURE, pictureBody, pictureProblem } from "../src/lib/gallery.ts";
import { limitChoices, limitProblem, readMemory } from "../src/lib/memoryLimit.ts";
import { MAX_PHOTO_BYTES, PURPOSES, consentBody, consentProblem, fit, photoProblem, readConsents, readScan, refusal, scanProblem, today } from "../src/lib/photos.ts";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints.ts";

const good = { subject: "Me", purpose: PURPOSES[0], date: "2026-12-01", written: true };

test("a photo from outside goes only with its consent, and never together with a gallery picture", () => {
  const form = { ...NEW_PICTURE, task: "change" as const, prompt: "winter", from: "out_00000000000000a1" };
  assert.match(pictureProblem(form, null, { base64: "", consentId: "c" }) ?? "", /Choose the photo/);
  assert.match(pictureProblem(form, null, { base64: "AAAA", consentId: "" }) ?? "", /consent/);
  assert.equal(pictureProblem(form, null, { base64: "AAAA", consentId: "c" }), null);
  const body = pictureBody(form, null, undefined, { base64: "AAAA", consentId: "c" });
  assert.deepEqual([body.init_image_base64, body.consent_id, "init_output_id" in body], ["AAAA", "c", false]);
  assert.equal("init_image_base64" in pictureBody({ ...form, task: "create" }, null, undefined, { base64: "AAAA", consentId: "c" }), false);
});

test("a consent record says who, what, when and in writing", () => {
  assert.equal(consentProblem(good, "2026-12-26"), null);
  for (const bad of [{ subject: " " }, { subject: "a\nb" }, { subject: "x".repeat(129) }, { purpose: "" }, { purpose: "x".repeat(513) }, { date: "" }, { date: "2026-13-40" }, { date: "2026-12-27" }, { written: false }]) assert.ok(consentProblem({ ...good, ...bad }, "2026-12-26"), JSON.stringify(bad));
  const [a, b] = [consentBody(good), consentBody(good)];
  assert.match(a.id, /^consent-[0-9a-f]{32}$/);
  assert.notEqual(a.id, b.id);
  assert.equal(today(new Date(2026, 0, 5)), "2026-01-05");
});

test("the route fixes the kind, drops a ready-made state and passes the writing on as it is", () => {
  const body = (b: unknown) => resolveEndpoint(RUNTIME_ENDPOINTS, "mediaConsentAdd", b).body as Record<string, unknown>;
  assert.deepEqual(body({ ...consentBody(good), id: "i", scope: "voice-cloning", revoked: true }), { id: "i", subject: "Me", purpose: PURPOSES[0], granted_date: "2026-12-01", scope: "face-identity", written: true });
  assert.equal(body({ written: "true" }).written, false);
  for (const a of ["mediaConsentAdd", "mediaConsentRevoke"] as const) assert.ok(SENSITIVE_RUNTIME_ACTIONS.includes(a), a);
});

test("only records that count are offered; the demo follows the same rules", () => {
  const demo = createStudioDemo().consents;
  assert.match(refusal(demo.add({ ...consentBody(good), written: false })) ?? "", /not-written/);
  const body = consentBody(good);
  assert.equal(refusal(demo.add(body)), null);
  assert.deepEqual(readConsents(demo.list()), [{ id: body.id, subject: "Me", purpose: PURPOSES[0], date: "2026-12-01" }]);
  assert.equal(refusal(demo.revoke(body.id)), null);
  assert.deepEqual(readConsents(demo.list()), []);
  assert.deepEqual(readConsents({ records: [null, { id: "x" }, { id: body.id, scope: "voice-cloning", written: true }] }), []);
  assert.deepEqual(readConsents("no"), []);
});

test("a photo is checked before it is opened and only ever made smaller", () => {
  assert.equal(photoProblem({ type: "image/jpeg", size: 1 }), null);
  for (const bad of [{ type: "image/svg+xml", size: 1 }, { type: "", size: 1 }, { type: "image/png", size: 0 }, { type: "image/png", size: MAX_PHOTO_BYTES + 1 }]) assert.ok(photoProblem(bad), JSON.stringify(bad));
  assert.deepEqual(fit(4000, 3000, 768), { width: 768, height: 576 });
  assert.deepEqual(fit(100, 50, 768), { width: 100, height: 50 });
  assert.deepEqual(fit(60_000, 1, 768), { width: 768, height: 1 });
});

test("the text of a scan, and what went wrong in plain words", () => {
  assert.deepEqual(readScan({ ok: true, text: "A", lines: [{}, {}], model: "m", truncated: true }), { text: "A", lines: 2, model: "m", cut: true });
  assert.equal(readScan({ ok: false, text: "A" }), null);
  assert.equal(readScan(null), null);
  assert.match(scanProblem("ocr-model-not-found"), /Studio/);
  assert.equal(scanProblem("other"), "other");
});

test("the memory limit is a whole number of GB, and none is said when there is none", () => {
  for (const ok of ["1", " 16 ", "4095"]) assert.equal(limitProblem(ok), null, ok);
  for (const bad of ["", "0", "-1", "1.5", "4096", "8GB", "1e3"]) assert.ok(limitProblem(bad), bad);
  for (const total of [undefined, 2 * 1024 ** 3, 16 * 1024 ** 3, 700 * 1024 ** 3]) for (const c of limitChoices(total)) assert.equal(limitProblem(c.value), null, c.value);
  const GIB = 1024 ** 3;
  assert.deepEqual(readMemory({ budgets: [{ device: "gpu:0", ceiling_bytes: 5 }, { device: "cpu", ceiling_bytes: 8 * GIB }], reservations: [{ owner: "engine:a", device: "cpu", bytes: 7 }, { owner: "b", device: "gpu:0", bytes: 9 }] }), { limit: 8 * GIB, used: 7, models: ["engine:a"] });
  assert.equal(readMemory({ budgets: [{ device: "cpu", ceiling_bytes: 4096 * GIB }] }).limit, null);
  assert.deepEqual(readMemory("x"), { limit: null, used: 0, models: [] });
  for (const bad of [undefined, 0, 4097, 1.5, "8"]) assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, "memoryLimitSet", { gib: bad }));
});
