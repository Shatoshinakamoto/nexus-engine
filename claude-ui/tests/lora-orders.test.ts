/**
 * File: claude-ui/tests/lora-orders.test.ts
 * Purpose: Tests for "Where to train" in the Train LoRA card (LTS-8): the helpers in lib/loraOrders.ts and the bridge
 *          actions around `/v1/nexus/training/orders`.
 * Security: who can read the data is said for every choice (CWE-451); data for the network needs its own yes, keys left in
 *           the form are not sent (NIST AC-4); `op` and unknown keys of a body are dropped (CWE-915); hostile names and
 *           codes stay harmless (CWE-20, CWE-400).
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";
import { machineKeys, orderBody, orderReason, orderText, pickText, TRAIN_PLACES, type OrderForm, type OrderView } from "../src/lib/loraOrders.ts";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints.ts";

const KEY = "ab".repeat(32);
const form = (over: Partial<OrderForm> = {}): OrderForm => ({
  name: "Colours", model: "base", data: "/d/train.jsonl", heldout: "/d/check.jsonl", machines: KEY, isPublic: true, rank: "8", alpha: "16", lr: "0.0002", steps: "100", batch: "4", maxHours: "4", validDays: "3", priceCap: "", ...over,
});
const problem = (place: "local" | "trusted" | "open", over: Partial<OrderForm>) => {
  const r = orderBody(place, form(over));
  return "problem" in r ? r.problem : "";
};

test("every choice says who can read the data, and only this computer says nobody", () => {
  assert.deepEqual(TRAIN_PLACES.map((p) => p.value), ["local", "trusted", "open"]);
  assert.match(TRAIN_PLACES[0].readers, /Nobody else/);
  assert.match(TRAIN_PLACES[1].readers, /can read all of it/);
  assert.match(TRAIN_PLACES[2].readers, /can read it, and may pass it on/);
});

test("the network needs its own yes, and each choice sends only its own fields", () => {
  assert.match(problem("open", { isPublic: false }), /everybody may read/);
  assert.match(problem("trusted", { machines: " " }), /at least one machine/);
  const open = orderBody("open", form());
  const trusted = orderBody("trusted", form());
  assert.ok("body" in open && "body" in trusted);
  assert.deepEqual([open.body.public, open.body.providers, open.body.placement], [true, undefined, "open"]);
  assert.deepEqual([trusted.body.public, trusted.body.providers, trusted.body.price_cap], [undefined, [KEY], 0]);
  assert.match(problem("local", {}), /needs no job/);
});

test("wrong fields are named before anything is signed", () => {
  assert.match(problem("open", { heldout: "/d/train.jsonl" }), /other rows/);
  assert.match(problem("open", { data: "train.jsonl" }), /full path/);
  assert.match(problem("open", { heldout: "/d/check.txt" }), /never leaves/);
  assert.match(problem("open", { name: "<b>" }), /Job name/);
  for (const bad of [{ rank: "65" }, { lr: "0" }, { lr: "x" }, { steps: "1.5" }, { batch: "" }]) assert.match(problem("open", bad), /Rank 1 to 64/);
  for (const bad of [{ maxHours: "25" }, { validDays: "0" }, { priceCap: "-1" }]) assert.match(problem("open", bad), /Hours 1 to 24/);
});

test("machine keys are 64 hex digits, once each", () => {
  assert.deepEqual(machineKeys(`${KEY.toUpperCase()},\n ${KEY}`), [KEY]);
  assert.equal(machineKeys(`${KEY} ../../etc`), null);
  assert.deepEqual(machineKeys(""), []);
});

test("signing, sending, checking and removing ask first; op cannot be changed by a body", () => {
  for (const a of ["loraOrderNew", "loraOrderRelease", "loraOrderCheck", "loraOrderForget"] as const) assert.ok(SENSITIVE_RUNTIME_ACTIONS.includes(a), a);
  assert.ok((RUNTIME_ACTIONS as readonly string[]).includes("loraOrders") && !SENSITIVE_RUNTIME_ACTIONS.includes("loraOrders"));
  const path = "/v1/nexus/training/orders";
  const hostile = { op: "release", job_cid: "j", claim_cid: "c", confirmed: true, name: "n", ledger: "/etc" };
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "loraOrders", hostile), { method: "GET", path });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "loraOrderForget", hostile), { method: "POST", path, body: { op: "forget", job_cid: "j" } });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "loraOrderNew", hostile), { method: "POST", path, body: { op: "order", name: "n" } });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "loraOrderRelease", hostile), { method: "POST", path, body: { op: "release", job_cid: "j", claim_cid: "c", confirmed: true } });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "loraOrderKey", hostile), { method: "POST", path, body: { op: "key" } });
});

const order = (over: Partial<OrderView>): OrderView => ({
  job_cid: "j", name: "n", model: "m", placement: "open", state: "waiting", created_at: "2026-12-26T00:00:00Z", expires_at: "2026-12-29T00:00:00Z", rows: 12, steps: 20, max_hours: 1, price_cap: 0, ...over,
});

test("states read as sentences; accepted is not called better without proof", () => {
  const pick = { claim_cid: "c", provider: KEY, standing: { accepted: 3, rejected: 1 }, others: 2 };
  assert.equal(pickText(pick), "Machine abababab…abababab would train it; you accepted 3 of its 4 earlier adapters. 2 more can do it.");
  assert.match(pickText({ ...pick, standing: { accepted: 0, rejected: 0 } }), /has not worked for you before/);
  assert.match(orderText(order({ offers: { refused: [{ provider: KEY, reason: "claim_not_live" }] } })), /until 2026-12-29\. Not usable: abababab…abababab: the offer has run out/);
  const outcome = { state: "accepted", loss: { before_micro: 1_000_000, after_micro: 900_000 }, answers: { n: 20, before: 9, after: 11 }, answers_verdict: "no_clear_difference", generation: { model: "m", update_id: "u" } };
  const text = orderText(order({ state: "accepted", outcome }));
  assert.match(text, /changed by -10\.0 %.*9 before, 11 after, of 20 \(no clear difference\).*off until you enable it/);
  assert.match(orderText(order({ state: "accepted", outcome: { ...outcome, answers_verdict: "better" } })), /clearly more than chance/);
  assert.match(orderText(order({ state: "rejected", outcome: { state: "rejected", reason: "not_as_ordered" } })), /not trained as you ordered/);
  for (const state of ["__proto__", "constructor", "x_".repeat(500)]) assert.ok(orderText(order({ state })).length <= 160);
  assert.equal(orderReason("toString"), "toString");
});
