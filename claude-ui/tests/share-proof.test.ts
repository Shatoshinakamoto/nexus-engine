/**
 * File: claude-ui/tests/share-proof.test.ts
 * Purpose: CSH-28 logic of "What was measured" on the Swarm page: the reader of the runtime's answer about the signed
 *          test records of an item, every sentence made from it, the markup of the view, the bridge's allow-listed route
 *          and search filter, and the demo that the browser preview and the browser test run on.
 * Security exercised: CWE-20 (hostile rows, keys, counts and times are dropped), CWE-451 / CWE-345 (a dropped row is
 *          counted, a key is never called a person, trust flags count only as real booleans, a lone result is never
 *          called checked), CWE-150 / CWE-79 (control characters and markup never reach the page), CWE-400 (rows and
 *          texts are capped), CWE-1321 (a prototype name is no reason code), CWE-74 (the address is encoded).
 * Dependencies: node:test, node:assert; react-dom/server for the view's markup.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  beforeAfter, checksText, notCountedText, parseProof, proofBadge, proofSummary, scoreHow, scoreText, serviceText, signerText, trainedOn, trainingNotes, verdictsText, verdictText,
  type ProofReport, type ProofScore, type ProofService, type ProofTraining,
} from "../src/lib/shareProof";
import { MAX_PROOFS, parseListing, parseProofCount } from "../src/lib/sharePreview";
import { itemRefusal, parseInstalled } from "../src/lib/communityItems";
import { parseReview, publishRefusal } from "../src/lib/communityPublish";
import { resolveEndpoint, RUNTIME_ENDPOINTS } from "../src/shared/endpoints";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";
import { createMockBridge } from "../src/bridge/mock";
import { DEMO_LORA_CID, DEMO_PROOFS, DEMO_SHARE_CID } from "../src/bridge/mockCommunity";

type Row = Record<string, unknown>;
const signer = (over: Row = {}): Row => ({ key: "34".repeat(32), publisher: false, known: false, ...over });
/** One benchmark result as the runtime sends it. */
const score = (over: Row = {}): Row => ({
  file: "evidence/gsm8k.json", about: "adapter.nxu", benchmark: "gsm8k", title: "GSM8K", unit: "fraction", lower_is_better: false, value_micro: 480_000,
  low_micro: 453_100, high_micro: 507_000, items: 1319, shots: 0, thinking: "off", tools: false, harness: "lm-eval", hardware: "Test CPU", created_at: "2026-12-22T09:00:00Z",
  signer: signer(), ...over,
});
const answers = (over: Row = {}): Row => ({ n: 200, before: 71, after: 118, verdict: "better", ...over });
const check = (over: Row = {}): Row => ({
  file: "evidence/check.json", agrees: true, loss_before_micro: 1_915_000, loss_after_micro: 1_210_000, answers: answers({ before: 70, after: 115 }), hardware: "Other CPU",
  created_at: "2026-12-22T10:00:00Z", signer: signer({ key: "56".repeat(32), known: true }), ...over,
});
/** One training run as the runtime sends it. */
const training = (over: Row = {}): Row => ({
  file: "evidence/lesson.json", about: "adapter.nxu", mode: "answers", teacher: { name: "Teacher 7B", licence: "Apache-2.0" }, student: { name: "Student", licence: "MIT" }, train_rows: 1800,
  heldout_rows: 200, loss_before_micro: 1_912_000, loss_after_micro: 1_204_000, answers: answers(), overlap_checked: true, base_checked: true, hardware: "Test CPU",
  created_at: "2026-12-21T16:00:00Z", signer: signer({ key: "ef".repeat(32), publisher: true }), agree: 1, agree_known: 1, disagree: 0, checks: [check()], ...over,
});
/** One verdict on a training job, and the job, as the runtime sends them (LTS-5). */
const verdict = (over: Row = {}): Row => ({
  file: "evidence/verdict.json", accepted: true, reason: "accepted", heldout_rows: 40, loss_before_micro: 2_010_000, loss_after_micro: 1_520_000, created_at: "2026-12-26T18:00:00Z",
  signer: signer({ key: "56".repeat(32), known: true }), ...over,
});
const service = (over: Row = {}): Row => ({
  file: "evidence/result.json", about: "adapter.nxu", loss_before_micro: 2_000_000, loss_after_micro: 1_500_000, hardware: "Job CPU", created_at: "2026-12-26T17:00:00Z", signer: signer(),
  accepted: 1, accepted_known: 1, refused: 0, verdicts: [verdict()], ...over,
});
const answer = (over: Row = {}): Row => ({ ok: true, cid: DEMO_LORA_CID, listed: 4, read: true, scores: [score()], trainings: [training()], not_counted: [], ...over });
const read = (over: Row = {}): ProofReport => parseProof(answer(over)) as ProofReport;
const oneScore = (over: Row = {}): ProofScore => read({ scores: [score(over)] }).scores[0];
const oneRun = (over: Row = {}): ProofTraining => read({ trainings: [training(over)] }).trainings[0];

describe("the reader of the answer", () => {
  it("reads scores, training runs, checks and the records that do not count", () => {
    const r = read({ not_counted: [{ file: "evidence/x.json", code: "own_check" }] });
    assert.deepEqual([r.listed, r.read, r.unreadable], [4, true, 0]);
    assert.deepEqual(r.scores[0], {
      file: "evidence/gsm8k.json", benchmark: "gsm8k", title: "GSM8K", unit: "fraction", lowerIsBetter: false, valueMicro: 480_000, range: { lowMicro: 453_100, highMicro: 507_000 },
      items: 1319, shots: 0, thinking: "off", tools: false, harness: "lm-eval", hardware: "Test CPU", day: "2026-12-22", signer: { key: "34".repeat(32), publisher: false, known: false },
    });
    const { checks, ...t } = r.trainings[0];
    assert.deepEqual(t, {
      file: "evidence/lesson.json", teacher: { name: "Teacher 7B", licence: "Apache-2.0" }, trainRows: 1800, heldoutRows: 200, lossBeforeMicro: 1_912_000, lossAfterMicro: 1_204_000,
      answers: { n: 200, before: 71, after: 118, verdict: "better" }, overlapChecked: true, baseChecked: true, hardware: "Test CPU", day: "2026-12-21",
      signer: { key: "ef".repeat(32), publisher: true, known: false }, agree: 1, agreeKnown: 1, disagree: 0,
    });
    assert.deepEqual([checks.length, checks[0].agrees, checks[0].signer.known, checks[0].day], [1, true, true, "2026-12-22"]);
    assert.deepEqual(r.notCounted, [{ file: "evidence/x.json", code: "own_check" }]);
  });

  it("reads nothing from an older runtime or a refusal", () => {
    for (const bad of [null, undefined, "x", 5, [], {}, { ok: true }, { ok: false, read: true, listed: 1 }, { ok: "true", read: true, listed: 1 }, answer({ read: "yes" }), answer({ listed: -1 }), answer({ listed: "4" })])
      assert.equal(parseProof(bad), null, JSON.stringify(bad));
    // An item without records is a normal answer.
    assert.deepEqual(parseProof({ ok: true, cid: DEMO_LORA_CID, listed: 0, read: true, scores: [], trainings: [], not_counted: [] }), { listed: 0, read: true, scores: [], trainings: [], services: [], notCounted: [], unreadable: 0 });
  });

  it("counts every row that it cannot read instead of hiding it", () => {
    const badScores = [
      null, "x", score({ file: "" }), score({ benchmark: 5 }), score({ signer: null }), score({ signer: signer({ key: "EF".repeat(32) }) }), score({ signer: signer({ key: "ab" }) }), score({ value_micro: "480000" }),
      score({ value_micro: 0.5 }), score({ items: -1 }), score({ shots: null }), score({ created_at: "yesterday" }), score({ created_at: "2026-12-22T09:00:00+01:00" }),
    ];
    const badRuns = [
      training({ signer: {} }), training({ train_rows: -1 }), training({ heldout_rows: "200" }), training({ loss_after_micro: null }), training({ answers: answers({ after: 201 }) }), training({ answers: answers({ verdict: "great" }) }),
      training({ agree: 1, agree_known: 2 }), training({ disagree: undefined }), training({ created_at: 5 }),
    ];
    const r = read({ scores: [...badScores, score()], trainings: [...badRuns, training()], not_counted: [null, { file: "a" }, { code: "b" }, { file: "evidence/a.json", code: "own_check" }] });
    assert.deepEqual([r.scores.length, r.trainings.length, r.notCounted.length], [1, 1, 1]);
    assert.equal(r.unreadable, badScores.length + badRuns.length + 3);
    // A check that cannot be read is counted too; its training run still shows.
    const c = read({ trainings: [training({ checks: [check(), check({ agrees: "yes" }), null, check({ answers: answers({ before: 300 }) })] })] });
    assert.deepEqual([c.trainings[0].checks.length, c.unreadable], [1, 3]);
    for (const none of [undefined, null, "x", { 0: score() }]) assert.deepEqual(read({ scores: none }).scores, [], String(none));
  });

  it("gives trust only for real booleans and shows no hostile characters", () => {
    // SECURITY: "true" as a text, 1 or an object is not a yes (CWE-20, CWE-345).
    for (const yes of ["true", 1, {}, "yes", null]) {
      const s = oneScore({ signer: signer({ known: yes, publisher: yes }), tools: yes, lower_is_better: yes });
      assert.deepEqual([s.signer.known, s.signer.publisher, s.tools, s.lowerIsBetter], [false, false, false, false]);
      const t = oneRun({ overlap_checked: yes, base_checked: yes });
      assert.deepEqual([t.overlapChecked, t.baseChecked], [false, false]);
    }
    const s = oneScore({ title: `GSM\u202e8K\u0007 ${"x".repeat(500)}`, hardware: "\u202e", harness: 5, thinking: null, unit: "\u0000" });
    assert.ok(s.title.startsWith("GSM8K") && s.title.length <= 120 && !/[\u0000-\u001f\u202e]/.test(s.title), s.title);
    assert.deepEqual([s.hardware, s.harness, s.thinking, s.unit], ["not stated", "not stated", "not stated", null]);
    // A range that does not hold the value is no range.
    for (const over of [{ low_micro: 490_000 }, { high_micro: 470_000 }, { low_micro: null }, { high_micro: "x" }]) assert.equal(oneScore(over).range, null, JSON.stringify(over));
  });

  it("caps rows", () => {
    const many = Array.from({ length: 100 }, () => score());
    const r = read({ listed: 5000, scores: many, trainings: [training({ checks: Array.from({ length: 100 }, () => check()) })] });
    assert.deepEqual([r.listed, r.scores.length, r.trainings[0].checks.length], [MAX_PROOFS, MAX_PROOFS, MAX_PROOFS]);
  });
});

describe("a training job on another machine", () => {
  const one = (over: Row = {}): ProofService => read({ services: [service(over)] }).services[0];

  it("is read, and every row that is broken is counted", () => {
    const s = one();
    assert.deepEqual([s.lossBeforeMicro, s.lossAfterMicro, s.hardware, s.day, s.accepted, s.acceptedKnown, s.refused], [2_000_000, 1_500_000, "Job CPU", "2026-12-26", 1, 1, 0]);
    assert.deepEqual([s.verdicts[0].accepted, s.verdicts[0].loss], [true, { beforeMicro: 2_010_000, afterMicro: 1_520_000 }]);
    // A runtime from before this row sends no such field.
    assert.deepEqual(read().services, []);
    const bad = [null, service({ signer: {} }), service({ loss_after_micro: "1" }), service({ accepted: 0 }), service({ refused: -1 }), service({ created_at: 5 })];
    const r = read({ services: [...bad, service({ verdicts: [verdict({ accepted: "yes" }), verdict({ loss_after_micro: undefined }), verdict({ reason: "" }), verdict()] })] });
    assert.deepEqual([r.services.length, r.services[0].verdicts.length, r.unreadable], [1, 1, bad.length + 3]);
    // A count of the records without scores and lessons is still an answer.
    assert.match(proofSummary(read({ scores: [], trainings: [], services: [service()] })), /signed record about exactly this file/);
  });

  it("says who judged it, and a refusal always shows", () => {
    assert.equal(serviceText(one()), "Loss: 2.000 before, 1.500 after. Lower is better.");
    const at = (accepted: number, accepted_known: number, refused: number) => verdictsText(one({ accepted, accepted_known, refused }));
    assert.equal(at(0, 0, 0), "The records hold no verdict with another key than the trainer's and the publisher's.");
    assert.equal(at(1, 1, 0), "Judged with 1 other key: 1 accepted it (1 of them on your list).");
    assert.equal(at(2, 0, 1), "Judged with 3 other keys: 2 accepted it (none of them is on your list), 1 refused it.");
    assert.equal(
      verdictText(one().verdicts[0]),
      "Accepted, signed with key 5656565656565656…, which is on your list. Loss: 2.010 before, 1.520 after. Lower is better. Measured on 40 examples.",
    );
    const refused = one({ verdicts: [verdict({ accepted: false, reason: "bad_adapter", heldout_rows: 0, loss_before_micro: undefined, loss_after_micro: undefined })] }).verdicts[0];
    assert.match(verdictText(refused), /^Refused \(bad_adapter\), signed with .* Nothing was measured\.$/);
    assert.doesNotMatch([at(2, 1, 1), verdictText(refused)].join(" "), /independent|people|person|confirmed|verified|proven/i);
  });
});

describe("the sentences", () => {
  it("shows a score in its unit, with its range and how it was asked", () => {
    assert.equal(scoreText(oneScore()), "48.0 percent (range 45.3 to 50.7) on 1,319 questions");
    assert.equal(scoreText(oneScore({ unit: "win rate vs baseline", value_micro: 512_300, low_micro: null })), "51.2 percent on 1,319 questions");
    assert.equal(scoreText(oneScore({ unit: "FID", value_micro: 12_345_678, low_micro: null, lower_is_better: true, items: 1 })), "12.35 FID on 1 question. Lower is better");
    // A benchmark that this version does not know: the bare number, without a unit.
    assert.equal(scoreText(oneScore({ unit: undefined, title: undefined, low_micro: null })), "0.48 on 1,319 questions");
    assert.equal(oneScore({ title: undefined }).title, "gsm8k");
    assert.equal(scoreHow(oneScore()), "no worked examples in the prompt · thinking: off · without tools · asked with lm-eval · Test CPU · 2026-12-22");
    assert.match(scoreHow(oneScore({ shots: 1, tools: true })), /^1 worked example in the prompt · thinking: off · with tools · /);
    assert.match(scoreHow(oneScore({ shots: 5 })), /^5 worked examples in the prompt/);
  });

  it("names a key as a key, and says whether the person knows it", () => {
    const at = (publisher: boolean, known: boolean) => signerText({ key: "ab".repeat(32), publisher, known });
    assert.equal(at(true, false), "the publisher's own key abababababababab…");
    assert.equal(at(true, true), "the publisher's own key abababababababab…, which is on your list");
    assert.equal(at(false, true), "key abababababababab…, which is on your list");
    assert.equal(at(false, false), "key abababababababab…, which is not on your list");
  });

  it("tells what a training run changed", () => {
    assert.equal(trainedOn(oneRun()), "Trained on the answers of Teacher 7B (Apache-2.0), 1,800 examples. Tested on 200 examples that were not part of the training.");
    assert.equal(trainedOn(oneRun({ teacher: undefined, train_rows: 1, heldout_rows: 1 })), "Trained on 1 example. Tested on 1 example that was not part of the training.");
    assert.equal(trainedOn(oneRun({ teacher: { name: "T" } })).includes("T (licence not stated)"), true);
    assert.equal(beforeAfter(oneRun()), "Right answers: 71 of 200 before, 118 of 200 after (clearly better). Loss: 1.912 before, 1.204 after. Lower is better.");
    assert.equal(beforeAfter(oneRun({ answers: null })), "Loss: 1.912 before, 1.204 after. Lower is better.");
    for (const [verdict, words] of [["worse", /clearly worse/], ["no_clear_difference", /no clear difference/], ["counts_only", /too little is stated to tell/]] as const)
      assert.match(beforeAfter(oneRun({ answers: answers({ verdict }) })), words);
    assert.deepEqual(trainingNotes(oneRun()), []);
    assert.deepEqual(trainingNotes(oneRun({ overlap_checked: false, base_checked: false })).map((n) => /benchmark questions|exact base file/.exec(n)?.[0]), ["benchmark questions", "exact base file"]);
  });

  it("never hides a disagreement and never calls a lone run checked", () => {
    const at = (agree: number, agree_known: number, disagree: number) => checksText(oneRun({ agree, agree_known, disagree }));
    assert.equal(at(0, 0, 0), "The records hold no second measurement with another key.");
    assert.equal(at(1, 1, 0), "Measured again with 1 other key: 1 agrees (1 of them on your list).");
    assert.equal(at(3, 0, 1), "Measured again with 4 other keys: 3 agree (none of them is on your list), 1 disagrees.");
    assert.equal(at(0, 0, 2), "Measured again with 2 other keys: 2 disagree.");
    // Wording rule: a key is not a person, so nothing here says that people or independent testers confirmed it.
    const all = [at(0, 0, 0), at(3, 1, 1), scoreHow(oneScore()), signerText(oneScore().signer), proofSummary(read()), trainedOn(oneRun())].join(" ");
    assert.doesNotMatch(all, /independent|people|person|confirmed|verified|proven/i);
  });

  it("has a reason in words for every code", () => {
    for (const code of [
      "proof_of_another_file", "bad_value", "other_base", "own_check", "other_rows", "run_not_counted", "unknown_format", "pq_required", "bad_signature", "malformed_signature", "gate_not_passed", "bad_answers",
    ]) {
      assert.match(notCountedText(code), /^[A-Z].*\.$/, code);
      assert.ok(!notCountedText(code).includes(code), code);
    }
    assert.equal(notCountedText("record_refused"), "It does not follow the rules for such records (record_refused).");
    // SECURITY: names of the object prototype are no codes (CWE-1321).
    for (const p of ["constructor", "toString", "__proto__"]) assert.equal(notCountedText(p), `It does not follow the rules for such records (${p}).`);
  });

  it("starts with what the reader has to know first", () => {
    assert.match(proofSummary(read()), /signed record about exactly this file/);
    assert.equal(proofSummary(read({ listed: 0, scores: [], trainings: [] })), "This item has no signed test records.");
    assert.equal(proofSummary(read({ read: false, listed: 1, scores: [], trainings: [] })), "This item has 1 signed test record. You can read it when the item is on this computer.");
    assert.equal(proofSummary(read({ read: false, listed: 3, scores: [], trainings: [] })), "This item has 3 signed test records. You can read them when the item is on this computer.");
    assert.equal(proofSummary(read({ scores: [], trainings: [] })), "None of the signed records of this item counts.");
    assert.deepEqual([proofBadge(0), proofBadge(1), proofBadge(5)], [null, "Has 1 signed test record", "Has 5 signed test records"]);
  });
});

describe("the number of records on a listing and on an installed item", () => {
  it("counts only for the kinds that can hold records", () => {
    assert.deepEqual([parseProofCount(3, "lora"), parseProofCount(3, "model"), parseProofCount(3, "skill"), parseProofCount(3, "constructor")], [3, 3, 0, 0]);
    for (const bad of [undefined, null, "3", -1, 1.5, NaN, Infinity, {}, true]) assert.equal(parseProofCount(bad, "lora"), 0, String(bad));
    assert.equal(parseProofCount(9999, "lora"), MAX_PROOFS);
  });

  it("is read from both answers", () => {
    const listing = {
      cid: DEMO_LORA_CID, publisher: "ef".repeat(32), pq: true, name: "sql-adapter", version: "1.0.0", kind: "lora", title: "SQL adapter", summary: "s", licence: "MIT", bytes: 1, family: null, mature: false,
      contains_scripts: false, pointer_only: false, created_at: "2026-12-22T08:00:00Z", categories: [], tags: [], proofs: 2,
    };
    assert.equal(parseListing(listing)?.proofs, 2);
    // A runtime from before 2026-12-22 sends no count.
    assert.equal(parseListing({ ...listing, proofs: undefined })?.proofs, 0);
    assert.equal(parseListing({ ...listing, kind: "skill" })?.proofs, 0);
    const items = parseInstalled({ ok: true, items: [{ cid: DEMO_LORA_CID, kind: "lora", name: "a", proofs: 2 }, { cid: DEMO_LORA_CID, kind: "quorum", name: "a", proofs: 2 }] })?.items;
    assert.deepEqual(items?.map((i) => i.proofs), [2, 0]);
  });

  it("shows in the review before signing, with a sentence for every refusal", () => {
    const review = { dry_run: true, files: [], bytes: 0, redaction: { removed: 0, files: [] } };
    assert.equal(parseReview({ package: "a-1.0.0", review: { ...review, proofs: 2 } })?.proofs, 2);
    for (const older of [undefined, "2", -1]) assert.equal(parseReview({ package: "a-1.0.0", review: { ...review, proofs: older } })?.proofs, 0);
    const path = "evidence/run.json";
    const codes = [
      `proof_has_private_text:${path}`, `proof_of_another_file:${path}`, `proof_of_another_base:${path}`, `proof_twice:${path}`,
      ...["names_no_file", "unsigned", "bad_signature", "malformed_signature", "unknown_format", "too_big", "bad_json", "not_canonical", "gate_not_passed"].map((c) => `bad_proof:${path}:${c}`),
    ];
    for (const code of codes)
      for (const t of [code, `HTTP 422: ${code}`]) {
        const s = publishRefusal(t);
        assert.ok(s.startsWith(`${path} `) && s.endsWith("."), `${t}: ${s}`);
        assert.doesNotMatch(s, /proof_|bad_|names_no_file|HTTP/, t);
      }
    assert.match(publishRefusal("too_many_proofs"), /more than 32 records/);
    assert.match(publishRefusal("proofs_too_big"), /4 MiB/);
    // A `$` in a name stays a `$`; it is no replacement pattern.
    assert.ok(publishRefusal("proof_twice:evidence/$&.json").startsWith("evidence/$&.json holds"));
  });

  it("has a sentence for every refusal of the route", () => {
    for (const code of ["bad_cid", "files_changed", "not_listed", "listing_unavailable", "too_many_proofs", "proofs_too_big"]) {
      const s = itemRefusal(code);
      assert.match(s, /^[A-Z].*\.$/, code);
      assert.ok(!s.startsWith("NEXUS refused this") && !s.includes(code), `${code}: ${s}`);
    }
  });
});

describe("route and filter", () => {
  it("encodes the address, changes nothing and needs no confirmation", () => {
    const call = resolveEndpoint(RUNTIME_ENDPOINTS as never, "shareProof", { cid: DEMO_LORA_CID, path: "/etc/passwd" });
    assert.deepEqual(call, { method: "GET", path: `/v1/nexus/swarm/share/proof?cid=${DEMO_LORA_CID}` });
    assert.equal(resolveEndpoint(RUNTIME_ENDPOINTS as never, "shareProof", { cid: "a&x=../../etc#" }).path, "/v1/nexus/swarm/share/proof?cid=a%26x%3D..%2F..%2Fetc%23");
    assert.ok((RUNTIME_ACTIONS as readonly string[]).includes("shareProof"));
    assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("shareProof"));
  });

  it("passes the filter only as a real yes", () => {
    const path = (v: unknown) => resolveEndpoint(RUNTIME_ENDPOINTS as never, "shareSearch", { q: "x", with_proof: v }).path;
    assert.equal(path(true), "/v1/nexus/swarm/share/search?q=x&limit=50&with_proof=true");
    for (const no of [false, "true", 1, null, undefined]) assert.equal(path(no), "/v1/nexus/swarm/share/search?q=x&limit=50", String(no));
  });
});

describe("the view", () => {
  const html = async (r: ProofReport | null) => {
    const { renderToStaticMarkup } = await import("react-dom/server");
    const { createElement } = await import("react");
    const { ProofReportView, ShareProof } = await import("../src/components/ShareProof");
    const { BridgeProvider } = await import("../src/lib/bridge-context");
    const view = r ? createElement(ProofReportView, { r }) : createElement(ShareProof, { cid: DEMO_LORA_CID, title: "SQL adapter" });
    return renderToStaticMarkup(createElement(BridgeProvider, { bridge: createMockBridge(), children: view }));
  };

  it("is closed at first and says which item it belongs to", async () => {
    const h = await html(null);
    assert.match(h, /^<div><button[^>]*aria-expanded="false"[^>]*>What was measured<\/button><\/div>$/);
    assert.match(h, /aria-label="What was measured: SQL adapter"/);
  });

  it("shows a training job with its verdicts and what its records leave out", async () => {
    const h = await html(read({ scores: [], trainings: [], services: [service({ hardware: "<b>x</b>" })] }));
    assert.match(h, /Training as a job on another machine/);
    assert.match(h, /Judged with 1 other key/);
    assert.match(h, /do not say which training text or which base model/);
    assert.match(h, /Everybody can make as many keys/);
    // SECURITY: a stranger's text is text (CWE-79).
    assert.ok(h.includes("&lt;b&gt;x&lt;/b&gt;") && !h.includes("<b>x</b>"));
  });

  it("names the key under every number and shows what does not count", async () => {
    const h = await html(read({ not_counted: [{ file: "evidence/own.json", code: "own_check" }], scores: [score(), null] }));
    assert.match(h, /48\.0 percent/);
    assert.equal(h.match(/Signed with /g)?.length, 2, "one for the score and one for the training run");
    assert.match(h, /NEXUS checked the signature, not the measurement\./);
    assert.match(h, /Agrees, key 5656565656565656…, which is on your list\./);
    assert.match(h, /Records that do not count/);
    assert.match(h, /so it is no second opinion\./);
    assert.match(h, /could not show 1 more of the records\./);
    assert.match(h, /several keys can belong to one person/);
  });

  it("renders text of strangers as text", async () => {
    const h = await html(read({ scores: [score({ hardware: "<img src=x onerror=alert(1)>", title: "<b>1</b>" })], trainings: [training({ teacher: { name: "<script>x</script>", licence: "<i>" } })] }));
    assert.doesNotMatch(h, /<(img|script|b|i)[ >]/);
    assert.match(h, /&lt;script&gt;x&lt;\/script&gt;/);
  });

  it("says plainly when there is nothing to read yet", async () => {
    const h = await html(read({ read: false, scores: [], trainings: [] }));
    assert.match(h, /You can read them when the item is on this computer\./);
    assert.doesNotMatch(h, /Signed with|bench_known_keys/);
  });
});

describe("the demo", () => {
  const demo = async () => {
    const b = createMockBridge();
    await b.services.start("runtime");
    const proof = async (cid: string) => {
      const r = await b.runtime.call("shareProof", { cid });
      return r.ok ? parseProof(r.data) : itemRefusal(r.error);
    };
    return { b, proof };
  };

  it("finds the adapter by its records and reads all of them", async () => {
    const { b, proof } = await demo();
    const found = await b.runtime.call<{ listings: { cid: string; proofs: number }[] }>("shareSearch", { with_proof: true });
    assert.ok(found.ok);
    assert.deepEqual(found.data.listings.map((l) => [l.cid, l.proofs]), [[DEMO_LORA_CID, DEMO_PROOFS]]);
    const r = await proof(DEMO_LORA_CID);
    assert.ok(r && typeof r !== "string");
    assert.deepEqual([r.read, r.listed, r.scores.length, r.trainings.length, r.trainings[0].checks.length, r.notCounted.length, r.unreadable], [true, DEMO_PROOFS, 1, 1, 1, 1, 0]);
  });

  it("has nothing to read before the item is here, for an item without records, or for an unknown one", async () => {
    const { b, proof } = await demo();
    assert.equal((await b.runtime.call("shareRemove", { cid: DEMO_LORA_CID })).ok, true);
    assert.deepEqual(await proof(DEMO_LORA_CID), { listed: DEMO_PROOFS, read: false, scores: [], trainings: [], services: [], notCounted: [], unreadable: 0 });
    assert.deepEqual(await proof(DEMO_SHARE_CID), { listed: 0, read: true, scores: [], trainings: [], services: [], notCounted: [], unreadable: 0 });
    assert.match(String(await proof("bafkreix")), /not in the list of this computer/);
  });
});
