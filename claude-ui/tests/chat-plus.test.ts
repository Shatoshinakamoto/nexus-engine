/**
 * File: claude-ui/tests/chat-plus.test.ts
 * Purpose: UI tests for the chat upgrades (plan NTI-35) and blind compare (plan NTI-66): branch, edit-and-continue,
 *          per-message stats, presets (save / import / export / hostile files), split view sends to both, and the
 *          NTI-66 gate: the vote is stored, names are revealed only after it, and a model judge gets the same
 *          blinding (no model names, re-shuffled order, never the person's vote).
 * Inputs: a fake bridge (no shell) that records each chat.start; chat events as the shell sends them; an in-memory
 *         key-value store in place of localStorage.
 * Security: checks the controls of lib/chatPlus.ts: preset schema + size caps (CWE-20, CWE-400, CWE-1321), local
 *           model names only (CWE-200), CSPRNG side order (CWE-330), prompt stored only as SHA-256 (privacy).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { handleChatEvent, newConversation, sendMessage } from "../src/lib/chat.ts";
import {
  BLIND_TITLE,
  SPLIT_TITLE,
  askBlindJudge,
  blindAnswer,
  blindJudgeMessages,
  blindRoundDone,
  branchConversation,
  checkPreset,
  editAndContinue,
  endBlindRound,
  exportPresets,
  goBackTo,
  importPresets,
  laterTurns,
  listableConversations,
  loadPresets,
  loadVotes,
  maskModelNames,
  openSplit,
  parseJudgeVerdict,
  promptHash,
  putBack,
  randomBelow,
  randomPair,
  recordVote,
  revealNames,
  savePreset,
  scoreVotes,
  sendSplit,
  startBlindRound,
  tokensPerSecond,
  turnStatsText,
  writers,
  type BlindRound,
  type KeyValueStore,
} from "../src/lib/chatPlus.ts";
import { getState, setState } from "../src/lib/store.ts";
import type { Bridge } from "../src/bridge/types.ts";

function fakeBridge() {
  const starts: { model: string; messages: { role: string; content: string }[]; options?: { temperature?: number } }[] = [];
  const cancels: string[] = [];
  let n = 0;
  const bridge = {
    chat: {
      start: async (r: { model: string; messages: { role: string; content: string }[] }) => {
        starts.push(r);
        n += 1;
        return { ok: true, streamId: `stream_cpl${String(n).padStart(13, "0")}` };
      },
      cancel: async (id: string) => {
        cancels.push(id);
      },
    },
    vault: { write: async () => ({ ok: true }) },
  } as unknown as Bridge;
  return { bridge, starts, cancels };
}

function memStore(): KeyValueStore & { data: Map<string, string> } {
  const data = new Map<string, string>();
  return { data, getItem: (k) => data.get(k) ?? null, setItem: (k, v) => void data.set(k, v) };
}

const finish = (bridge: Bridge, sid: string, text: string, stats = { promptTokens: 10, completionTokens: 30, totalMs: 1500 }) => {
  handleChatEvent(bridge, { streamId: sid, type: "delta", content: text } as never);
  handleChatEvent(bridge, { streamId: sid, type: "done", stats } as never);
};
const conv = (id: string) => getState().conversations.find((c) => c.id === id);
const turnsOf = (id: string) => conv(id)?.turns.map((t) => `${t.role}:${t.content}`);
/** A deterministic "random" source: returns the given values in turn. */
const seq = (...vals: number[]) => {
  let i = 0;
  return (b: Uint32Array) => {
    b[0] = vals[i++ % vals.length];
    return b;
  };
};

test("branch copies the chat up to the message into a new open chat", async () => {
  const { bridge } = fakeBridge();
  const id = newConversation("model-a");
  finish(bridge, (await sendMessage(bridge, id, "one"))!, "A1");
  finish(bridge, (await sendMessage(bridge, id, "two"))!, "A2");
  const firstAnswer = conv(id)!.turns[1];
  const b = branchConversation(bridge, id, firstAnswer.id)!;
  assert.ok(b && b !== id);
  assert.deepEqual(turnsOf(b), ["user:one", "assistant:A1"]);
  assert.equal(getState().activeConversation, b);
  assert.notEqual(conv(b)!.turns[0].id, conv(id)!.turns[0].id, "fresh turn ids");
  assert.deepEqual(turnsOf(id), ["user:one", "assistant:A1", "user:two", "assistant:A2"], "original untouched");
  assert.equal(branchConversation(bridge, id, "turn_missing"), null);
});

test("edit a message and continue: later turns dropped and the edit is resent; an answer is edited in place", async () => {
  const { bridge, starts } = fakeBridge();
  const id = newConversation("model-a");
  finish(bridge, (await sendMessage(bridge, id, "one"))!, "A1");
  finish(bridge, (await sendMessage(bridge, id, "two"))!, "A2");
  const userTwo = conv(id)!.turns[2];
  const r = await editAndContinue(bridge, id, userTwo.id, "two, edited");
  assert.ok(r.ok);
  assert.deepEqual(starts.at(-1)!.messages.map((m) => `${m.role}:${m.content}`), ["user:one", "assistant:A1", "user:two, edited"]);
  finish(bridge, `stream_cpl${String(starts.length).padStart(13, "0")}`, "A2b");
  assert.deepEqual(turnsOf(id), ["user:one", "assistant:A1", "user:two, edited", "assistant:A2b"]);
  const ans = conv(id)!.turns[1];
  assert.ok((await editAndContinue(bridge, id, ans.id, "A1 fixed")).ok);
  assert.equal(conv(id)!.turns[1].content, "A1 fixed");
  assert.equal(conv(id)!.turns[1].stats, null, "stats cleared on a changed answer");
  assert.equal((await editAndContinue(bridge, id, ans.id, "   ")).ok, false, "empty edit refused");
});

test("edit stops a reply that is still streaming first", async () => {
  const { bridge, cancels } = fakeBridge();
  const id = newConversation("model-a");
  await sendMessage(bridge, id, "q");
  const userTurn = conv(id)!.turns[0];
  await editAndContinue(bridge, id, userTurn.id, "q2");
  assert.equal(cancels.length, 1);
});

test("per-message stats: tokens per second and the stats line", () => {
  assert.equal(tokensPerSecond({ promptTokens: 5, completionTokens: 30, totalMs: 1500 }), 20);
  assert.equal(tokensPerSecond({ promptTokens: 5, completionTokens: 0, totalMs: 1500 }), null);
  assert.equal(tokensPerSecond(null), null);
  assert.equal(turnStatsText({ promptTokens: 512, completionTokens: 128, totalMs: 3000 }), "42.7 tok/s · 128 tokens · 3.0 s · 512 prompt tokens");
  assert.equal(turnStatsText({ promptTokens: null, completionTokens: 2000, totalMs: 10_000 }), "200 tok/s · 2000 tokens · 10.0 s");
  assert.equal(turnStatsText(undefined), "");
});

test("presets: save, replace by name, export and import round trip", () => {
  const s = memStore();
  assert.ok(savePreset({ name: "Coder", systemPrompt: "Be terse.", temperature: 0.2, topP: 0.9 }, s).ok);
  assert.ok(savePreset({ name: "coder", systemPrompt: "Be very terse.", temperature: 0.1, topP: 0.8 }, s).ok);
  assert.deepEqual(loadPresets(s).map((p) => [p.name, p.temperature]), [["coder", 0.1]]);
  const file = exportPresets(s);
  const t = memStore();
  const r = importPresets(file, t);
  assert.ok(r.ok && r.added === 1);
  assert.deepEqual(loadPresets(t), loadPresets(s));
});

test("presets: hostile or broken input is refused field by field", () => {
  for (const bad of [
    null,
    [],
    { name: "", systemPrompt: "", temperature: 0.5, topP: 0.5 },
    { name: "x".repeat(61), systemPrompt: "", temperature: 0.5, topP: 0.5 },
    { name: "hot", systemPrompt: "", temperature: 3, topP: 0.5 },
    { name: "nan", systemPrompt: "", temperature: "abc", topP: 0.5 },
    { name: "p", systemPrompt: "", temperature: 0.5, topP: 1.5 },
    { name: "long", systemPrompt: "y".repeat(8001), temperature: 0.5, topP: 0.5 },
  ]) {
    assert.equal(checkPreset(bad).ok, false, JSON.stringify(bad)?.slice(0, 40));
  }
  // Prototype keys are never copied (CWE-1321); bidi/control characters are stripped from names.
  const c = checkPreset(JSON.parse('{"name":"ok\\u202e\\u0007","systemPrompt":"","temperature":0,"topP":1,"__proto__":{"polluted":true}}'));
  assert.ok(c.ok);
  assert.equal((c as { preset: { name: string } }).preset.name, "ok");
  assert.equal(Object.keys((c as { preset: object }).preset).sort().join(","), "name,systemPrompt,temperature,topP");
  assert.equal(({} as { polluted?: boolean }).polluted, undefined);
  const s = memStore();
  assert.equal(importPresets("not json", s).ok, false);
  assert.equal(importPresets(JSON.stringify({ presets: "nope" }), s).ok, false);
  assert.equal(importPresets(" ".repeat(64 * 1024 + 1), s).ok, false, "size cap");
  const mixed = importPresets(JSON.stringify([{ name: "good", systemPrompt: "", temperature: 1, topP: 1 }, { name: "bad", temperature: 9, topP: 1 }]), s);
  assert.ok(mixed.ok && mixed.added === 1 && mixed.skipped.length === 1);
  // A broken stored value never throws.
  s.setItem("nexus.chatPresets.v1", "{broken");
  assert.deepEqual(loadPresets(s), []);
});

test("split view: second pane copies the history, sends to both, refuses remote models, and is hidden from the list", async () => {
  const { bridge, starts } = fakeBridge();
  const id = newConversation("model-a");
  finish(bridge, (await sendMessage(bridge, id, "hello"))!, "hi");
  assert.equal(openSplit(bridge, id, "conn:abc/gpt").ok, false);
  assert.equal(openSplit(bridge, id, "bad name").ok, false);
  const r = openSplit(bridge, id, "model-b");
  assert.ok(r.ok);
  const right = (r as { rightId: string }).rightId;
  assert.equal(getState().activeConversation, id, "the open chat stays open");
  assert.deepEqual(turnsOf(right), ["user:hello", "assistant:hi"]);
  const before = starts.length;
  await sendSplit(bridge, id, right, "next");
  assert.equal(starts.length, before + 2);
  assert.deepEqual(new Set(starts.slice(-2).map((s) => s.model)), new Set(["model-a", "model-b"]));
  assert.equal(conv(right)!.title, SPLIT_TITLE);
  assert.ok(!listableConversations(getState().conversations).some((c) => c.id === right));
});

test("CSPRNG helpers: no modulo bias path, random pair is two different local models", () => {
  assert.equal(randomBelow(2, seq(0xffffffff, 7)), 1, "value above the limit is redrawn");
  assert.equal(randomBelow(0), 0);
  const pair = randomPair(["a", "b", "conn:x/y", "a"], seq(1, 0));
  assert.ok(pair && pair[0] !== pair[1] && !pair.some((m) => m.startsWith("conn:")));
  assert.equal(randomPair(["only", "conn:x/y"]), null);
});

test("NTI-66 gate: blind round hides names, stores the vote, then reveals; prompt stored only as SHA-256", async () => {
  const { bridge, starts } = fakeBridge();
  const store = memStore();
  // seq(1) flips the order: the first model listed becomes B.
  const r = await startBlindRound(bridge, "What is 2+2?", ["qwen2.5:7b", "llama3.2:3b"], {}, seq(1));
  assert.ok(r.ok);
  const round = (r as { round: BlindRound }).round;
  assert.equal(round.modelA, "llama3.2:3b");
  assert.equal(round.modelB, "qwen2.5:7b");
  // Hidden from the chat list (its entry would name the model).
  for (const id of [round.convA, round.convB]) {
    assert.equal(conv(id)!.title, BLIND_TITLE);
    assert.ok(!listableConversations(getState().conversations).some((c) => c.id === id));
  }
  assert.notEqual(getState().activeConversation, round.convA);
  // Both get the prompt with no history.
  assert.deepEqual(starts.slice(-2).map((s) => s.messages.length), [1, 1]);
  // Before the vote only "Model A"/"Model B" are shown.
  assert.deepEqual(revealNames(round, false), { a: "Model A", b: "Model B" });
  assert.equal(blindRoundDone(round), false);
  finish(bridge, `stream_cpl${String(starts.length - 1).padStart(13, "0")}`, "As Llama, I say 4.");
  finish(bridge, `stream_cpl${String(starts.length).padStart(13, "0")}`, "4 (Qwen2.5 here)");
  assert.equal(blindRoundDone(round), true);
  // Names inside the answers are masked before the vote.
  assert.equal(maskModelNames(blindAnswer(round.convA)!.content, [round.modelA, round.modelB]), "As [model], I say 4.");
  assert.equal(maskModelNames(blindAnswer(round.convB)!.content, [round.modelA, round.modelB]), "4 ([model] here)");
  // The vote is stored, with the prompt hashed, and only then are names revealed.
  const v = await recordVote(round, "b", "person", store);
  assert.equal(v.promptSha256, await promptHash("What is 2+2?"));
  assert.match(v.promptSha256, /^[0-9a-f]{64}$/);
  assert.ok(!store.data.get("nexus.blindVotes.v1")!.includes("2+2"), "prompt text never stored");
  assert.deepEqual(loadVotes(store).map((x) => [x.modelA, x.modelB, x.winner, x.by]), [["llama3.2:3b", "qwen2.5:7b", "b", "person"]]);
  assert.deepEqual(revealNames(round, true), { a: "llama3.2:3b", b: "qwen2.5:7b" });
  endBlindRound(bridge, round);
  assert.equal(conv(round.convA), undefined, "hidden conversations removed");
  assert.equal(conv(round.convB), undefined);
});

test("blind round refuses bad pairs and empty prompts", async () => {
  const { bridge } = fakeBridge();
  assert.equal((await startBlindRound(bridge, "  ", ["a", "b"])).ok, false);
  assert.equal((await startBlindRound(bridge, "q", ["a", "a"])).ok, false);
  assert.equal((await startBlindRound(bridge, "q", ["a", "conn:x/gpt"])).ok, false);
});

test("scores: Elo from the person's votes, judges kept separate, bad stored votes skipped", async () => {
  const store = memStore();
  const round = { id: "b1", prompt: "p", modelA: "m1", modelB: "m2", convA: "x", convB: "y", startedAt: 0 };
  await recordVote(round, "a", "person", store);
  await recordVote(round, "a", "person", store);
  await recordVote(round, "tie", "person", store);
  await recordVote(round, "both-bad", "person", store);
  await recordVote(round, "b", "judge:m3", store);
  const s = scoreVotes(loadVotes(store));
  assert.equal(s[0].model, "m1");
  assert.equal(s[0].wins, 2);
  assert.equal(s[0].ties, 1);
  assert.equal(s[0].bothBad, 1);
  assert.ok(s[0].rating > 1000 && s[1].rating < 1000);
  assert.equal(s[0].rating + s[1].rating, 2000, "zero-sum");
  const j = scoreVotes(loadVotes(store), "judges");
  assert.equal(j.find((x) => x.model === "m2")!.wins, 1);
  store.setItem("nexus.blindVotes.v1", JSON.stringify([{ ts: 1, promptSha256: "zz", modelA: "a", modelB: "b", winner: "a", by: "person" }, { ts: 1, promptSha256: "a".repeat(64), modelA: "a", modelB: "b", winner: "x", by: "person" }]));
  assert.deepEqual(loadVotes(store), []);
});

test("sycophancy rule: the judge sees no model names, a fresh shuffle and never the person's vote", async () => {
  const round: BlindRound = { id: "b", prompt: "Explain DNS", modelA: "qwen2.5:7b", modelB: "llama3.2:3b", convA: "c1", convB: "c2", startedAt: 0 };
  const j = blindJudgeMessages(round, "I am Qwen. DNS maps names.", "Llama3.2 says: DNS resolves hosts.", seq(1));
  const all = j.messages.map((m) => m.content).join("\n");
  for (const leak of ["qwen", "llama", "7b", "3b"]) assert.ok(!all.toLowerCase().includes(leak), `judge text leaks ${leak}`);
  assert.ok(!/\bA is better|B is better|vote/i.test(all), "no vote in the judge prompt");
  assert.deepEqual(j.order, ["b", "a"], "flipped order: Answer 1 is round side B");
  assert.ok(j.messages[1].content.indexOf("resolves hosts") < j.messages[1].content.indexOf("maps names"));
  assert.equal(parseJudgeVerdict("Thinking... VERDICT: 1", j.order), "b");
  assert.equal(parseJudgeVerdict("verdict: 2", j.order), "a");
  assert.equal(parseJudgeVerdict("VERDICT: TIE", j.order), "tie");
  assert.equal(parseJudgeVerdict("VERDICT: BOTH BAD", j.order), "both-bad");
  assert.equal(parseJudgeVerdict("I like the first one", j.order), null);
});

test("askBlindJudge runs a third model at temperature 0 on the masked prompt and refuses a model judging itself", async () => {
  const { bridge, starts } = fakeBridge();
  const r = await startBlindRound(bridge, "Name a prime", ["qwen2.5:7b", "llama3.2:3b"], {}, seq(0));
  const round = (r as { round: BlindRound }).round;
  assert.equal((await askBlindJudge(bridge, round, "phi4")).ok, false, "answers not finished yet");
  finish(bridge, `stream_cpl${String(starts.length - 1).padStart(13, "0")}`, "Qwen says 7");
  finish(bridge, `stream_cpl${String(starts.length).padStart(13, "0")}`, "Llama: 11");
  assert.equal((await askBlindJudge(bridge, round, "qwen2.5:7b")).ok, false, "self-judging refused");
  const jr = await askBlindJudge(bridge, round, "phi4", seq(0));
  assert.ok(jr.ok);
  const call = starts.at(-1)!;
  assert.equal(call.model, "phi4");
  assert.equal(call.options?.temperature, 0);
  assert.equal(call.messages[0].role, "system");
  assert.ok(!/qwen|llama/i.test(call.messages.map((m) => m.content).join("\n")));
  finish(bridge, `stream_cpl${String(starts.length).padStart(13, "0")}`, "VERDICT: 2");
  const reply = blindAnswer((jr as { convId: string }).convId)!.content;
  assert.equal(parseJudgeVerdict(reply, (jr as { order: ["a" | "b", "a" | "b"] }).order), "b");
  endBlindRound(bridge, round);
});

test("UIX-22: going back shows what goes, and it can be put back", async () => {
  const { bridge } = fakeBridge();
  const id = newConversation("m1");
  const turn = (n: number, role: "user" | "assistant") => ({ id: `t${n}`, role, content: `text ${n}`, ts: n, ...(role === "assistant" ? { model: "m1" } : {}) });
  const turns = [turn(1, "user"), turn(2, "assistant"), turn(3, "user"), turn(4, "assistant")];
  setState((s) => ({ conversations: s.conversations.map((c) => (c.id === id ? { ...c, turns } : c)) }));
  const chat = () => getState().conversations.find((c) => c.id === id)!;
  assert.deepEqual(laterTurns(id, "t2").map((t) => t.id), ["t3", "t4"]);
  assert.equal(goBackTo(bridge, id, "t4"), null, "nothing comes after the last message");
  assert.equal(goBackTo(bridge, id, "nope"), null);
  const first = goBackTo(bridge, id, "t2")!;
  assert.equal(first.done, "2 messages removed.");
  assert.deepEqual(chat().turns.map((t) => t.id), ["t1", "t2"]);
  assert.equal(putBack(bridge, first), "here");
  assert.deepEqual(chat().turns, turns);
  // The chat went on since: the earlier messages open beside it and nothing new is lost.
  const second = goBackTo(bridge, id, "t2")!;
  setState((s) => ({ conversations: s.conversations.map((c) => (c.id === id ? { ...c, turns: [...c.turns, turn(9, "user")] } : c)) }));
  assert.equal(putBack(bridge, second), "new");
  assert.deepEqual(chat().turns.map((t) => t.id), ["t1", "t2", "t9"]);
  const copy = getState().conversations.find((c) => c.id === getState().activeConversation)!;
  assert.match(copy.title, /^Earlier version of /);
  assert.deepEqual(copy.turns.map((t) => t.content), turns.map((t) => t.content));
});

test("UIX-22: an answer the person changed says so", async () => {
  const { bridge } = fakeBridge();
  const id = newConversation("m1");
  setState((s) => ({ conversations: s.conversations.map((c) => (c.id === id ? { ...c, turns: [{ id: "a", role: "user", content: "hi", ts: 1 }, { id: "b", role: "assistant", content: "hello", ts: 2, model: "m1", servedModel: "m2" }] } : c)) }));
  const r = await editAndContinue(bridge, id, "b", "hello there");
  assert.ok(r.ok && r.earlier);
  const chat = () => getState().conversations.find((c) => c.id === id)!;
  assert.deepEqual(writers(chat().turns), [{ who: "You", messages: 1, chars: 2 }, { who: "m2, then changed by you", messages: 1, chars: 11 }]);
  assert.equal(putBack(bridge, r.earlier), "here");
  assert.deepEqual(writers(chat().turns).map((w) => w.who), ["You", "m2"]);
});
