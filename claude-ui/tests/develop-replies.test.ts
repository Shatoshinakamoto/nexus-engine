/**
 * File: claude-ui/tests/develop-replies.test.ts
 * Purpose: What happens when an answer of a Develop chat ends (src/views/developReplies.ts): its board changes, tool
 *          calls and a running Compact must not depend on the chat being open. An answer that ended while another page
 *          was open used to lose all of them.
 * Inputs:  a fake bridge with a two-project board, and chat events as the shell sends them.
 * Security: changes apply once (CWE-362), as the model actor, and only to the chat's own project (CWE-863); a step that
 *           needs the person waits; without a readable board nothing is applied (fail closed).
 * Dependencies: node:test, node:assert.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { DevBoard } from "../src/bridge/develop-types";
import type { Bridge } from "../src/bridge/types";
import { handleChatEvent, injectMessage, sendMessage } from "../src/lib/chat";
import { MAX_TOOL_ROUNDS, parseToolBlocks, targetsOtherProject } from "../src/lib/develop";
import { getState, setState } from "../src/lib/store";
import { ensureConversation } from "../src/views/developConversation";
import {
  applyAccepted,
  noticesOf,
  onBoardChanged,
  openChat,
  resetNotices,
  setChatMode,
  takeProposals,
  takeToolRound,
  takeTools,
  trackReply,
  waitsForPerson,
  type ReplyContext,
} from "../src/views/developReplies";

const PA = "pj_00000000000000a1";
const PB = "pj_00000000000000b2";
const CONNECTORS = [{ id: "tracker", name: "Tracker", tools: [{ name: "list", description: "", readOnly: true }] }];

let seq = 0;

/** A board with two projects, one chat in each, and a bridge that records what is asked of it. */
function setup() {
  seq += 1;
  const n = String(seq).padStart(4, "0");
  const chat = (project: string, letter: string) => ({ id: `th_${letter.repeat(12)}${n}`, projectId: project, parentId: null, title: `Chat ${letter}`, kind: "chat", status: "active", conversationId: ensureConversation("m"), model: "m", contextTokens: 0, contextLimit: 0, shrunkAt: null, summary: "", starred: false, createdAt: 1, updatedAt: 1 });
  const a = chat(PA, "a");
  const b = chat(PB, "b");
  const project = (id: string, name: string) => ({ id, name, instructions: "", knowledge: [], bypassUntil: 0 });
  const board = {
    projects: [project(PA, "A"), project(PB, "B")],
    threads: [a, b],
    items: [{ id: "it_00000000000000b9", projectId: PB, title: "Of project B" }],
    notes: [],
    checks: [],
    credits: [],
  } as unknown as DevBoard;
  const acts: { action: string; payload: Record<string, unknown>; as?: string }[] = [];
  const calls: string[] = [];
  let streams = 0;
  const shell = { boardOk: true };
  const bridge = {
    chat: {
      start: async () => ({ ok: true, streamId: `stream_${n}_${(streams += 1)}` }),
      inject: async () => ({ ok: true, mode: "native" }),
    },
    vault: { write: async () => ({ ok: true }) },
    mcp: { call: async (id: string, tool: string) => (calls.push(`${id}.${tool}`), { ok: true, text: "", isError: false }) },
    develop: {
      get: async () => (shell.boardOk ? { ok: true, board } : { ok: false, error: "The board file is locked." }),
      act: async (action: string, payload: Record<string, unknown>, as?: string) => {
        acts.push({ action, payload, as });
        if (action === "threadUpdate") Object.assign(board.threads.find((t) => t.id === payload.id) ?? {}, payload);
        return { ok: true, value: {} };
      },
    },
  } as unknown as Bridge;
  const ctx = (t: typeof a, more: Partial<ReplyContext> = {}): ReplyContext => ({ threadId: t.id, projectId: t.projectId, convId: t.conversationId, kind: "reply", model: "m", workspaceId: "ws_1", connectors: [], sizes: { rulesChars: 0, boardChars: 0, summaryChars: 0 }, ...more });
  /** Asks a chat and follows the answer, as the open chat does. */
  const ask = async (t: typeof a, more: Partial<ReplyContext> = {}) => {
    const p = sendMessage(bridge, t.conversationId, "go");
    trackReply(bridge, ctx(t, more));
    return (await p)!;
  };
  const say = (stream: string, content: string) => handleChatEvent(bridge, { streamId: stream, type: "delta", content } as never);
  const end = (stream: string) => handleChatEvent(bridge, { streamId: stream, type: "done", stats: { promptTokens: 9, completionTokens: 9, totalMs: 9 } } as never);
  /** Changes made to the board as the model (the context meter is the window's own bookkeeping). */
  const changes = () => acts.filter((x) => x.as === "model").map((x) => `${x.action}:${String(x.payload.title ?? x.payload.id ?? "")}`);
  return { a, b, board, bridge, acts, calls, shell, ask, say, end, changes };
}

const settle = () => new Promise((r) => setTimeout(r, 5));
const block = (...actions: { action: string; payload: Record<string, unknown> }[]) => "Done.\n```nexus-develop\n" + JSON.stringify(actions) + "\n```";
const add = (projectId: string, title: string) => ({ action: "itemAdd", payload: { projectId, title } });
const TOOL = 'I need a list.\n```nexus-tool\n{"connector":"tracker","tool":"list","arguments":{}}\n```';
const toastOf = (title: string) => getState().toasts.filter((t) => t.title === title).at(-1)?.description ?? "";

describe("an answer that ends while its chat is not open", () => {
  it("still changes the board, once, as the model, and the person is told", async () => {
    const s = setup();
    let refreshed = 0;
    const off = onBoardChanged(() => (refreshed += 1));
    const stream = await s.ask(s.a);
    s.say(stream, block(add(PA, "Todo 1"), add(PA, "Todo 2")));
    s.end(stream);
    await settle();
    // Later changes in the app must not apply the same answer again.
    setState({});
    s.end(stream);
    await settle();
    off();
    assert.deepEqual(s.changes(), ["itemAdd:Todo 1", "itemAdd:Todo 2"]);
    assert.equal(refreshed, 1);
    assert.deepEqual(noticesOf(s.a.id).applied, { applied: ["itemAdd", "itemAdd"], skipped: [] });
    assert.match(toastOf("Chat a"), /2 applied, 0 skipped/);
    assert.ok(s.a.contextTokens > 0, "the context meter goes on too");
    // Opening the chat shows it, leaving the chat drops it.
    openChat(s.a.id, () => {})();
    assert.equal(noticesOf(s.a.id).applied, null);
  });

  it("keeps board changes in Plan mode until the person applies them, and applies each once", async () => {
    const s = setup();
    setChatMode(s.a.id, "plan");
    const stream = await s.ask(s.a);
    s.say(stream, block(add(PA, "One"), add(PA, "Two"), add(PA, "Three")));
    s.end(stream);
    await settle();
    assert.deepEqual(s.changes(), []);
    assert.ok(waitsForPerson(noticesOf(s.a.id)));
    assert.match(toastOf("Chat a"), /3 board changes wait for you/);
    const to = { threadId: s.a.id, projectId: PA };
    await applyAccepted(s.bridge, to, takeProposals(s.a.id, 1));
    assert.deepEqual(s.changes(), ["itemAdd:Two"]);
    // Two quick clicks on "Apply all": the second one finds nothing.
    await Promise.all([applyAccepted(s.bridge, to, takeProposals(s.a.id)), applyAccepted(s.bridge, to, takeProposals(s.a.id))]);
    assert.deepEqual(s.changes(), ["itemAdd:Two", "itemAdd:One", "itemAdd:Three"]);
    assert.equal(waitsForPerson(noticesOf(s.a.id)), false);
  });

  it("does not run its tool calls; they wait until the chat is opened", async () => {
    const s = setup();
    const stream = await s.ask(s.a, { connectors: CONNECTORS });
    s.say(stream, TOOL);
    s.end(stream);
    await settle();
    assert.deepEqual(s.calls, []);
    assert.deepEqual(noticesOf(s.a.id).tools?.wanted, ["Tracker: list"]);
    assert.match(toastOf("Chat a"), /1 tool call waits for your yes/);
    const reply = takeTools(s.a.id);
    assert.equal(parseToolBlocks(reply!, CONNECTORS).calls.length, 1);
    assert.equal(takeTools(s.a.id), null, "taken once");
  });

  it("finishes a running Compact: the summary is kept and the chat goes on in a fresh conversation", async () => {
    const s = setup();
    const old = s.a.conversationId;
    const stream = await s.ask(s.a, { kind: "compact" });
    assert.equal(noticesOf(s.a.id).compacting, true);
    // SECURITY: a summary is never read for actions.
    s.say(stream, `Summary of the chat. ${block(add(PA, "never"))}`);
    s.end(stream);
    await settle();
    assert.match(s.a.summary, /^Summary of the chat/);
    assert.notEqual(s.a.conversationId, old);
    assert.ok(getState().conversations.some((c) => c.id === s.a.conversationId));
    assert.deepEqual(s.changes(), []);
    assert.equal(noticesOf(s.a.id).compacting, false);
  });

  it("says when a Compact failed, and keeps the conversation", async () => {
    const s = setup();
    const old = s.a.conversationId;
    const stream = await s.ask(s.a, { kind: "compact" });
    handleChatEvent(s.bridge, { streamId: stream, type: "error", error: "The model stopped." } as never);
    await settle();
    assert.equal(s.a.conversationId, old);
    assert.equal(toastOf("Compact did not finish"), "The model stopped.");
    assert.equal(noticesOf(s.a.id).compacting, false);
  });

  it("changes nothing in Ask mode, also when the mode was changed while the answer was written", async () => {
    const s = setup();
    const stream = await s.ask(s.a);
    s.say(stream, block(add(PA, "x")));
    setChatMode(s.a.id, "ask");
    s.end(stream);
    await settle();
    assert.deepEqual(s.changes(), []);
  });

  it("applies nothing and says so when the chat was cleared or deleted meanwhile", async () => {
    for (const how of ["cleared", "deleted"] as const) {
      const s = setup();
      const stream = await s.ask(s.a);
      s.say(stream, block(add(PA, "x")));
      if (how === "cleared") s.a.conversationId = ensureConversation("m");
      else s.board.threads = s.board.threads.filter((t) => t.id !== s.a.id);
      s.end(stream);
      await settle();
      assert.deepEqual(s.acts, [], how);
      assert.match(toastOf("Board changes not applied"), /1 board change in it did not happen/);
    }
  });

  it("keeps the changes for the person when the board cannot be read", async () => {
    const s = setup();
    const stream = await s.ask(s.a);
    s.say(stream, block(add(PA, "x")));
    s.shell.boardOk = false;
    s.end(stream);
    await settle();
    assert.deepEqual(s.acts, []);
    assert.match(noticesOf(s.a.id).proposals?.note ?? "", /could not be read/);
    // Still unreadable: Apply puts them back instead of losing them.
    await applyAccepted(s.bridge, { threadId: s.a.id, projectId: PA }, takeProposals(s.a.id));
    assert.equal(noticesOf(s.a.id).proposals?.actions.length, 1);
    s.shell.boardOk = true;
    await applyAccepted(s.bridge, { threadId: s.a.id, projectId: PA }, takeProposals(s.a.id));
    assert.deepEqual(s.changes(), ["itemAdd:x"]);
  });
});

describe("an answer that ends while its chat is open", () => {
  it("changes the board once and gives its tool calls to the open chat, which asks for each", async () => {
    const s = setup();
    const asked: string[] = [];
    const leave = openChat(s.a.id, (reply) => asked.push(reply));
    const stream = await s.ask(s.a, { connectors: CONNECTORS });
    s.say(stream, `${block(add(PA, "Todo"))}\n${TOOL}`);
    s.end(stream);
    await settle();
    assert.deepEqual(s.changes(), ["itemAdd:Todo"]);
    assert.equal(asked.length, 1);
    assert.equal(noticesOf(s.a.id).tools, null);
    assert.equal(toastOf("Chat a").includes("1 applied, 0 skipped"), false, "the open chat shows it itself");
    leave();
  });

  it("waits for the whole answer when a message was added to it, and leaves out what came before the message", async () => {
    const s = setup();
    const stream = await s.ask(s.a);
    s.say(stream, block(add(PA, "Before")));
    assert.equal(await injectMessage(s.bridge, s.a.conversationId, "No, the other one", "now"), null);
    await settle();
    assert.deepEqual(s.changes(), [], "the answer still runs");
    s.say(stream, block(add(PA, "After")));
    s.end(stream);
    await settle();
    assert.deepEqual(s.changes(), ["itemAdd:After"]);
    assert.deepEqual(noticesOf(s.a.id).applied?.skipped, ["1 board change from before your added message"]);
  });

  it("offers checks to approve only while the project's Bypass window is open", async () => {
    for (const open of [false, true]) {
      const s = setup();
      setChatMode(s.a.id, "bypass");
      s.board.projects[0].bypassUntil = Date.now() + (open ? 60_000 : -1);
      const stream = await s.ask(s.a);
      s.say(stream, block({ action: "checkRun", payload: { id: "ck_00000000000000c1" } }));
      s.end(stream);
      await settle();
      assert.deepEqual(s.changes(), open ? ["checkRun:ck_00000000000000c1"] : []);
      if (open) assert.equal(s.acts[0].payload.workspaceId, "ws_1");
    }
  });
});

describe("two chats and two projects", () => {
  it("keeps two answers that run at once apart", async () => {
    const s = setup();
    const one = await s.ask(s.a);
    const two = await s.ask(s.b);
    s.say(one, block(add(PA, "for A")));
    s.say(two, block(add(PB, "for B")));
    s.end(two);
    await settle();
    assert.deepEqual(s.changes(), ["itemAdd:for B"]);
    assert.equal(noticesOf(s.a.id).applied, null);
    s.end(one);
    await settle();
    assert.deepEqual(s.changes(), ["itemAdd:for B", "itemAdd:for A"]);
    assert.equal(noticesOf(s.b.id).applied?.applied.length, 1);
  });

  it("changes the chat's own project when another project was opened meanwhile, and never another one", async () => {
    const s = setup();
    const stream = await s.ask(s.a);
    // The person goes to project B and opens its chat; the answer in project A ends then.
    const leave = openChat(s.b.id, () => assert.fail("the answer belongs to another chat"));
    s.say(stream, block(add(PA, "mine"), add(PB, "theirs"), { action: "itemUpdate", payload: { id: "it_00000000000000b9", title: "changed" } }));
    s.end(stream);
    await settle();
    leave();
    assert.deepEqual(s.changes(), ["itemAdd:mine"]);
    assert.equal(noticesOf(s.a.id).applied?.skipped.filter((x) => /another project/.test(x)).length, 2);
    assert.equal(noticesOf(s.b.id).applied, null);
  });

  it("knows a change that is aimed at another project", () => {
    const { board } = setup();
    const aims = (action: string, payload: Record<string, unknown>) => targetsOtherProject(board, PA, { action, payload } as never);
    assert.equal(aims("projectUpdate", { id: PB }), true);
    assert.equal(aims("projectUpdate", { id: PA }), false);
    assert.equal(aims("projectCreate", { name: "New" }), false);
    assert.equal(aims("itemMove", { id: "it_00000000000000b9" }), true);
    assert.equal(aims("itemMove", { id: "it_ffffffffffffffff" }), false, "an unknown id is refused by the shell");
    assert.equal(aims("noteAdd", { projectId: PB, id: "x" }), true);
  });
});

it("counts tool rounds per chat; only the person's next message starts again", () => {
  const { a, b } = setup();
  for (let i = 0; i < MAX_TOOL_ROUNDS; i++) assert.equal(takeToolRound(a.id), true);
  assert.equal(takeToolRound(a.id), false);
  openChat(b.id, () => {})();
  openChat(a.id, () => {})();
  assert.equal(takeToolRound(a.id), false, "opening another chat used to start the count again");
  assert.equal(takeToolRound(b.id), true);
  resetNotices(a.id);
  assert.equal(takeToolRound(a.id), true);
});
