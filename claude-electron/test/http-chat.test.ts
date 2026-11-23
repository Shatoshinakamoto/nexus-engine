/**
 * File: claude-electron/test/http-chat.test.ts
 * Purpose: Unit tests for the shell's loopback HTTP client (./src/main/http.ts) and the streaming chat path
 *          (./src/main/chat.ts), run against real HTTP servers on 127.0.0.1 so sockets, timeouts and partial
 *          NDJSON lines behave as they do in the app.
 * Inputs: hostile request paths and bodies, replies with every error status, oversized and stalled streams,
 *         services that send cookies or secrets in their replies.
 * Security: checks the controls these modules claim: fixed loopback host and safe request lines (CWE-918, CWE-113),
 *           bounded bodies, replies and streams with timeouts (CWE-400, CWE-674), only `x-nexus-*` headers reach
 *           the renderer (CWE-200), service error text is cleaned and redacted (CWE-117, CWE-209, CWE-532), stream
 *           ids are unguessable and checked (CWE-330, CWE-20).
 * Dependencies: node:test, node:assert, node:http; test/support/fakes.ts.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import type { ChatEvent } from "../../claude-ui/src/bridge/types.ts";
import { ChatStreams, validateChatRequest } from "../src/main/chat.ts";
import { BridgeError } from "../src/main/errors.ts";
import { encodeBody, jsonDepth, mapTransportError, probeHealth, replyData, replyError, request } from "../src/main/http.ts";
import { MAX_BODY_DEPTH, MAX_CHAT_MESSAGE_CHARS, MAX_CHAT_MESSAGES, STREAM_ID } from "../src/main/limits.ts";
import { loopbackServer } from "./support/fakes.ts";

const isCode = (code: string) => (e: unknown) => e instanceof BridgeError && e.code === code;

/** A loopback port with nothing listening on it (bound once, then closed). */
async function closedPort(): Promise<number> {
  const s = http.createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  const port = (s.address() as AddressInfo).port;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

/** Waits until `check` is true, polling every 10 ms; fails after `ms`. */
async function waitFor(check: () => boolean, ms = 3000, what = "condition"): Promise<void> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) assert.fail(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 10));
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------------------------------------------------------
// HTTP client
// ---------------------------------------------------------------------------------------------------------------

test("requests go to 127.0.0.1 with a JSON body, the shell's own headers and the reply's headers in order", async (t) => {
  const seen: http.IncomingHttpHeaders[] = [];
  const server = await loopbackServer((req, res) => {
    seen.push(req.headers);
    res.writeHead(201, [["Content-Type", "application/json"], ["X-Nexus-Tokens-Saved", "7"], ["X-Other", "1"]]);
    res.end('{"ok":true}');
  });
  t.after(server.close);
  const reply = await request({ port: server.port, method: "POST", path: "/nexus/config?x=1", body: { a: [1, 2], b: "é" }, headers: { authorization: "Bearer shell-token-value" } });
  assert.equal(reply.status, 201);
  assert.equal(reply.contentType, "application/json");
  assert.deepEqual(reply.headers.slice(0, 3), [["Content-Type", "application/json"], ["X-Nexus-Tokens-Saved", "7"], ["X-Other", "1"]], "raw header names and order are kept");
  assert.deepEqual(replyData(reply), { ok: true });
  assert.equal(server.requests[0].method, "POST");
  assert.equal(server.requests[0].url, "/nexus/config?x=1");
  assert.deepEqual(JSON.parse(server.requests[0].body), { a: [1, 2], b: "é" });
  assert.equal(seen[0]["content-type"], "application/json");
  assert.equal(Number(seen[0]["content-length"]), Buffer.byteLength(server.requests[0].body), "length counts UTF-8 bytes");
  assert.equal(seen[0].authorization, "Bearer shell-token-value", "shell-set headers are sent");
  assert.equal(seen[0].host, `127.0.0.1:${server.port}`, "the host is the fixed loopback address");
  assert.equal(seen[0].cookie, undefined, "no cookies are ever sent");
});

test("request paths that could smuggle a second header or request line are refused before connecting", async (t) => {
  const server = await loopbackServer((_req, res) => res.end("{}"));
  t.after(server.close);
  for (const path of ["relative", "/a b", "/a#frag", "/a\r\nX-Injected: 1", "/a\u0000b", "/a\u007f", `/${"a".repeat(4100)}`, ""]) {
    await assert.rejects(request({ port: server.port, method: "GET", path }), isCode("E_BAD_REQUEST"), JSON.stringify(path.slice(0, 20)));
  }
  for (const port of [0, -1, 65536, 1.5, Number.NaN]) {
    await assert.rejects(request({ port, method: "GET", path: "/health" }), isCode("E_INTERNAL"), String(port));
  }
  assert.equal(server.requests.length, 0, "nothing reached the service");
});

test("request bodies are checked for nesting depth (without recursion) and size before sending", () => {
  let nested: unknown = 1;
  for (let i = 0; i < MAX_BODY_DEPTH; i++) nested = [nested];
  assert.equal(jsonDepth(nested), MAX_BODY_DEPTH);
  assert.doesNotThrow(() => encodeBody(nested));
  assert.throws(() => encodeBody([nested]), isCode("E_TOO_LARGE"));
  // A 200,000-level value would overflow the stack in JSON.stringify; the iterative depth check stops it first.
  let deep: unknown = 0;
  for (let i = 0; i < 200_000; i++) deep = { d: deep };
  const started = Date.now();
  assert.throws(() => encodeBody(deep), isCode("E_TOO_LARGE"));
  assert.ok(Date.now() - started < 1000, "the depth check returns early");
  assert.throws(() => encodeBody({ big: "x".repeat(300 * 1024) }), isCode("E_TOO_LARGE"));
  assert.throws(() => encodeBody({ n: 10n }), isCode("E_BAD_REQUEST"));
  const cyclic: Record<string, unknown> = {};
  cyclic.self = cyclic;
  assert.throws(() => encodeBody(cyclic), (e: unknown) => e instanceof BridgeError);
  assert.equal(encodeBody(undefined), "null");
});

test("replies are cut off at their cap, and silent or slow services time out", async (t) => {
  const server = await loopbackServer((req, res) => {
    if (req.url === "/big") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end("x".repeat(64 * 1024));
    } else if (req.url === "/stall-after-headers") {
      res.writeHead(200, { "content-type": "application/json" });
      res.write("[");
    }
    // "/silent" never answers.
  });
  t.after(server.close);
  await assert.rejects(request({ port: server.port, method: "GET", path: "/big", maxBytes: 1024 }), isCode("E_TOO_LARGE"));
  const t0 = Date.now();
  await assert.rejects(request({ port: server.port, method: "GET", path: "/silent", timeoutMs: 200 }), isCode("E_TIMEOUT"));
  await assert.rejects(request({ port: server.port, method: "GET", path: "/stall-after-headers", timeoutMs: 200 }), (e: unknown) => e instanceof BridgeError && e.code === "E_TIMEOUT" && /did not finish its answer/.test(e.message));
  assert.ok(Date.now() - t0 < 3000, "both timeouts fired promptly");
});

test("transport failures map to codes with plain-English text", async () => {
  const port = await closedPort();
  await assert.rejects(request({ port, method: "GET", path: "/health" }), (e: unknown) => e instanceof BridgeError && e.code === "E_UNAVAILABLE" && e.message.includes(`127.0.0.1:${port}`));
  const errno = (code: string) => Object.assign(new Error(code), { code });
  assert.equal(mapTransportError(errno("ECONNRESET"), 1).code, "E_UNAVAILABLE");
  assert.equal(mapTransportError(errno("EHOSTUNREACH"), 1).code, "E_UNAVAILABLE");
  assert.equal(mapTransportError(errno("ETIMEDOUT"), 1).code, "E_TIMEOUT");
  assert.equal(mapTransportError(Object.assign(new Error("x"), { name: "AbortError" }), 1).message, "The request was cancelled.");
  const other = mapTransportError(new Error("socket hang up at /home/alice/secret"), 1);
  assert.equal(other.code, "E_UPSTREAM");
  assert.ok(!other.message.includes("alice"), "internal error text is not passed on");
  const own = new BridgeError("E_TIMEOUT", "kept");
  assert.equal(mapTransportError(own, 1), own);
});

test("service error replies become short, clean messages with the right code", () => {
  const json = (status: number, body: unknown) => ({ status, headers: [], contentType: "application/json; charset=utf-8", text: JSON.stringify(body) });
  const text = (status: number, body: string) => ({ status, headers: [], contentType: "text/plain", text: body });
  const cases: [ReturnType<typeof json>, string, RegExp][] = [
    [text(422, "Failed to deserialize the JSON body into the target type: profile_id: unknown variant `x`"), "E_BAD_REQUEST", /^Failed to deserialize/],
    [json(400, { error: { message: "Path escapes the workspace", type: "security_error" } }), "E_UPSTREAM", /^Path escapes the workspace$/],
    [json(404, { error: "no route" }), "E_UNAVAILABLE", /no route \(this version of the service may not have that feature\)/],
    [json(413, { message: "too big" }), "E_TOO_LARGE", /^too big$/],
    [json(408, { detail: "slow" }), "E_TIMEOUT", /^slow$/],
    [json(504, {}), "E_TIMEOUT", /status 504/],
    [json(500, { error: 42 }), "E_UPSTREAM", /^The service answered with status 500\.$/],
    [{ status: 502, headers: [], contentType: "application/json", text: "{not json" }, "E_UPSTREAM", /status 502/],
  ];
  for (const [reply, code, pattern] of cases) {
    const e = replyError(reply);
    assert.equal(e.code, code, `${reply.status} ${reply.text.slice(0, 30)}`);
    assert.match(e.message, pattern);
    assert.equal(e.status, reply.status);
  }
  const hostile = replyError(text(500, `line one\r\nFAKE LOG LINE\u001b[31m token=sk-ant-abcdefghijklmnopqrstuvwxyz ${"y".repeat(1000)}`));
  assert.ok(!/[\r\n\u001b]/.test(hostile.message), "control characters are removed (CWE-117)");
  assert.ok(!hostile.message.includes("sk-ant-abcdefghijklmnop"), "secrets are masked (CWE-532)");
  assert.ok(hostile.message.length <= 300, "error text is capped");
});

test("reply bodies: empty is null, JSON is parsed, broken JSON is an upstream error, text stays text", () => {
  const r = (contentType: string, text: string) => ({ status: 200, headers: [] as [string, string][], contentType, text });
  assert.equal(replyData(r("application/json", "")), null);
  assert.deepEqual(replyData(r("application/json", '{"a":1}')), { a: 1 });
  assert.deepEqual(replyData(r("", ' [1,2]')), [1, 2], "JSON without a content type is still parsed");
  assert.throws(() => replyData(r("application/json", "{oops")), isCode("E_UPSTREAM"));
  assert.equal(replyData(r("text/plain", "plain words")), "plain words");
});

test("health probes report ok only for a 2xx answer and never throw", async (t) => {
  const server = await loopbackServer((req, res) => {
    if (req.url === "/health") res.end('{"status":"ok","version":"2.9.0"}');
    else if (req.url === "/text") res.end("fine ".repeat(100));
    else {
      res.statusCode = 503;
      res.end("down");
    }
  });
  t.after(server.close);
  assert.deepEqual(await probeHealth(server.port), { ok: true, body: { status: "ok", version: "2.9.0" } });
  const textual = await probeHealth(server.port, "/text");
  assert.equal(textual.ok, true);
  assert.equal((textual.body as string).length, 200, "non-JSON bodies are cut to 200 characters");
  assert.deepEqual(await probeHealth(server.port, "/down"), { ok: false, body: null });
  assert.deepEqual(await probeHealth(await closedPort()), { ok: false, body: null });
  assert.deepEqual(await probeHealth(server.port, "not a path"), { ok: false, body: null });
});

// ---------------------------------------------------------------------------------------------------------------
// Chat request validation
// ---------------------------------------------------------------------------------------------------------------

test("chat requests are validated: model pattern, roles, counts, lengths and option ranges", () => {
  const ok = { model: "llama3.2:3b", messages: [{ role: "user", content: "hi" }] };
  assert.deepEqual(validateChatRequest(ok), { model: "llama3.2:3b", messages: [{ role: "user", content: "hi" }], stream: true });
  const bad: [unknown, string, RegExp][] = [
    [null, "E_BAD_REQUEST", /malformed/],
    [[ok], "E_BAD_REQUEST", /malformed/],
    [{ ...ok, model: "" }, "E_BAD_REQUEST", /Choose a model/],
    [{ ...ok, model: "evil model" }, "E_BAD_REQUEST", /Choose a model/],
    [{ ...ok, model: "../../etc/passwd\n" }, "E_BAD_REQUEST", /Choose a model/],
    [{ ...ok, messages: [] }, "E_BAD_REQUEST", /no message/],
    [{ ...ok, messages: "hi" }, "E_BAD_REQUEST", /no message/],
    [{ ...ok, messages: Array.from({ length: MAX_CHAT_MESSAGES + 1 }, () => ({ role: "user", content: "x" })) }, "E_TOO_LARGE", /at most 500 messages/],
    [{ ...ok, messages: [null] }, "E_BAD_REQUEST", /Message 1 is malformed/],
    [{ ...ok, messages: [{ role: "admin", content: "x" }] }, "E_BAD_REQUEST", /unknown role/],
    [{ ...ok, messages: [{ role: "user", content: 5 }] }, "E_BAD_REQUEST", /has no text/],
    [{ ...ok, messages: [{ role: "user", content: "x".repeat(MAX_CHAT_MESSAGE_CHARS + 1) }] }, "E_TOO_LARGE", /longer than 100,000/],
    [{ ...ok, messages: Array.from({ length: 25 }, () => ({ role: "user", content: "x".repeat(MAX_CHAT_MESSAGE_CHARS) })) }, "E_TOO_LARGE", /larger than/],
    [{ ...ok, options: "hot" }, "E_BAD_REQUEST", /options are malformed/],
    [{ ...ok, options: { temperature: 3 } }, "E_BAD_REQUEST", /temperature/],
    [{ ...ok, options: { temperature: Number.NaN } }, "E_BAD_REQUEST", /temperature/],
    [{ ...ok, options: { top_p: -0.1 } }, "E_BAD_REQUEST", /top_p/],
    [{ ...ok, options: { num_ctx: 4096.5 } }, "E_BAD_REQUEST", /num_ctx/],
    [{ ...ok, options: { num_ctx: 64 } }, "E_BAD_REQUEST", /num_ctx/],
    [{ ...ok, options: { temperature: "0.5" } }, "E_BAD_REQUEST", /temperature/],
  ];
  for (const [input, code, pattern] of bad) {
    assert.throws(() => validateChatRequest(input), (e: unknown) => e instanceof BridgeError && e.code === code && pattern.test(e.message), JSON.stringify(input)?.slice(0, 80));
  }
});

test("only the known message fields and sampling options are forwarded; everything else is dropped", () => {
  const body = validateChatRequest({
    model: "qwen2.5-coder:7b",
    messages: [{ role: "system", content: "be brief", images: ["AAAA"], tool_calls: [{}] }, { role: "user", content: "hi", __proto__: { polluted: true } }],
    options: { temperature: 0.2, top_p: 1, num_ctx: 8192, seed: 1, num_gpu: 99 },
    keep_alive: -1,
    format: "json",
    tools: [{ type: "function" }],
    stream: false,
  });
  assert.deepEqual(body, { model: "qwen2.5-coder:7b", messages: [{ role: "system", content: "be brief" }, { role: "user", content: "hi" }], stream: true, options: { temperature: 0.2, top_p: 1, num_ctx: 8192 } });
  assert.equal(({} as Record<string, unknown>).polluted, undefined, "no prototype pollution");
});

// ---------------------------------------------------------------------------------------------------------------
// Chat streaming against a loopback "proxy"
// ---------------------------------------------------------------------------------------------------------------

function collector() {
  const events: ChatEvent[] = [];
  return { events, emit: (e: ChatEvent) => void events.push(e), final: (id: string) => events.find((e) => e.streamId === id && (e.type === "done" || e.type === "error")) };
}

const USER = { model: "llama3.2", messages: [{ role: "user", content: "Say hello" }], options: { temperature: 0.2 } };

test("a reply streams as meta (x-nexus-* headers only), deltas split across chunks, then done with stats", async (t) => {
  const server = await loopbackServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/x-ndjson", "x-nexus-tokens-saved": "42", "X-Nexus-Prefix-Hash": "abc123", "set-cookie": "session=secret", authorization: "Bearer leaked", "x-other": "nope" });
    res.write(`${JSON.stringify({ message: { role: "assistant", content: "Hel" } })}\n{"message":{"role":"assistant","content":"l`);
    setTimeout(() => {
      res.write(`o"}}\nnot json at all\n\n${JSON.stringify([1, 2])}\n`);
      res.end(`${JSON.stringify({ done: true, prompt_eval_count: 12, eval_count: 3, total_duration: 1_500_000_000 })}`);
    }, 30);
  });
  t.after(server.close);
  const c = collector();
  const chats = new ChatStreams(() => server.port, c.emit);
  const started = chats.start(USER);
  assert.equal(started.ok, true);
  const id = (started as { streamId: string }).streamId;
  assert.match(id, STREAM_ID);
  assert.equal(c.events.length, 0, "no event arrives before chat.start has answered with the id");
  await waitFor(() => !!c.final(id), 3000, "done");
  assert.deepEqual(
    c.events.map((e) => e.type),
    ["meta", "delta", "delta", "done"],
  );
  assert.deepEqual((c.events[0] as { headers: Record<string, string> }).headers, { "x-nexus-tokens-saved": "42", "x-nexus-prefix-hash": "abc123" }, "cookies, auth and other headers never reach the renderer");
  assert.deepEqual(
    c.events.filter((e) => e.type === "delta").map((e) => (e as { content: string }).content),
    ["Hel", "lo"],
  );
  assert.deepEqual((c.events[3] as { stats: unknown }).stats, { promptTokens: 12, completionTokens: 3, totalMs: 1500 });
  assert.equal(server.requests[0].method, "POST");
  assert.equal(server.requests[0].url, "/api/chat");
  assert.deepEqual(JSON.parse(server.requests[0].body), { model: "llama3.2", messages: [{ role: "user", content: "Say hello" }], stream: true, options: { temperature: 0.2 } });
  assert.equal(chats.open, 0);
});

test("a conversation larger than the 256 KiB call cap still reaches the proxy, up to the 2 MiB chat cap", async (t) => {
  const server = await loopbackServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/x-ndjson" });
    res.end(`${JSON.stringify({ done: true })}\n`);
  });
  t.after(server.close);
  const c = collector();
  const chats = new ChatStreams(() => server.port, c.emit);
  const long = "x".repeat(90_000);
  const started = chats.start({ model: "llama3.2", messages: [0, 1, 2, 3].map((i) => ({ role: i % 2 ? "assistant" : "user", content: long })) });
  assert.equal(started.ok, true);
  const id = (started as { streamId: string }).streamId;
  await waitFor(() => !!c.final(id), 3000, "done");
  assert.equal(c.final(id)?.type, "done", JSON.stringify(c.final(id)));
  assert.ok(Buffer.byteLength(server.requests[0].body) > 256 * 1024, "the body was over the normal call cap");
  const tooLong = chats.start({ model: "llama3.2", messages: Array.from({ length: 24 }, (_, i) => ({ role: i % 2 ? "assistant" : "user", content: long })) });
  assert.equal(tooLong.ok, false, "over 2 MiB is still refused before anything is sent");
  assert.equal(server.requests.length, 1);
});

test("stream ids are unique, unguessable and checked on cancel", async (t) => {
  const server = await loopbackServer((_req, res) => res.end('{"done":true}\n'));
  t.after(server.close);
  const c = collector();
  const chats = new ChatStreams(() => server.port, c.emit);
  const ids = new Set<string>();
  for (let i = 0; i < 4; i++) {
    const r = chats.start(USER) as { ok: true; streamId: string };
    ids.add(r.streamId);
    await waitFor(() => !!c.final(r.streamId));
  }
  assert.equal(ids.size, 4);
  for (const bad of ["../x", "stream_ZZZZ", 42, null, "stream_0123456789abcdef0"]) assert.throws(() => chats.cancel(bad), isCode("E_BAD_REQUEST"));
  const before = c.events.length;
  chats.cancel("stream_0123456789abcdef");
  assert.equal(c.events.length, before, "cancelling an unknown (well-formed) id does nothing");
});

test("a service error reply ends the stream with a clean, redacted message", async (t) => {
  const server = await loopbackServer((_req, res) => {
    res.writeHead(500, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "model 'llama3.2' failed\n\u001b[31mFAKE token=hf_abcdefghijklmnopqrstuvwxyz" }));
  });
  t.after(server.close);
  const c = collector();
  const chats = new ChatStreams(() => server.port, c.emit);
  const { streamId } = chats.start(USER) as { streamId: string };
  await waitFor(() => !!c.final(streamId));
  const e = c.final(streamId) as { type: string; error: string };
  assert.equal(e.type, "error");
  assert.match(e.error, /^model 'llama3.2' failed/);
  assert.ok(!/[\n\u001b]/.test(e.error));
  assert.ok(!e.error.includes("hf_abcdefghijklmnop"));
  assert.equal(c.events.filter((x) => x.type === "meta").length, 0, "no meta event for a failed request");
});

test("an error object inside the stream ends it as an error; a stream without done still ends with done", async (t) => {
  const server = await loopbackServer((req, res) => {
    res.writeHead(200, { "content-type": "application/x-ndjson" });
    const model = JSON.parse(req.method === "POST" ? (server.requests.at(-1)?.body ?? "{}") : "{}").model;
    if (model === "boom") {
      res.write(`${JSON.stringify({ message: { content: "partial" } })}\n`);
      res.end(`${JSON.stringify({ error: { message: "out of memory" } })}\n${JSON.stringify({ message: { content: "after the error" } })}\n`);
    } else {
      res.end(JSON.stringify({ message: { content: "no done line" } }));
    }
  });
  t.after(server.close);
  const c = collector();
  const chats = new ChatStreams(() => server.port, c.emit);
  const a = (chats.start({ ...USER, model: "boom" }) as { streamId: string }).streamId;
  await waitFor(() => !!c.final(a));
  const mine = c.events.filter((e) => e.streamId === a);
  assert.deepEqual(mine.map((e) => e.type), ["meta", "delta", "error"], "nothing is sent after the error");
  assert.equal((mine[2] as { error: string }).error, "out of memory");
  const b = (chats.start(USER) as { streamId: string }).streamId;
  await waitFor(() => !!c.final(b));
  const other = c.events.filter((e) => e.streamId === b);
  assert.deepEqual(other.map((e) => e.type), ["meta", "delta", "done"], "the last line without a newline is still read");
  assert.deepEqual((other[2] as { stats: unknown }).stats, { promptTokens: null, completionTokens: null, totalMs: null });
});

test("streams are capped in size, in line length and in idle time", async (t) => {
  const server = await loopbackServer((_req, res) => {
    const model = JSON.parse(server.requests.at(-1)?.body ?? "{}").model;
    res.writeHead(200, { "content-type": "application/x-ndjson" });
    if (model === "big") {
      for (let i = 0; i < 4; i++) res.write(`${JSON.stringify({ message: { content: "x".repeat(600) } })}\n`);
      res.end();
    } else if (model === "longline") {
      res.write("a".repeat(1024 * 1024 + 64 * 1024));
    } else {
      res.write(`${JSON.stringify({ message: { content: "first" } })}\n`);
      // then silence
    }
  });
  t.after(server.close);
  const c = collector();
  const small = new ChatStreams(() => server.port, c.emit, { maxStreams: 4, maxBytes: 1024, idleMs: 300 });
  const big = (small.start({ ...USER, model: "big" }) as { streamId: string }).streamId;
  await waitFor(() => !!c.final(big));
  assert.match((c.final(big) as { error: string }).error, /was longer than .* and was stopped/);
  const t0 = Date.now();
  const quiet = (small.start({ ...USER, model: "quiet" }) as { streamId: string }).streamId;
  await waitFor(() => !!c.final(quiet), 3000, "idle timeout");
  assert.match((c.final(quiet) as { error: string }).error, /^No reply for 1 seconds/);
  assert.ok(Date.now() - t0 >= 250, "the idle timer waited");
  const roomy = new ChatStreams(() => server.port, c.emit);
  const long = (roomy.start({ ...USER, model: "longline" }) as { streamId: string }).streamId;
  await waitFor(() => !!c.final(long), 5000, "long line");
  assert.equal((c.final(long) as { error: string }).error, "The proxy sent a line longer than 1 MiB; the reply was stopped.");
  assert.equal(small.open + roomy.open, 0);
});

test("at most 4 streams run at once; cancel ends one with done and nothing after it; cancelAll ends the rest", async (t) => {
  const timers: NodeJS.Timeout[] = [];
  const server = await loopbackServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/x-ndjson" });
    const tick = setInterval(() => res.write(`${JSON.stringify({ message: { content: "." } })}\n`), 20);
    timers.push(tick);
    res.on("close", () => clearInterval(tick));
  });
  t.after(async () => {
    timers.forEach(clearInterval);
    await server.close();
  });
  const c = collector();
  const chats = new ChatStreams(() => server.port, c.emit);
  const ids = Array.from({ length: 4 }, () => (chats.start(USER) as { streamId: string }).streamId);
  const fifth = chats.start(USER);
  assert.deepEqual(fifth, { ok: false, error: "At most 4 replies can stream at once. Wait for one to finish." });
  await waitFor(() => ids.every((id) => c.events.some((e) => e.streamId === id && e.type === "delta")), 3000, "deltas on every stream");
  chats.cancel(ids[0]);
  const done = c.final(ids[0]) as { type: string; stats: unknown };
  assert.equal(done.type, "done");
  assert.deepEqual(done.stats, { promptTokens: null, completionTokens: null, totalMs: null });
  const countAfterCancel = c.events.filter((e) => e.streamId === ids[0]).length;
  await sleep(120);
  assert.equal(c.events.filter((e) => e.streamId === ids[0]).length, countAfterCancel, "no events after cancel");
  assert.equal(chats.open, 3);
  assert.equal(chats.start(USER).ok, true, "a slot is free again");
  chats.cancelAll();
  assert.equal(chats.open, 0);
  for (const id of ids) assert.equal(c.final(id)?.type, "done");
});

test("a stream cancelled before it starts sends no request; an unreachable proxy ends with a clear error", async (t) => {
  const server = await loopbackServer((_req, res) => res.end('{"done":true}\n'));
  t.after(server.close);
  const c = collector();
  const chats = new ChatStreams(() => server.port, c.emit);
  const { streamId } = chats.start(USER) as { streamId: string };
  chats.cancel(streamId);
  await sleep(100);
  assert.equal(server.requests.length, 0);
  assert.deepEqual(c.events.map((e) => e.type), ["done"]);

  const port = await closedPort();
  const offline = new ChatStreams(() => port, c.emit);
  const r = offline.start(USER) as { streamId: string };
  await waitFor(() => !!c.final(r.streamId));
  assert.equal((c.final(r.streamId) as { error: string }).error, `Nothing answers at http://127.0.0.1:${port}. Start the service first.`);
  assert.deepEqual(offline.start({ model: "" }), { ok: false, error: "Choose a model first." }, "validation errors come back from start, not as events");
});
