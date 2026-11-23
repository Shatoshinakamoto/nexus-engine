/**
 * File: claude-electron/src/main/chat.ts
 * Purpose: Streaming chat for the bridge's `chat.start` / `chat.cancel` (plan section 4.3). The shell posts the
 *          conversation to the local proxy's `/api/chat` with `stream: true`, decodes the NDJSON reply and
 *          forwards `meta`, `delta`, `done` and `error` events with a stream id, so the renderer never holds a
 *          socket and cancelling is one call.
 * Inputs: a ChatRequest from the renderer (untrusted); the proxy's streamed reply (local service, still bounded).
 * Outputs: ChatEvent objects through `emit`.
 * Security:
 *  - The request is validated before anything is sent: roles from an enum, at most 500 messages of 100,000
 *    characters and 2 MiB in all, a model-name pattern, sampling options range-checked and unknown keys dropped
 *    (CWE-20, CWE-400, ASVS V5.1).
 *  - Only `x-nexus-*` response headers reach the renderer (CWE-200); stream text is parsed as JSON and never
 *    evaluated (CWE-94).
 *  - At most 4 streams at once, 16 MiB per stream, and a stream that sends nothing for 120 s is ended (CWE-400).
 *  - Stream ids come from a CSPRNG (64 bits) and are checked against a pattern on cancel (CWE-330, CWE-20).
 *  - Error text from the proxy is cleaned and redacted before it is shown (CWE-209, CWE-532).
 * Dependencies: claude-ui shared/stream.ts, ./http, ./limits, ./errors.
 */

import { randomBytes } from "node:crypto";
import type { ChatEvent, ChatMessage, ChatRequest } from "../../../claude-ui/src/bridge/types.ts";
import { chunkStats, chunkText, filterNexusHeaders, NdjsonDecoder } from "../../../claude-ui/src/shared/stream.ts";
import { BridgeError, cleanText, fail } from "./errors.ts";
import { encodeBody, openRequest, replyError } from "./http.ts";
import { CHAT_IDLE_TIMEOUT_MS, MAX_CHAT_MESSAGE_CHARS, MAX_CHAT_MESSAGES, MAX_CHAT_REQUEST_BYTES, MAX_CHAT_STREAM_BYTES, MAX_CHAT_STREAMS, MODEL_NAME, STREAM_ID } from "./limits.ts";

const ROLES = new Set(["system", "user", "assistant", "tool"]);

/**
 * Validates and normalises a chat request.
 * @returns the body to send to the proxy.
 * @throws BridgeError E_BAD_REQUEST or E_TOO_LARGE.
 */
export function validateChatRequest(input: unknown): { model: string; messages: ChatMessage[]; stream: true; options?: Record<string, number> } {
  if (!input || typeof input !== "object" || Array.isArray(input)) fail("E_BAD_REQUEST", "The chat request is malformed.");
  const r = input as Partial<ChatRequest>;
  if (typeof r.model !== "string" || !MODEL_NAME.test(r.model)) fail("E_BAD_REQUEST", "Choose a model first.");
  if (!Array.isArray(r.messages) || r.messages.length === 0) fail("E_BAD_REQUEST", "There is no message to send.");
  if (r.messages.length > MAX_CHAT_MESSAGES) fail("E_TOO_LARGE", `A conversation can send at most ${MAX_CHAT_MESSAGES} messages; start a new chat.`);
  const messages: ChatMessage[] = r.messages.map((m, i) => {
    if (!m || typeof m !== "object") fail("E_BAD_REQUEST", `Message ${i + 1} is malformed.`);
    const { role, content } = m as ChatMessage;
    if (typeof role !== "string" || !ROLES.has(role)) fail("E_BAD_REQUEST", `Message ${i + 1} has an unknown role.`);
    if (typeof content !== "string") fail("E_BAD_REQUEST", `Message ${i + 1} has no text.`);
    if (content.length > MAX_CHAT_MESSAGE_CHARS) fail("E_TOO_LARGE", `Message ${i + 1} is longer than ${MAX_CHAT_MESSAGE_CHARS.toLocaleString("en")} characters.`);
    return { role, content };
  });
  const options: Record<string, number> = {};
  if (r.options !== undefined) {
    if (!r.options || typeof r.options !== "object") fail("E_BAD_REQUEST", "Chat options are malformed.");
    const o = r.options as Record<string, unknown>;
    const num = (k: string, min: number, max: number, int = false) => {
      const v = o[k];
      if (v === undefined) return;
      if (typeof v !== "number" || !Number.isFinite(v) || v < min || v > max || (int && !Number.isInteger(v))) fail("E_BAD_REQUEST", `The option ${k} is out of range.`);
      options[k] = v;
    };
    num("temperature", 0, 2);
    num("top_p", 0, 1);
    num("num_ctx", 128, 1_048_576, true);
  }
  const body = { model: r.model, messages, stream: true as const, ...(Object.keys(options).length ? { options } : {}) };
  encodeBody(body, MAX_CHAT_REQUEST_BYTES);
  return body;
}

interface Stream {
  abort: () => void;
  ended: boolean;
}

export class ChatStreams {
  private streams = new Map<string, Stream>();

  constructor(
    private readonly proxyPort: () => number,
    private readonly emit: (event: ChatEvent) => void,
    private readonly limits = { maxStreams: MAX_CHAT_STREAMS, maxBytes: MAX_CHAT_STREAM_BYTES, idleMs: CHAT_IDLE_TIMEOUT_MS },
  ) {}

  /** Number of open streams (diagnostics, tests). */
  get open(): number {
    return this.streams.size;
  }

  /**
   * Starts a stream. Resolves with the stream id before the first event is sent.
   * @returns `{ ok: false, error }` for validation failures and when too many streams are open.
   */
  start(input: unknown): { ok: true; streamId: string } | { ok: false; error: string } {
    let body: ReturnType<typeof validateChatRequest>;
    try {
      body = validateChatRequest(input);
    } catch (error) {
      return { ok: false, error: error instanceof BridgeError ? error.message : "The chat request is malformed." };
    }
    if (this.streams.size >= this.limits.maxStreams) return { ok: false, error: `At most ${this.limits.maxStreams} replies can stream at once. Wait for one to finish.` };
    // SECURITY: unguessable stream ids (CWE-330).
    const streamId = `stream_${randomBytes(8).toString("hex")}`;
    const stream: Stream = { abort: () => undefined, ended: false };
    this.streams.set(streamId, stream);
    // Start after the reply to chat.start has been sent, so the renderer knows the id before any event.
    setImmediate(() => void this.run(streamId, stream, body));
    return { ok: true, streamId };
  }

  private finish(streamId: string, stream: Stream, event: ChatEvent): void {
    if (stream.ended) return;
    stream.ended = true;
    this.streams.delete(streamId);
    stream.abort();
    this.emit(event);
  }

  private async run(streamId: string, stream: Stream, body: ReturnType<typeof validateChatRequest>): Promise<void> {
    const controller = new AbortController();
    stream.abort = () => controller.abort();
    if (stream.ended) return;
    let idle: NodeJS.Timeout | null = null;
    const touch = () => {
      if (idle) clearTimeout(idle);
      idle = setTimeout(() => this.finish(streamId, stream, { streamId, type: "error", error: `No reply for ${Math.max(1, Math.round(this.limits.idleMs / 1000))} seconds; the request was stopped.` }), this.limits.idleMs);
    };
    try {
      touch();
      // The socket timeout sits a little after the idle timer, so a silent proxy always ends with the idle message.
      // The body was validated against the 2 MiB chat cap, so the same cap applies when it is sent; the default
      // 256 KiB service-call cap would refuse long conversations that passed validation.
      const { res } = await openRequest({ port: this.proxyPort(), method: "POST", path: "/api/chat", body, bodyMaxBytes: MAX_CHAT_REQUEST_BYTES, timeoutMs: this.limits.idleMs + 5_000, signal: controller.signal });
      if (stream.ended) return;
      const status = res.statusCode ?? 0;
      if (status < 200 || status >= 300) {
        const chunks: Buffer[] = [];
        let size = 0;
        for await (const c of res as AsyncIterable<Buffer>) {
          size += c.length;
          if (size > 64 * 1024) break;
          chunks.push(c);
        }
        const err = replyError({ status, headers: [], contentType: String(res.headers["content-type"] ?? ""), text: Buffer.concat(chunks).toString("utf8") });
        this.finish(streamId, stream, { streamId, type: "error", error: err.message });
        return;
      }
      const raw: [string, string][] = [];
      for (let i = 0; i + 1 < res.rawHeaders.length; i += 2) raw.push([res.rawHeaders[i], res.rawHeaders[i + 1]]);
      this.emit({ streamId, type: "meta", headers: filterNexusHeaders(raw) });
      const decoder = new NdjsonDecoder();
      let total = 0;
      let sawDone = false;
      const handle = (obj: Record<string, unknown>) => {
        if (stream.ended) return;
        if (typeof obj.error === "string" || (obj.error && typeof obj.error === "object")) {
          const msg = typeof obj.error === "string" ? obj.error : (obj.error as { message?: unknown }).message;
          this.finish(streamId, stream, { streamId, type: "error", error: cleanText(msg) || "The model stopped with an error." });
          return;
        }
        const text = chunkText(obj);
        if (text) this.emit({ streamId, type: "delta", content: text });
        if (obj.done === true) {
          sawDone = true;
          this.finish(streamId, stream, { streamId, type: "done", stats: chunkStats(obj) });
        }
      };
      for await (const chunk of res as AsyncIterable<Buffer>) {
        if (stream.ended) return;
        touch();
        total += chunk.length;
        // SECURITY: per-stream cap (CWE-400).
        if (total > this.limits.maxBytes) {
          this.finish(streamId, stream, { streamId, type: "error", error: `The reply was longer than ${Math.round(this.limits.maxBytes / (1024 * 1024))} MiB and was stopped.` });
          return;
        }
        for (const obj of decoder.push(chunk.toString("utf8"))) handle(obj);
      }
      for (const obj of decoder.flush()) handle(obj);
      if (!sawDone) this.finish(streamId, stream, { streamId, type: "done", stats: { promptTokens: null, completionTokens: null, totalMs: null } });
    } catch (error) {
      if (stream.ended) return;
      const message = error instanceof BridgeError ? error.message : (error as Error)?.message === "Stream line exceeded 1 MiB" ? "The proxy sent a line longer than 1 MiB; the reply was stopped." : "The connection to the proxy was lost.";
      this.finish(streamId, stream, { streamId, type: "error", error: message });
    } finally {
      if (idle) clearTimeout(idle);
    }
  }

  /** Cancels a stream; the renderer gets a final `done` event with empty stats. */
  cancel(streamId: unknown): void {
    if (typeof streamId !== "string" || !STREAM_ID.test(streamId)) fail("E_BAD_REQUEST", "Unknown stream.");
    const stream = this.streams.get(streamId);
    if (!stream) return;
    this.finish(streamId, stream, { streamId, type: "done", stats: { promptTokens: null, completionTokens: null, totalMs: null } });
  }

  /** Ends every stream (app quit). */
  cancelAll(): void {
    for (const [id, s] of [...this.streams]) this.finish(id, s, { streamId: id, type: "done", stats: { promptTokens: null, completionTokens: null, totalMs: null } });
  }
}
