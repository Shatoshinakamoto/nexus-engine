/**
 * File: claude-electron/src/main/ipc.ts
 * Purpose: The single IPC entry point of the shell (`nexus:call`). It decides whether a call may run at all and
 *          turns every result into the internal envelope `{ ok: true, value }` / `{ ok: false, code, error }` that
 *          the preload script unwraps (plan section 9.3 "IPC sender check").
 * Inputs: the sender of the IPC message (its frame URL, whether it is the top frame, which window it belongs to),
 *         the method name and the payload, all controlled by the renderer and therefore untrusted.
 * Outputs: the envelope; handler calls for allowed requests.
 * Security:
 *  - Sender check first: only the top frame of the app's own window, showing `app://nexus/`, may call; any other
 *    frame, window or origin is refused before the payload is read (CWE-346 origin validation error, CWE-940).
 *  - Method allow-list (BRIDGE_METHODS); unknown names, including prototype keys, are refused (CWE-749, CWE-1321).
 *  - The payload is re-encoded as JSON with a per-method byte cap and parsed back, so handlers only ever see plain
 *    JSON data: no prototypes, getters, typed arrays, Maps, cycles or BigInts from structured clone (CWE-20,
 *    CWE-502, CWE-400; ASVS V5.1.3).
 *  - At most 64 calls in flight at once (CWE-400). Unexpected errors return a generic message; details go only to
 *    the redacted app log (CWE-209).
 * Dependencies: claude-ui bridge/methods.ts, ./errors, ./limits, ./ui-files (isAppUrl).
 */

import { BRIDGE_METHODS, type BridgeMethod } from "../../../claude-ui/src/bridge/methods.ts";
import type { ErrorCode } from "../../../claude-ui/src/bridge/types.ts";
import type { Handler } from "./bridge.ts";
import { BridgeError, INTERNAL_MESSAGE } from "./errors.ts";
import { DEFAULT_PAYLOAD_BYTES, MAX_IPC_PAYLOAD_BYTES, METHOD_PAYLOAD_BYTES } from "./limits.ts";
import { isAppUrl } from "./ui-files.ts";

export type Envelope = { ok: true; value: unknown } | { ok: false; code: ErrorCode; error: string };

/** What the IPC layer knows about who sent a message. */
export interface SenderInfo {
  /** URL of the frame that sent the message (Electron `event.senderFrame.url`), or null when the frame is gone. */
  frameUrl: string | null;
  /** True when the sending frame is the window's top frame (`senderFrame === sender.mainFrame`). */
  isMainFrame: boolean;
  /** `webContents.id` of the sender. */
  webContentsId: number;
}

/** Most calls one window may have running at once. */
export const MAX_INFLIGHT_CALLS = 64;

const METHODS: ReadonlySet<string> = new Set(BRIDGE_METHODS);

/**
 * True when the message comes from the top frame of one of the app's own windows showing app://nexus/.
 * @param allowedIds `webContents.id` of the windows this app created.
 */
export function senderAllowed(sender: SenderInfo, allowedIds: ReadonlySet<number>): boolean {
  return sender.isMainFrame && allowedIds.has(sender.webContentsId) && typeof sender.frameUrl === "string" && isAppUrl(sender.frameUrl);
}

/**
 * Turns an untrusted structured-clone payload into plain JSON data no larger than `maxBytes`.
 * @throws BridgeError E_BAD_REQUEST (not JSON-compatible) or E_TOO_LARGE.
 */
export function plainPayload(payload: unknown, maxBytes: number): unknown {
  if (payload === undefined || payload === null) return null;
  let text: string | undefined;
  try {
    text = JSON.stringify(payload);
  } catch {
    // Cycles and BigInt values cannot be encoded.
    throw new BridgeError("E_BAD_REQUEST", "The request contains values that are not plain data.");
  }
  if (text === undefined) return null;
  // SECURITY: the cap is checked on the UTF-8 size of the JSON text, the same measure the services use (CWE-400).
  if (Buffer.byteLength(text) > maxBytes) throw new BridgeError("E_TOO_LARGE", `The request is larger than ${Math.round(maxBytes / 1024).toLocaleString("en")} KiB.`);
  return JSON.parse(text) as unknown;
}

/** Byte cap for one method's payload (plan section 4.6). */
export function payloadCap(method: BridgeMethod): number {
  return Math.min(Object.hasOwn(METHOD_PAYLOAD_BYTES, method) ? METHOD_PAYLOAD_BYTES[method] : DEFAULT_PAYLOAD_BYTES, MAX_IPC_PAYLOAD_BYTES);
}

export class IpcDispatcher {
  private inflight = 0;

  constructor(
    private readonly handlers: Record<BridgeMethod, Handler>,
    private readonly allowedIds: ReadonlySet<number>,
    private readonly logError: (where: string, error: unknown) => void = () => undefined,
  ) {}

  /** Handles one `nexus:call` message. Never throws; every outcome is an envelope. */
  async dispatch(sender: SenderInfo, method: unknown, payload: unknown): Promise<Envelope> {
    // SECURITY: who is calling is checked before anything else is looked at (CWE-346).
    if (!senderAllowed(sender, this.allowedIds)) {
      this.logError("ipc", new Error("Refused a call from a frame that is not the app window"));
      return { ok: false, code: "E_NOT_ALLOWED", error: "Only the NEXUS Desktop window can use the app's features." };
    }
    if (typeof method !== "string" || !METHODS.has(method) || !Object.hasOwn(this.handlers, method)) {
      this.logError("ipc", new Error(`Refused unknown method ${String(method).slice(0, 64)}`));
      return { ok: false, code: "E_NOT_ALLOWED", error: "That feature does not exist in this version of NEXUS Desktop." };
    }
    if (this.inflight >= MAX_INFLIGHT_CALLS) return { ok: false, code: "E_BUSY", error: "Too many requests are running. Wait a moment, then try again." };
    this.inflight++;
    try {
      const m = method as BridgeMethod;
      const clean = plainPayload(payload, payloadCap(m));
      const value = await this.handlers[m](clean);
      return { ok: true, value: value === undefined ? null : value };
    } catch (error) {
      if (error instanceof BridgeError) return { ok: false, code: error.code, error: error.message };
      this.logError(String(method), error);
      return { ok: false, code: "E_INTERNAL", error: INTERNAL_MESSAGE };
    } finally {
      this.inflight--;
    }
  }
}
