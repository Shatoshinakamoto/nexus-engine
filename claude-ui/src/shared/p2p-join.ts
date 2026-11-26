/**
 * File: claude-ui/src/shared/p2p-join.ts
 * Purpose: Local, offline validation of a P2P-AI `.p2pjoin` join document, shown on Connections
 *          ("Join file helper", desktop plan P27 extension, 2026-11-26). The page pastes the
 *          contents of a `.p2pjoin` file a gateway handed out; this module checks its structure
 *          and answers what it says — it never contacts the gateway, never fetches the attach
 *          URL and never shows the enrollment token.
 * Inputs: raw text the person pasted (untrusted) and the current unix time.
 * Outputs: a parsed `P2pJoinDoc` or a stable error code with a person-readable explanation.
 * Security:
 *  - Mirrors `crates/nexus-p2p-profile/src/node_core.rs::parse_and_validate_p2pjoin` rule for rule
 *    (byte cap, duplicate-key refusal, version, gateway id, attach URL SSRF rules `CWE-918`,
 *    token charset, CA pin, expiry) so the desktop's answer cannot disagree with the node's own
 *    parser (CWE-436 interpretation conflict). `claude-rust/core/src/p2p_join.rs` mirrors this file
 *    and `parity/fixtures.json` keeps the two in lockstep.
 *  - No fetch, no XHR: the helper is pure. The enrollment token is never returned in a display
 *    string; only its length and shape are described.
 * Dependencies: none (stdlib JSON only).
 */

/** Same byte cap as the node parser. */
export const P2PJOIN_MAX_BYTES = 8192;

export type P2pJoinErrorCode =
  | "join_too_large"
  | "join_bad_json"
  | "join_unsupported_version"
  | "join_bad_gateway_id"
  | "join_bad_attach_url"
  | "join_bad_token"
  | "join_bad_ca_sha256"
  | "join_bad_expiry"
  | "join_expired";

export interface P2pJoinDoc {
  version: 1;
  /** 40 lowercase hex characters: first 40 of the gateway's SHA-256 public-key digest. */
  gateway_id: string;
  /** Public `https://` (or `wss://`) address of the gateway attach endpoint. */
  attach_url: string;
  /** Enrollment token shape only (32..256 chars); the value is never echoed back. */
  enrollment_token: string;
  /** Optional SHA-256 pin of the gateway's TLS certificate authority, 64 hex. */
  ca_sha256: string | null;
  /** Unix seconds after which this join document stops being valid. */
  expires_at: number;
}

export type P2pJoinResult = { ok: true; doc: P2pJoinDoc } | { ok: false; code: P2pJoinErrorCode };

const HEX40 = /^[0-9a-f]{40}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const TOKEN_CHARS = /^[A-Za-z0-9._-]{32,256}$/;

/** Rejects JSON with the same key twice in one object (mirrors `json_has_duplicate_keys`). */
function hasDuplicateKeys(text: string): boolean {
  let inString = false;
  let escaped = false;
  const scopes: Array<{ isObject: boolean; keys: Set<string>; lastKey: string }> = [];
  let pendingKey: string | null = null;
  let tokenStart = -1;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (c === "\\") escaped = true;
      else if (c === '"') {
        inString = false;
        // A string just ended: it is a key when the next non-space char is ':'.
        let j = i + 1;
        while (j < text.length && /\s/.test(text[j])) j++;
        pendingKey = j < text.length && text[j] === ":" ? decodeSimple(text.slice(tokenStart, i + 1)) : null;
      }
      continue;
    }
    if (c === '"') {
      inString = true;
      escaped = false;
      tokenStart = i;
      continue;
    }
    if (c === "{") {
      scopes.push({ isObject: true, keys: new Set(), lastKey: "" });
      pendingKey = null;
    } else if (c === "[") {
      scopes.push({ isObject: false, keys: new Set(), lastKey: "" });
      pendingKey = null;
    } else if (c === "}" || c === "]") {
      scopes.pop();
    } else if (c === "," || c === ":") {
      // Between tokens; keys are captured when their string ends (above).
    }
    if (pendingKey !== null && c === ":" && scopes.length > 0) {
      const scope = scopes[scopes.length - 1];
      if (scope.isObject && pendingKey) {
        if (scope.keys.has(pendingKey)) return true;
        scope.keys.add(pendingKey);
      }
      pendingKey = null;
    }
  }
  return false;
}

/** Decodes a JSON string literal for key comparison (escapes only; keys are short). */
function decodeSimple(literal: string): string {
  try {
    return JSON.parse(literal) as string;
  } catch {
    return "";
  }
}

/**
 * Validates a public `https://` URL without userinfo, fragments, IPv6 literals, or private,
 * reserved or non-routable addresses (mirrors `valid_public_https_url` / `is_forbidden_public_ip`).
 * `allowPrivate` is the node parser's `allow_loopback_dev` and stays `false` in the UI.
 */
export function validPublicHttpsUrl(raw: string, allowPrivate: boolean): string | null {
  if (raw.length === 0 || raw.length > 256 || /[\t\r\n ]/.test(raw)) return null;
  if (!raw.startsWith("https://")) return null;
  const rest = raw.slice("https://".length);
  const end = rest.search(/[/?#]/);
  const authority = end === -1 ? rest : rest.slice(0, end);
  const tail = end === -1 ? "" : rest.slice(end);
  if (authority.length === 0 || authority.includes("@") || tail.includes("#") || raw.includes("[")) return null;
  const colon = authority.lastIndexOf(":");
  let host = authority;
  let port: string | null = null;
  if (colon !== -1) {
    host = authority.slice(0, colon);
    port = authority.slice(colon + 1);
  }
  if (host.length === 0 || (port !== null && (port.length === 0 || !/^\d{1,5}$/.test(port) || Number(port) > 65535))) {
    return null;
  }
  if (allowPrivate) return raw;
  const h = host.toLowerCase();
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) return null;
  const v4 = parseIpv4(h);
  if (v4 !== null) return forbiddenPublicIpv4(v4) ? null : raw;
  // A dotted-quad-shaped host that failed the strict IPv4 parse is refused, not guessed.
  if (h.replace(/[0-9.]/g, "").length === 0) return null;
  return raw;
}

/** Strict dotted-quad parse: four octets, no leading zeros, 0..255 (mirrors Rust `Ipv4Addr::from_str`). */
function parseIpv4(host: string): [number, number, number, number] | null {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const out: [number, number, number, number] = [0, 0, 0, 0];
  for (let i = 0; i < 4; i++) {
    const p = parts[i];
    if (!/^\d{1,3}$/.test(p) || (p.length > 1 && p[0] === "0")) return null;
    const v = Number(p);
    if (v > 255) return null;
    out[i] = v;
  }
  return out;
}

/** Private, loopback, link-local, CGNAT, benchmark, multicast and reserved ranges (`CWE-918`). */
function forbiddenPublicIpv4(o: [number, number, number, number]): boolean {
  const [a, b] = o;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  if (a === 100 && (b & 0xc0) === 64) return true; // CGNAT 100.64/10
  if (a === 192 && b === 0 && o[2] === 0) return true; // 192.0.0.0/24
  if (a === 198 && (b & 0xfe) === 18) return true; // benchmark 198.18/15
  if (a >= 224) return true; // multicast + reserved
  if (a === 255 && b === 255 && o[2] === 255 && o[3] === 255) return true; // broadcast
  return false;
}

/**
 * Removes whitespace that sits outside string literals, so a literal-shape check (like
 * `"version": 1`) can run against the raw text without being confused by pretty-printing.
 */
function stripWhitespaceOutsideStrings(text: string): string {
  let out = "";
  let inString = false;
  let escaped = false;
  for (const c of text) {
    if (inString) {
      out += c;
      if (escaped) escaped = false;
      else if (c === "\\") escaped = true;
      else if (c === '"') inString = false;
      continue;
    }
    if (c === '"') {
      inString = true;
      out += c;
    } else if (!/\s/.test(c)) {
      out += c;
    }
  }
  return out;
}

/** Parses and validates a `.p2pjoin` document (mirrors `parse_and_validate_p2pjoin`). */
export function parseP2pJoin(rawText: unknown, nowUnix: number, allowLoopbackDev = false): P2pJoinResult {
  if (typeof rawText !== "string") return { ok: false, code: "join_too_large" };
  // The node parser caps by UTF-8 bytes, not by character count.
  const byteLen = new TextEncoder().encode(rawText).length;
  if (rawText.length === 0 || byteLen === 0 || byteLen > P2PJOIN_MAX_BYTES) {
    return { ok: false, code: "join_too_large" };
  }
  let value: unknown;
  try {
    // Duplicates, malformed syntax and NaN literals all refuse as join_bad_json, exactly
    // like `parse_strict_p2p_json(...).map_err(|_| "join_bad_json")` in the node parser.
    if (hasDuplicateKeys(rawText)) return { ok: false, code: "join_bad_json" };
    value = JSON.parse(rawText) as unknown;
  } catch {
    return { ok: false, code: "join_bad_json" };
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return { ok: false, code: "join_bad_json" };
  }
  const m = value as Record<string, unknown>;
  // Rust `as_i64` accepts only an integer literal, so "version": 1.0 or 1e0 is refused there;
  // JavaScript cannot tell 1.0 from 1 after JSON.parse, so the raw literal is checked.
  if (!/"version":1(?=[,}\]])/.test(stripWhitespaceOutsideStrings(rawText))) {
    return { ok: false, code: "join_unsupported_version" };
  }
  if (m.version !== 1) return { ok: false, code: "join_unsupported_version" };
  const gid = m.gateway_id;
  if (typeof gid !== "string" || !HEX40.test(gid)) return { ok: false, code: "join_bad_gateway_id" };
  const attach = m.attach_url;
  if (typeof attach !== "string") return { ok: false, code: "join_bad_attach_url" };
  const attachOk =
    typeof attach === "string" && attach.startsWith("wss://")
      ? validPublicHttpsUrl(`https://${attach.slice("wss://".length)}`, allowLoopbackDev) !== null
      : validPublicHttpsUrl(attach, allowLoopbackDev) !== null;
  if (!attachOk) return { ok: false, code: "join_bad_attach_url" };
  const token = m.enrollment_token;
  if (typeof token !== "string" || !TOKEN_CHARS.test(token)) return { ok: false, code: "join_bad_token" };
  const ca = m.ca_sha256;
  let caPin: string | null = null;
  if (ca !== undefined && ca !== null) {
    if (typeof ca !== "string") return { ok: false, code: "join_bad_ca_sha256" };
    if (ca.length === 0) {
      caPin = null;
    } else if (HEX64.test(ca)) {
      caPin = ca;
    } else {
      return { ok: false, code: "join_bad_ca_sha256" };
    }
  }
  const expires = m.expires_at;
  if (typeof expires !== "number" || !Number.isSafeInteger(expires)) {
    return { ok: false, code: "join_bad_expiry" };
  }
  if (nowUnix >= expires) return { ok: false, code: "join_expired" };
  return {
    ok: true,
    doc: {
      version: 1,
      gateway_id: gid,
      attach_url: attach,
      enrollment_token: token,
      ca_sha256: caPin,
      expires_at: expires,
    },
  };
}

/** Person-readable explanation for each stable error code (shown in Connections). */
export function p2pJoinErrorText(code: P2pJoinErrorCode): string {
  switch (code) {
    case "join_too_large":
      return "Nothing parsed: the text is empty or larger than 8 KB, which no real join file is.";
    case "join_bad_json":
      return "That is not a complete JSON object (or it names a field twice). Copy the whole file, from { to the closing }.";
    case "join_unsupported_version":
      return 'The file must say "version": 1. This one is a different (or missing) version.';
    case "join_bad_gateway_id":
      return "The gateway_id must be exactly 40 lowercase hex characters.";
    case "join_bad_attach_url":
      return "The attach address must be a public https:// or wss:// address — not localhost, not a private IP, no credentials in it.";
    case "join_bad_token":
      return "The enrollment token must be 32 to 256 letters, digits, dots, dashes or underscores.";
    case "join_bad_ca_sha256":
      return "If ca_sha256 is present it must be 64 lowercase hex characters (or left out).";
    case "join_bad_expiry":
      return "expires_at must be a whole number of unix seconds.";
    case "join_expired":
      return "This join file has expired. Ask the gateway for a fresh one.";
  }
}

/** What the helper card displays for a valid document. The token value is never shown. */
export interface P2pJoinDisplay {
  gateway_id: string;
  attach_url: string;
  has_ca_pin: boolean;
  expires_at: number;
  expired: boolean;
  token_chars: string;
}

export function describeP2pJoin(doc: P2pJoinDoc, nowUnix: number): P2pJoinDisplay {
  return {
    gateway_id: doc.gateway_id,
    attach_url: doc.attach_url,
    has_ca_pin: doc.ca_sha256 !== null,
    expires_at: doc.expires_at,
    expired: nowUnix >= doc.expires_at,
    token_chars: `${doc.enrollment_token.length} characters, letters/digits/._- only`,
  };
}
