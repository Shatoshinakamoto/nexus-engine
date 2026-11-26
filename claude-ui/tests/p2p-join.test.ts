/**
 * File: claude-ui/tests/p2p-join.test.ts
 * Purpose: Tests for the local `.p2pjoin` document parser (shared/p2p-join.ts) that powers the
 *          Connections "Join file helper". The same inputs and answers are replayed against the
 *          Rust mirror (`claude-rust/core/src/p2p_join.rs`) by `claude-rust/core/tests/parity.rs`,
 *          so these tests fix the TypeScript side of that lockstep.
 * Security: hostile inputs — duplicates, prototype-shaped keys, private addresses, bad pins — must
 *           be refused with the node parser's stable codes (CWE-918, CWE-20).
 * Dependencies: node:test; ../src/shared/p2p-join.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  P2PJOIN_MAX_BYTES,
  describeP2pJoin,
  parseP2pJoin,
  p2pJoinErrorText,
  validPublicHttpsUrl,
} from "../src/shared/p2p-join";

const NOW = 1_800_000_100;
const GID = "fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef";
const TOKEN = "tok-0123456789abcdefABCDEF-0123456789abcdef";
const VALID = JSON.stringify({
  version: 1,
  gateway_id: GID,
  attach_url: "https://gw.example.net/attach",
  enrollment_token: TOKEN,
  ca_sha256: null,
  expires_at: NOW + 3600,
});

describe("parseP2pJoin", () => {
  it("accepts a well-formed document and describes it without the token", () => {
    const r = parseP2pJoin(VALID, NOW, false);
    assert.equal(r.ok, true);
    if (!r.ok) return;
    assert.equal(r.doc.gateway_id, GID);
    assert.equal(r.doc.attach_url, "https://gw.example.net/attach");
    assert.equal(r.doc.ca_sha256, null);
    const d = describeP2pJoin(r.doc, NOW);
    assert.equal(d.has_ca_pin, false);
    assert.equal(d.expired, false);
    assert.equal(d.token_chars, `${TOKEN.length} characters, letters/digits/._- only`);
    assert.ok(!JSON.stringify(d).includes(TOKEN), "the enrollment token must never appear in a display string");
  });

  it("accepts wss:// attach urls and optional ca pins", () => {
    const wss = parseP2pJoin(VALID.replace("https://gw", "wss://gw"), NOW, false);
    assert.ok(wss.ok);
    const pinned = parseP2pJoin(VALID.replace('"ca_sha256":null', `"ca_sha256":"${"a1".repeat(32)}"`), NOW, false);
    assert.ok(pinned.ok);
    if (pinned.ok) assert.equal(pinned.doc.ca_sha256, "a1".repeat(32));
    const emptyPin = parseP2pJoin(VALID.replace('"ca_sha256":null', '"ca_sha256":""'), NOW, false);
    assert.ok(emptyPin.ok);
  });

  it("refuses every malformed shape with the node parser's codes", () => {
    const cases: [unknown, string][] = [
      ["", "join_too_large"],
      ["x".repeat(P2PJOIN_MAX_BYTES + 1), "join_too_large"],
      ["not json", "join_bad_json"],
      ['{"version":1,"version":1,"gateway_id":"' + GID + '","attach_url":"https://gw.example.net","enrollment_token":"' + TOKEN + '","expires_at":' + (NOW + 1) + "}", "join_bad_json"],
      [VALID.replace('"version":1', '"version":2'), "join_unsupported_version"],
      [VALID.replace('"version":1', '"version":1.0'), "join_unsupported_version"],
      [VALID.replace('"version":1', '"version":"1"'), "join_unsupported_version"],
      [VALID.replace(GID, GID.toUpperCase()), "join_bad_gateway_id"],
      [VALID.replace(GID, GID.slice(0, 39)), "join_bad_gateway_id"],
      [VALID.replace("https://gw.example.net", "http://gw.example.net"), "join_bad_attach_url"],
      [VALID.replace("https://gw.example.net", "https://127.0.0.1:11435"), "join_bad_attach_url"],
      [VALID.replace("https://gw.example.net", "https://localhost:443"), "join_bad_attach_url"],
      [VALID.replace("https://gw.example.net", "https://192.168.1.10"), "join_bad_attach_url"],
      [VALID.replace("https://gw.example.net", "https://169.254.1.9"), "join_bad_attach_url"],
      [VALID.replace("https://gw.example.net", "https://100.64.0.10"), "join_bad_attach_url"],
      [VALID.replace("https://gw.example.net", "https://[::1]/attach"), "join_bad_attach_url"],
      [VALID.replace("https://gw.example.net", "https://user:pass@gw.example.net"), "join_bad_attach_url"],
      [VALID.replace(TOKEN, "short"), "join_bad_token"],
      [VALID.replace('"ca_sha256":null', '"ca_sha256":"abc"'), "join_bad_ca_sha256"],
      [VALID.replace(String(NOW + 3600), '"soon"'), "join_bad_expiry"],
      [VALID.replace(String(NOW + 3600), String(NOW - 1)), "join_expired"],
      [VALID.replace(String(NOW + 3600), String(NOW)), "join_expired"],
    ];
    for (const [raw, code] of cases) {
      const r = parseP2pJoin(raw, NOW, false);
      assert.equal(r.ok, false, `expected refusal of ${String(raw).slice(0, 60)}`);
      if (!r.ok) {
        assert.equal(r.code, code, `${String(raw).slice(0, 60)} -> ${r.code}`);
        assert.ok(p2pJoinErrorText(r.code).length > 10);
      }
    }
  });

  it("allows loopback attach urls only with the dev flag, like the node parser", () => {
    const loopback = VALID.replace("https://gw.example.net", "https://127.0.0.1:11435");
    assert.equal(parseP2pJoin(loopback, NOW, false).ok, false);
    assert.equal(parseP2pJoin(loopback, NOW, true).ok, true);
  });
});

describe("validPublicHttpsUrl", () => {
  it("mirrors the node parser's SSRF rules", () => {
    assert.equal(validPublicHttpsUrl("https://gw.example.net/attach", false), "https://gw.example.net/attach");
    assert.equal(validPublicHttpsUrl("https://198.18.0.5/x", false), null, "benchmark range");
    assert.equal(validPublicHttpsUrl("https://10.0.0.1/x", false), null, "private range");
    assert.equal(validPublicHttpsUrl("https://gw.example.net", true), "https://gw.example.net", "dev flag allows private");
    assert.equal(validPublicHttpsUrl("https://01.2.3.4/x", false), null, "leading zero octet is not an IP and a dotted-quad must not pass as a domain");
    assert.equal(validPublicHttpsUrl("https://999.1.1.1/x", false), null, "dotted-quad-shaped host that is not an IP is refused");
    assert.equal(validPublicHttpsUrl("ftp://gw.example.net", false), null);
    assert.equal(validPublicHttpsUrl("https://gw.example.net#frag", false), null);
  });
});
