/**
 * File: claude-ui/tests/community-publish.test.ts
 * Purpose: CSH-10 publish wizard helpers: form checks, request body (only known fields, consent sent only when given),
 *          review and pack answers, refusal sentences, IPFS status, and the bridge's allow-listed paths and bodies.
 * Security exercised: CWE-20 (allow-lists), CWE-150 (control characters in file names), CWE-532 (no found text in the
 *          review), CWE-915 (unknown body keys dropped), CWE-636 (a malformed review cannot lead to signing).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { EMPTY_FORM, parseIpfs, parsePacked, parseReview, publishBody, publishProblem, publishRefusal, type PublishForm } from "../src/lib/communityPublish";
import { resolveEndpoint, RUNTIME_ENDPOINTS } from "../src/shared/endpoints";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";
import { swarmChangeBody } from "../src/lib/desktopTasks";

const good: PublishForm = {
  ...EMPTY_FORM,
  source: "/data/sql-helper",
  kind: "skill",
  name: "sql-helper",
  title: "SQL helper",
  summary: "Writes careful SQL.",
  licence: "MIT",
};

describe("publish form", () => {
  it("accepts a complete form and explains what is missing", () => {
    assert.equal(publishProblem(good), null);
    assert.equal(publishProblem({ ...good, source: "C:\\work\\sql" }), null);
    const bad: [Partial<PublishForm>, RegExp][] = [
      [{ source: "" }, /folder/],
      [{ source: "docs/x" }, /full path/],
      [{ kind: "pickle" }, /kind/],
      [{ name: "SQL helper" }, /name/],
      [{ name: "a--b" }, /name/],
      [{ name: "a".repeat(65) }, /name/],
      [{ version: "1.0" }, /version/],
      [{ version: "01.0.0" }, /version/],
      [{ title: " " }, /title/],
      [{ summary: "x".repeat(501) }, /summary/],
      [{ licence: "" }, /licence/],
      [{ licence: "MIT; rm" }, /licence/],
      [{ pointerOnly: true }, /link/],
    ];
    for (const [change, why] of bad) assert.match(publishProblem({ ...good, ...change }) ?? "", why);
  });

  it("sends consent to clean only when it was given", () => {
    const review = publishBody(good, { dryRun: true });
    assert.equal(review.dry_run, true);
    assert.equal("apply_redaction" in review, false);
    assert.equal("tags" in review, false);
    const sign = publishBody({ ...good, tags: "sql, db ,", hybrid: true }, { dryRun: false, applyRedaction: true });
    assert.equal(sign.dry_run, false);
    assert.equal(sign.apply_redaction, true);
    assert.deepEqual(sign.tags, ["sql", "db"]);
    assert.equal(sign.hybrid, true);
  });
});

describe("publish answers", () => {
  const answer = {
    ok: true,
    package: "sql-helper-1.0.0",
    review: {
      dry_run: true,
      files: [{ path: "SKILL.md", bytes: 10 }],
      bytes: 10,
      contains_scripts: false,
      redaction: {
        removed: 3,
        files: [
          { path: "SKILL\u202e.md", removed: 3, findings: [{ line: 2, rule: "email" }, { line: 2, rule: "email" }, { line: 5, rule: "new_rule" }] },
        ],
        not_scanned: ["a.png", 7],
      },
    },
  };

  it("reads a review and groups findings", () => {
    const r = parseReview(answer)!;
    assert.deepEqual(r.findings, [
      { path: "SKILL.md", what: "line 2: e-mail address (2)" },
      { path: "SKILL.md", what: "line 5: personal detail" },
    ]);
    assert.equal(r.removed, 3);
    assert.deepEqual(r.notScanned, ["a.png"]);
  });

  it("caps long reviews and says how many are left", () => {
    const findings = Array.from({ length: 80 }, (_, i) => ({ line: i + 1, rule: "token" }));
    const r = parseReview({ ...answer, review: { ...answer.review, redaction: { removed: 80, files: [{ path: "a.md", removed: 80, findings }] } } })!;
    assert.equal(r.findings.length, 50);
    assert.equal(r.more, 30);
  });

  it("refuses answers that are not a review or a package", () => {
    for (const v of [null, 5, {}, { package: "x" }, { ...answer, review: { ...answer.review, dry_run: false } }, { ...answer, review: { ...answer.review, redaction: {} } }])
      assert.equal(parseReview(v), null);
    const cid = "bafkreifcf7j3ayrohui6g62ge63t2yoj4jvjoiofsjeqr7f5c27pmauxmq";
    assert.deepEqual(parsePacked({ package: "a-1.0.0", packed: { manifest_cid: cid, redacted: 2 } }), { package: "a-1.0.0", manifestCid: cid, removed: 2 });
    assert.equal(parsePacked({ package: "a", packed: { manifest_cid: "../x" } }), null);
  });

  it("puts refusals into plain words", () => {
    assert.match(publishRefusal("source_too_wide"), /home folder/);
    assert.match(publishRefusal("HTTP 422: secrets_in:title"), /title/);
    assert.match(publishRefusal("file_not_allowed:run.exe"), /run\.exe/);
    assert.equal(publishRefusal("something\u0007 new"), "something new");
    assert.equal(publishRefusal(undefined), "Unknown reason");
  });

  it("reads the IPFS status", () => {
    assert.equal(parseIpfs({}), null);
    assert.deepEqual(parseIpfs({ settings: { enabled: true, pinning_url: null, kubo_rpc: "http://127.0.0.1:5001" }, offline_mode: true, last: { state: "failed", error: "no_gateway" } }), {
      on: true,
      offline: true,
      canPin: true,
      last: "failed: no_gateway",
    });
  });
});

describe("publish bridge calls", () => {
  it("passes only known fields to fixed paths and asks first", () => {
    const p = resolveEndpoint(RUNTIME_ENDPOINTS as never, "sharePack", { ...publishBody(good, { dryRun: true }), key_dir: "/tmp/x", out: "/etc" }) as { path: string; body: Record<string, unknown> };
    assert.equal(p.path, "/v1/nexus/swarm/share/pack");
    assert.equal("key_dir" in p.body || "out" in p.body, false);
    assert.equal(p.body.source, "/data/sql-helper");
    for (const a of ["sharePack", "shareIpfsFetch", "shareIpfsPin"]) assert.ok((SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes(a), a);
    const s = resolveEndpoint(RUNTIME_ENDPOINTS as never, "swarmSettingsSet", swarmChangeBody("share_ipfs", true)) as { body: unknown };
    assert.deepEqual(s.body, { share_ipfs: true });
  });
});
