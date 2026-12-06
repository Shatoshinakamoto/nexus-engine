/**
 * File: claude-ui/tests/more-connections.test.ts
 * Purpose: Checks the 2026-12-06 additions (owner: "connections other software like Antigravity, AnythingLLM and
 *          LM Studio support, and open source GitHub alternatives"): local model server presets stay on this
 *          computer, the address rule per kind, repository names for GitHub / GitLab / Codeberg / Gitea, and the
 *          connectors that other apps also offer.
 * Security: malicious inputs: traversal in repository names, public http addresses, odd hosts (CWE-22, CWE-319,
 *           CWE-918).
 * Dependencies: node:test.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { LOCAL_SERVERS } from "../src/lib/localServers";
import { CONNECTORS } from "../src/lib/connectorCatalog";
import { normalizeRepo, repoHostLabel } from "../src/lib/develop";
import { addressAllowed } from "../src/views/Connections";

describe("local model servers", () => {
  it("are on this computer, unique and include LM Studio and AnythingLLM", () => {
    assert.equal(new Set(LOCAL_SERVERS.map((p) => p.id)).size, LOCAL_SERVERS.length);
    for (const p of LOCAL_SERVERS) assert.match(p.baseUrl, /^http:\/\/127\.0\.0\.1:\d{2,5}\/[\w/]+$/, p.id);
    for (const id of ["lmstudio", "anythingllm", "llamacpp", "jan", "ollama"]) assert.ok(LOCAL_SERVERS.some((p) => p.id === id), id);
  });
  it("only the local kind may use plain http", () => {
    assert.ok(addressAllowed("local", "http://127.0.0.1:1234/v1"));
    assert.ok(!addressAllowed("openai", "http://api.example.com/v1"));
    assert.ok(addressAllowed("gitea", "https://git.example.org"));
    assert.ok(!addressAllowed("mcp", "http://mcp.example.com"));
  });
});

describe("repositories on GitHub and its alternatives", () => {
  it("normalises pasted names", () => {
    assert.equal(normalizeRepo("https://github.com/rust-lang/rust.git"), "rust-lang/rust");
    assert.equal(normalizeRepo("https://Codeberg.org/forgejo/forgejo/"), "codeberg.org/forgejo/forgejo");
    assert.equal(normalizeRepo("gitlab.com/group/sub/project"), "gitlab.com/group/sub/project");
    assert.equal(normalizeRepo("git.example.org:3000/me/app"), "git.example.org:3000/me/app");
  });
  it("refuses traversal and odd names", () => {
    for (const bad of ["../../etc", "codeberg.org/one", "codeberg.org/a/..", "gitlab.com/a/b?x=1", "bad host.org/a/b", "o/n/extra", "x.org/a/b/c/d/e/f/g"]) assert.equal(normalizeRepo(bad), null, bad);
  });
  it("labels the host", () => {
    assert.equal(repoHostLabel("o/n"), "GitHub");
    assert.equal(repoHostLabel("codeberg.org/a/b"), "Codeberg (Forgejo)");
    assert.equal(repoHostLabel("git.example.org/a/b"), "git.example.org");
  });
});

describe("connectors other apps offer", () => {
  it("lists Antigravity's and LM Studio's examples and stays https", () => {
    const also = (app: string) => CONNECTORS.filter((c) => c.alsoIn?.includes(app)).map((c) => c.id);
    for (const id of ["neon", "netlify", "heroku", "supabase", "linear", "notion", "github", "google-developer-knowledge"]) assert.ok(also("Antigravity").includes(id), id);
    for (const id of ["linear", "notion", "atlassian", "sentry"]) assert.ok(also("LM Studio").includes(id), id);
    assert.equal(new Set(CONNECTORS.map((c) => c.id)).size, CONNECTORS.length);
    for (const c of CONNECTORS) if (c.url) assert.equal(new URL(c.url).protocol, "https:", c.id);
    assert.ok(CONNECTORS.length >= 55);
  });
});
