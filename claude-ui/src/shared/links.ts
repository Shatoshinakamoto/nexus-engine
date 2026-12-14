/**
 * File: claude-ui/src/shared/links.ts
 * Purpose: The one list of web hosts NEXUS Desktop may open in the person's browser, and the links the app shows
 *          (documentation, the runtime validation report, downloads). claude-electron's main process checks every
 *          `app.openExternal` request with `isAllowedExternal`; claude-rust mirrors the list in
 *          `core/src/links.rs` with a parity test. The UI uses it only to decide whether to show a link.
 * Inputs: a URL string from a view, a model reply or a help page (untrusted).
 * Outputs: true/false, plus constant URLs.
 * Security:
 *  - https only, exact host match (no subdomain wildcard), no user info, no explicit port, at most 2,048
 *    characters, so a model reply cannot send the person to a look-alike or credential-phishing URL
 *    (CWE-601 open redirect, ASVS V5.1.5, plan section 4.6).
 *  - Parsing uses the WHATWG URL parser instead of a regular expression, so encoded tricks such as
 *    `https://github.com@evil.example` or `https://github.com.evil.example` are judged on the real host.
 * Dependencies: none (the URL class is built into browsers, Node and the Tauri webview).
 */

/**
 * Hosts the shell will open. Each entry, why it is here, and when it was added:
 *  - github.com: project source, releases, the validation report and issue reporting (2026-11-23, plan §5.7).
 *  - ollama.com: Ollama download page and model library (2026-11-23, Home and Models views).
 *  - huggingface.co: model pages shown in catalog search results (2026-11-23, Models view).
 *  - nodejs.org: Node.js download, needed by claude-rust to run the MCP gateway (2026-11-23, plan §4.9).
 *  - The 2026-12-07 quality-hub references (owner chose "Add the reference sites" on 2026-12-07, plan QAH-11): security,
 *    language and performance guides that Develop › Quality links to (audit_kit.rs REFS). Exact hosts only:
 *    owasp.org, cheatsheetseries.owasp.org, genai.owasp.org, cwe.mitre.org, csrc.nist.gov, nvd.nist.gov, www.cisa.gov, osv.dev, www.first.org, slsa.dev, rustsec.org, anssi-fr.github.io, doc.rust-lang.org, docs.rs, nnethercote.github.io, bheisler.github.io, go.dev, pkg.go.dev, docs.python.org, bandit.readthedocs.io, guides.rubyonrails.org, wiki.sei.cmu.edu, best.openssf.org, learn.microsoft.com, docs.oracle.com, support.apple.com, www.cisecurity.org, docs.github.com, www.shellcheck.net, www.brendangregg.com, perfwiki.github.io, sre.google, web.dev, catalog.ngc.nvidia.com (Discover "Search on NGC", NTI-130), www.kaggle.com (Discover "Open on Kaggle", NTI-123).
 * Changes need review by the project owner; keep the list as short as possible.
 */
export const EXTERNAL_HOSTS: readonly string[] = [
  "github.com",
  "ollama.com",
  "huggingface.co",
  "nodejs.org",
  "owasp.org",
  "cheatsheetseries.owasp.org",
  "genai.owasp.org",
  "cwe.mitre.org",
  "csrc.nist.gov",
  "nvd.nist.gov",
  "www.cisa.gov",
  "osv.dev",
  "www.first.org",
  "slsa.dev",
  "rustsec.org",
  "anssi-fr.github.io",
  "doc.rust-lang.org",
  "docs.rs",
  "nnethercote.github.io",
  "bheisler.github.io",
  "go.dev",
  "pkg.go.dev",
  "docs.python.org",
  "bandit.readthedocs.io",
  "guides.rubyonrails.org",
  "wiki.sei.cmu.edu",
  "best.openssf.org",
  "learn.microsoft.com",
  "docs.oracle.com",
  "support.apple.com",
  "www.cisecurity.org",
  "docs.github.com",
  "www.shellcheck.net",
  "www.brendangregg.com",
  "perfwiki.github.io",
  "sre.google",
  "web.dev",
  "catalog.ngc.nvidia.com",
  // NTI-123: Discover "Open on Kaggle" (search results link out; NEXUS downloads nothing from Kaggle).
  "www.kaggle.com",
];

/** Longest URL accepted for opening in the browser. */
export const MAX_EXTERNAL_URL = 2048;

/**
 * True when `raw` may be opened in the system browser.
 * @param raw untrusted URL text.
 * @returns false for anything that is not `https://<allow-listed host>/...` without credentials or a port.
 */
export function isAllowedExternal(raw: unknown): boolean {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_EXTERNAL_URL) return false;
  // SECURITY: control characters and spaces are refused before parsing; the URL parser would silently strip some
  // of them, which hides what the person is about to open (CWE-116).
  if (/[\u0000- \u007f]/.test(raw)) return false;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return false;
  }
  // SECURITY: https only, no embedded credentials, default port only, exact host match (CWE-601).
  if (url.protocol !== "https:" || url.username !== "" || url.password !== "" || url.port !== "") return false;
  return EXTERNAL_HOSTS.includes(url.hostname.toLowerCase());
}

const REPO = "https://github.com/Shatoshinakamoto/nexus-engine";

/** Links the app shows. All pass `isAllowedExternal` (checked by a unit test). */
export const LINKS = {
  repo: REPO,
  issues: `${REPO}/issues`,
  releases: `${REPO}/releases`,
  /** The latest full validation run of nexus-runtime (2026-11-21: 79 of 156 checks passed). */
  runtimeValidation: `${REPO}/blob/main/docs/reports/20261121-050658-validation-followup.md`,
  ollamaDownload: "https://ollama.com/download",
  ollamaSearch: "https://ollama.com/search",
  nodeDownload: "https://nodejs.org/en/download",
} as const;

/* ------------------------------------------------------------ nexus:// link handler (DR-50) */

export type NexusLinkAction = "fetch-metadata" | "download-model" | "open-local-file";

export interface NexusLinkProposal {
  action: NexusLinkAction;
  target: string;
  readOnlySummary: string;
  requiresApproval: true;
}

const NEXUS_LINK_ACTIONS: Readonly<Record<string, NexusLinkAction>> = {
  metadata: "fetch-metadata",
  download: "download-model",
  open: "open-local-file",
};

/**
 * `DR-50`: Parses an optional `nexus://` link into a single read-only action proposal.
 * Security: stays off until `handlerEnabled` is explicitly turned on in Settings; rejects
 * control characters, oversized URLs, traversal segments (`..`), and unknown actions (CWE-20, CWE-22).
 */
export function parseNexusLinkProposal(
  raw: unknown,
  handlerEnabled: boolean,
): { ok: true; proposal: NexusLinkProposal } | { ok: false; error: string } {
  if (!handlerEnabled) {
    return { ok: false, error: "The nexus:// link handler is off in Settings until enabled on purpose." };
  }
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_EXTERNAL_URL) {
    return { ok: false, error: "The nexus:// link is empty or exceeds the length limit." };
  }
  if (/[\u0000-\u001f\u007f]/.test(raw)) {
    return { ok: false, error: "The nexus:// link contains control characters." };
  }
  if (raw.includes("..") || /%2e/i.test(raw)) {
    return { ok: false, error: "The nexus:// link contains an unsafe path traversal segment." };
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, error: "Malformed nexus:// link." };
  }
  if (url.protocol !== "nexus:") {
    return { ok: false, error: "Only nexus:// links are handled here." };
  }
  const action = NEXUS_LINK_ACTIONS[url.hostname.toLowerCase()];
  if (!action) {
    return { ok: false, error: `Unsupported nexus:// action '${url.hostname}'.` };
  }
  const target = decodeURIComponent(url.pathname.replace(/^\/+/, "")).trim();
  if (!target || target.includes("..") || /[\u0000-\u001f\u007f]/.test(target)) {
    return { ok: false, error: "The nexus:// target is empty or contains an unsafe path segment." };
  }
  const verb = action === "fetch-metadata" ? "Fetch metadata for" : action === "download-model" ? "Download model" : "Open local file";
  return {
    ok: true,
    proposal: {
      action,
      target,
      readOnlySummary: `${verb} ${target}`,
      requiresApproval: true,
    },
  };
}

