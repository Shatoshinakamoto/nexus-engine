/**
 * File: claude-ui/src/lib/doclinks.ts
 * Purpose: Resolves a relative link inside a bundled help page (for example `../configuration/mcp-servers.md#keys`
 *          in `docs/user-guide/getting-started.md`) to a repository path, so the Help view can open the matching
 *          bundled topic, or offer the page on GitHub when it is not bundled.
 * Inputs: the current topic's repository path and the untrusted link target from Markdown.
 * Outputs: `{ path, anchor }` or null.
 * Security:
 *  - Targets must already match the renderer's allow-list pattern (letters, digits, `._~/#-`), so no scheme,
 *    query, backslash or space can appear (CWE-601, CWE-22).
 *  - `..` may not climb above the repository root; such links resolve to null and stay plain text (CWE-22).
 *  - Nothing is fetched: the result only selects a topic that was bundled at build time, or builds a github.com
 *    URL that the shell's link allow-list checks again.
 * Dependencies: ../shared/links.
 */

import { LINKS } from "../shared/links";

const TARGET = /^[A-Za-z0-9._~/#-]{1,500}$/;
const ANCHOR = /^[a-z0-9_-]{1,80}$/;

export interface DocLink {
  /** Repository-relative path without a leading slash, for example `docs/configuration/mcp-servers.md`. */
  path: string;
  /** Heading slug, or null. */
  anchor: string | null;
}

/**
 * @param fromPath repository path of the page that contains the link.
 * @param target the link target exactly as written in the Markdown.
 * @returns the resolved link, or null when the target is not allowed or leaves the repository.
 */
export function resolveDocLink(fromPath: string, target: string): DocLink | null {
  if (!TARGET.test(target)) return null;
  const hash = target.indexOf("#");
  const rawPath = hash === -1 ? target : target.slice(0, hash);
  const rawAnchor = hash === -1 ? "" : target.slice(hash + 1).toLowerCase();
  const anchor = ANCHOR.test(rawAnchor) ? rawAnchor : null;
  if (rawPath === "") return { path: fromPath, anchor };
  // A leading slash means "from the repository root", as on GitHub.
  const parts = rawPath.startsWith("/") ? [] : fromPath.split("/").slice(0, -1);
  for (const segment of rawPath.split("/")) {
    if (segment === "" || segment === ".") continue;
    if (segment === "..") {
      // SECURITY: never climb above the repository root (CWE-22).
      if (parts.length === 0) return null;
      parts.pop();
      continue;
    }
    parts.push(segment);
  }
  return parts.length === 0 ? null : { path: parts.join("/"), anchor };
}

/** The page on GitHub (main branch) for a resolved link that is not bundled in the app. */
export function githubUrl(link: DocLink): string {
  return `${LINKS.repo}/blob/main/${link.path}${link.anchor ? `#${link.anchor}` : ""}`;
}
