/**
 * File: claude-ui/src/lib/deepLink.ts
 * Purpose: NTI-96: the window-side check of a link the operating system opened NEXUS Desktop with (a clicked
 *          "Add to NEXUS" link). The shell already accepts only `nexus://add_mcp?...` links; this repeats the shape
 *          check before the link reaches the Local connectors review card.
 * Inputs: a "link" event from the shell (untrusted text from a web page).
 * Outputs: true when the link may be shown in the review card.
 * Security: allow-listed scheme and host, size cap (CWE-20, CWE-400). Reading the link never saves anything: the
 *           card calls localMcp.fromLink, and Save asks natively (NTI-37).
 * Dependencies: none.
 */

/** Largest link accepted (the shell's own cap for localMcp.fromLink). */
export const MAX_LINK_CHARS = 16 * 1024;

/** True for an add-MCP link the review card may read. */
export function isAddMcpLink(kind: unknown, link: unknown): link is string {
  if (kind !== "addMcp" || typeof link !== "string" || link.length > MAX_LINK_CHARS) return false;
  try {
    const u = new URL(link);
    // SECURITY: same allow-list as the shell's os_link_event: scheme, host and path fixed; no user, password,
    // port or fragment, so a look-alike link cannot smuggle another target (CWE-20).
    return (
      u.protocol === "nexus:" &&
      u.hostname === "add_mcp" &&
      (u.pathname === "" || u.pathname === "/") &&
      u.username === "" &&
      u.password === "" &&
      u.port === "" &&
      u.hash === ""
    );
  } catch {
    return false;
  }
}
