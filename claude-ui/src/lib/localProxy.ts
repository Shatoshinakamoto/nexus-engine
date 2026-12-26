/**
 * File: claude-ui/src/lib/localProxy.ts
 * Purpose: The address of the NEXUS proxy on this computer, for pages that show or copy it (the IDE / ADE page).
 *          One place decides it, so a page cannot fall back to a port where no NEXUS program listens.
 * Inputs: the proxy's address as the shell reported it, and the port saved in the desktop settings. Both may be
 *         missing while the page loads.
 * Outputs: an `http://127.0.0.1:PORT` address as text.
 * Trust boundary: the saved port comes from a file on disk, so it is checked again here (CWE-20).
 * Security: SECURITY: the fallback is always the loopback address, never another host (CWE-923, NIST SC-7).
 * Dependencies: shared/config.ts (the default port, the same value the Rust core uses).
 */

import { defaultConfig } from "../shared/config";

/**
 * Give the address of the local proxy.
 *
 * @param reportedUrl - the address in the shell's service list, when the list is loaded.
 * @param savedPort - `config.services.proxy.port`, when the settings are loaded.
 * @returns the reported address, else the saved port on 127.0.0.1, else the default port on 127.0.0.1.
 */
export function localProxyAddress(reportedUrl: string | undefined, savedPort: number | undefined): string {
  if (reportedUrl) return reportedUrl;
  const saved = Number.isInteger(savedPort) && Number(savedPort) >= 1 && Number(savedPort) <= 65535;
  return `http://127.0.0.1:${saved ? savedPort : defaultConfig().services.proxy.port}`;
}
