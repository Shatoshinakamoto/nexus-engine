/**
 * File: claude-electron/src/main/ui-files.ts
 * Purpose: Serves the bundled interface (claude-ui's build, copied to `build/ui/`) for the privileged
 *          `app://nexus/` scheme. This file holds the pure parts: mapping a URL to a file inside the UI folder,
 *          the content type, and the security headers every response carries.
 * Inputs: request URLs from the app window (any page script can request any app:// URL).
 * Outputs: a file path inside the UI folder or null; response headers.
 * Security:
 *  - Only host `nexus`, only GET/HEAD, no query-dependent behaviour; the path is decoded once, `..` segments,
 *    backslashes, NUL and encoded separators are refused, and the resolved real path must stay inside the UI
 *    folder, so no other file on disk can be read through the scheme (CWE-22, CWE-59, CWE-23).
 *  - Content types come from a fixed extension list with `X-Content-Type-Options: nosniff`; unknown types are
 *    refused (CWE-430, CWE-79).
 *  - Every response sends the strict Content-Security-Policy as a header too, adding `frame-ancestors 'none'`
 *    (OWASP ASVS V14.4.3, CWE-1021), plus no-referrer, same-origin isolation headers and no caching.
 * Dependencies: node:fs, node:path, claude-ui shared/csp.ts.
 */

import { promises as fsp } from "node:fs";
import { extname, join, relative, resolve, sep, isAbsolute } from "node:path";
import { CATALOG_HOSTS } from "../../../claude-ui/src/shared/catalog.ts";
import { STRICT_CSP_HEADER } from "../../../claude-ui/src/shared/csp.ts";

export const APP_SCHEME = "app";
export const APP_HOST = "nexus";
export const APP_ORIGIN = `${APP_SCHEME}://${APP_HOST}`;
export const APP_ENTRY = `${APP_ORIGIN}/index.html`;

const TYPES: Readonly<Record<string, string>> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};

/** Headers on every app:// response. */
export function securityHeaders(contentType: string): Record<string, string> {
  return {
    "content-type": contentType,
    "content-security-policy": STRICT_CSP_HEADER,
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=(), usb=(), serial=(), hid=(), bluetooth=(), payment=()",
    "cache-control": "no-store",
  };
}

/** True when `url` is a page of this app (used by the IPC sender check and navigation guards). */
export function isAppUrl(url: string): boolean {
  try {
    const u = new URL(url);
    // Non-special schemes have an opaque origin in WHATWG URL, so compare protocol and host directly.
    return u.protocol === `${APP_SCHEME}:` && u.host === APP_HOST && u.username === "" && u.password === "" && u.port === "";
  } catch {
    return false;
  }
}

/**
 * Maps an app:// URL to a file inside `uiRoot`.
 * @returns the absolute path and content type, or null when the URL must be refused.
 */
export async function resolveUiFile(uiRoot: string, rawUrl: string): Promise<{ path: string; type: string } | null> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return null;
  }
  if (!isAppUrl(rawUrl)) return null;
  let pathname: string;
  try {
    pathname = decodeURIComponent(url.pathname);
  } catch {
    return null;
  }
  if (pathname === "/" || pathname === "") pathname = "/index.html";
  // SECURITY: refuse traversal and odd characters before touching the file system (CWE-22, CWE-23).
  if (pathname.includes("\0") || pathname.includes("\\") || pathname.split("/").some((seg) => seg === ".." || seg === ".")) return null;
  if (/%2f|%5c/i.test(url.pathname)) return null;
  const type = TYPES[extname(pathname).toLowerCase()];
  if (!type) return null;
  const root = resolve(uiRoot);
  const candidate = resolve(join(root, pathname));
  const rel = relative(root, candidate);
  if (rel.startsWith("..") || isAbsolute(rel)) return null;
  try {
    // SECURITY: the real path (symlinks resolved) must stay inside the UI folder too (CWE-59).
    const real = await fsp.realpath(candidate);
    const realRoot = await fsp.realpath(root);
    if (real !== realRoot && !real.startsWith(realRoot + sep)) return null;
    const st = await fsp.stat(real);
    if (!st.isFile()) return null;
    return { path: real, type };
  } catch {
    return null;
  }
}

/**
 * Requests the app window may make at all (checked in the session's onBeforeRequest as a second line behind the
 * CSP): the app's own files, blob: URLs it created (settings export) and data: images. Everything else, including
 * http(s), ws(s), file: and other schemes, is cancelled, so a compromised page cannot reach the network or local
 * services directly (CWE-918, CWE-200; NIST SC-7 boundary protection).
 * @param devtools true in development builds, where Chromium's own devtools:// pages are allowed.
 */
export function rendererRequestAllowed(url: string, devtools = false): boolean {
  if (isAppUrl(url)) return true;
  if (url.startsWith(`blob:${APP_ORIGIN}/`)) return true;
  if (url.startsWith("data:image/")) return true;
  return devtools && url.startsWith("devtools://");
}

/** A safe file name for a download the page started (no folders, no control characters, at most 100 characters). */
export function safeDownloadName(name: string): string {
  // SECURITY: path separators and reserved characters are replaced so a name cannot point outside the folder the
  // person picks in the save dialog (CWE-22).
  const cleaned = name.replace(/[\u0000-\u001f\u007f<>:"/\\|?*]+/g, "_").replace(/^\.+/, "").trim().slice(0, 100);
  return cleaned || "nexus-desktop-export.json";
}

const CATALOG_HOST_SET: ReadonlySet<string> = new Set(Object.values(CATALOG_HOSTS).flat());

/**
 * Requests the shell's own default session may make (catalog search through net.fetch): https to a catalog host on
 * the default port, nothing else. Chromium's background downloads (spell-check dictionaries and similar) are
 * cancelled by this, so the app contacts no server the person did not ask for (NIST SC-7, CWE-359).
 */
export function shellRequestAllowed(url: string): boolean {
  try {
    const u = new URL(url);
    return u.protocol === "https:" && u.port === "" && u.username === "" && u.password === "" && CATALOG_HOST_SET.has(u.hostname.toLowerCase());
  } catch {
    return false;
  }
}
