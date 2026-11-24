/**
 * File: claude-ui/vite.config.ts
 * Purpose: Builds the shared UI into `dist/` with relative asset paths so the same bundle loads from Electron's
 *          app:// protocol, Tauri's custom protocol and the preview server.
 * Security:
 *  - No source maps in production builds (no source disclosure in shipped apps).
 *  - The dev and preview servers bind to 127.0.0.1 only, on fixed ports with strictPort, so a busy port fails
 *    instead of silently moving (NIST SC-7).
 *  - The dev server may read files outside this folder only from `docs/` and `registry/` (bundled help pages and
 *    the toolkit registry), not the whole repository (least privilege; Vite's default deny list for `.env`,
 *    certificates and keys still applies) (CWE-200, CWE-22).
 *  - Content-Security-Policy: built pages get the strict policy below. The dev server alone gets a relaxed one,
 *    because React Fast Refresh injects an inline script and Vite injects CSS as <style> tags.
 *    SECURITY-WARNING: INSECURE — DEV ONLY. That policy is never written into `dist/`.
 */
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import { STRICT_CSP } from "./src/shared/csp.ts";

/** SECURITY-WARNING: INSECURE — DEV ONLY. Allows Vite's inline style tags, the Fast Refresh preamble and HMR. */
const DEV_CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self' ws://127.0.0.1:5173",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-src 'none'",
].join("; ");

/** Replaces the `__NEXUS_CSP__` placeholder in index.html with the policy for this build. */
function cspPlugin(): Plugin {
  return {
    name: "nexus-csp",
    transformIndexHtml(html, ctx) {
      const policy = ctx.server ? DEV_CSP : STRICT_CSP;
      if (!html.includes("__NEXUS_CSP__")) throw new Error("index.html lost its CSP placeholder");
      return html.replace("__NEXUS_CSP__", policy);
    },
  };
}

export default defineConfig({
  base: "./",
  plugins: [react(), cspPlugin()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    // Relative entries resolve against this folder (claude-ui/).
    fs: { strict: true, allow: [".", "../docs", "../registry"] },
  },
  preview: { host: "127.0.0.1", port: 4173, strictPort: true },
  build: {
    outDir: "dist",
    sourcemap: false,
    target: "es2022",
    chunkSizeWarningLimit: 900,
  },
});
