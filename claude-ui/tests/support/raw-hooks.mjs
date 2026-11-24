/**
 * File: claude-ui/tests/support/raw-hooks.mjs
 * Purpose: Node module-customization hooks that give unit tests Vite's `?raw` import (a file's text as the default
 *          export), so modules such as src/views/help-topics.ts load under `tsx --test` exactly as they do in a build.
 * Inputs:  import specifiers ending in `?raw` from the modules under test (this repository's own source).
 * Outputs: an ES module whose default export is the file's UTF-8 text.
 * Security: test-only (never bundled). Only `file:` URLs inside this repository are served, so a test cannot be
 *           tricked into reading files elsewhere on the machine (CWE-22). The text is exported with JSON.stringify,
 *           never evaluated (CWE-94).
 * Dependencies: node:fs, node:url (Node 22 `module.register` hooks API).
 */

import { readFile } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";

const SUFFIX = "?raw";
// The repository root: claude-ui/tests/support → ../../..
const REPO_ROOT = fileURLToPath(new URL("../../../", import.meta.url));

/** Resolves `x?raw` relative to the importing module and keeps the suffix so `load` can recognise it. */
export async function resolve(specifier, context, nextResolve) {
  if (!specifier.endsWith(SUFFIX)) return nextResolve(specifier, context);
  const target = new URL(specifier.slice(0, -SUFFIX.length), context.parentURL);
  // SECURITY: only files inside the repository may be read (CWE-22).
  if (target.protocol !== "file:" || !fileURLToPath(target).startsWith(REPO_ROOT)) {
    throw new Error(`?raw import outside the repository: ${specifier}`);
  }
  return { url: `${pathToFileURL(fileURLToPath(target)).href}${SUFFIX}`, shortCircuit: true };
}

/** Loads a `?raw` URL as `export default "<file text>"`. */
export async function load(url, context, nextLoad) {
  if (!url.endsWith(SUFFIX)) return nextLoad(url, context);
  const text = await readFile(new URL(url.slice(0, -SUFFIX.length)), "utf8");
  return { format: "module", source: `export default ${JSON.stringify(text)};`, shortCircuit: true };
}
