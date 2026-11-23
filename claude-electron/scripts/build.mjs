/**
 * File: claude-electron/scripts/build.mjs
 * Purpose: Builds the Electron app into `build/`: bundles the main process (`build/main.cjs`) and the preload
 *          script (`build/preload.cjs`) with esbuild, copies the shared interface from `../claude-ui/dist` to
 *          `build/ui/`, and writes `build/manifest.json` with the SHA-256 of every output file.
 * Usage: `npm run build` (type check first) or `node scripts/build.mjs`; run `npm run build:ui` before it when the
 *        shared interface changed. No flags; reads no environment variables.
 * Inputs: src/**, ../claude-ui/src/shared/** and bridge/** (bundled), ../claude-ui/dist/** (copied).
 * Outputs: build/ (git-ignored). Exit code 0 on success, 1 with a message on any failure.
 * Security:
 *  - `electron` stays external (provided by the runtime); every other import is bundled from the repository, so
 *    the shipped app loads no code from node_modules at run time (smaller attack surface, SLSA build integrity).
 *  - No source maps are emitted into the app (no source paths or comments shipped), no minification (readable for
 *    review); the preload is bundled for Chromium's sandbox, where only `electron` can be required.
 *  - Only regular files are copied from the UI build; symbolic links are refused, so the app:// folder cannot
 *    point outside itself (CWE-59).
 *  - The manifest's SHA-256 digests let a reviewer check that a packaged app holds exactly this build (NIST SI-7).
 * Dependencies: esbuild 0.28.2 (pinned in package-lock.json), node:fs, node:path, node:crypto.
 */

import { build } from "esbuild";
import { createHash } from "node:crypto";
import { cpSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "build");
const uiDist = resolve(root, "..", "claude-ui", "dist");

function fail(message) {
  process.stderr.write(`build: ${message}\n`);
  process.exit(1);
}

if (!existsSync(join(uiDist, "index.html"))) fail("../claude-ui/dist/index.html is missing. Run `npm run build:ui` first.");

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

const common = { bundle: true, format: "cjs", sourcemap: false, minify: false, legalComments: "eof", logLevel: "warning", external: ["electron"] };
try {
  await build({ ...common, entryPoints: [join(root, "src", "main", "main.ts")], outfile: join(out, "main.cjs"), platform: "node", target: "node24" });
  await build({ ...common, entryPoints: [join(root, "src", "preload.ts")], outfile: join(out, "preload.cjs"), platform: "browser", target: "chrome140" });
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}

// SECURITY: regular files and folders only; a symbolic link anywhere in the UI build stops the build (CWE-59).
cpSync(uiDist, join(out, "ui"), {
  recursive: true,
  filter(src) {
    const st = lstatSync(src);
    if (st.isSymbolicLink()) fail(`refusing the symbolic link ${relative(uiDist, src)} in the UI build`);
    return st.isFile() || st.isDirectory();
  },
});

/** Lists every file under `dir`, relative to `base`, sorted. */
function walk(dir, base = dir) {
  const files = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) files.push(...walk(full, base));
    else if (entry.isFile()) files.push(relative(base, full).split("\\").join("/"));
  }
  return files.sort();
}

const files = walk(out).filter((f) => f !== "manifest.json");
const manifest = {
  generated: new Date().toISOString(),
  files: Object.fromEntries(files.map((f) => [f, createHash("sha256").update(readFileSync(join(out, f))).digest("hex")])),
};
writeFileSync(join(out, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
process.stdout.write(`build: ${files.length} files in build/ (main.cjs, preload.cjs, ui/)\n`);
