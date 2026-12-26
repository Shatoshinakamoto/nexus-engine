#!/usr/bin/env node
/**
 * Replaces the installed Windows NEXUS Desktop build with a newly packaged NSIS installer,
 * warns if sibling/stale installs exist under %LOCALAPPDATA%, and verifies the installed
 * `nexus-runtime.exe --version` matches the built commit ID (NED-01, CCR-4).
 */
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const PRIMARY_DIR = "NEXUS Desktop";

/**
 * Returns sibling directories in `localAppData` that look like stale/alternate NEXUS Desktop installs.
 * @param {string[]} entries directory names inside localAppData
 * @param {string} primaryName expected active install folder name
 * @returns {string[]}
 */
export function findStaleInstalls(entries, primaryName = PRIMARY_DIR) {
  return entries.filter((name) => {
    if (name === primaryName) return false;
    const lower = name.toLowerCase();
    return (
      lower.startsWith("nexus desktop") ||
      lower.startsWith("dev.nexusengine.")
    );
  });
}

/**
 * Verifies that `versionOutput` contains the expected 12-char commit prefix.
 * @param {string} versionOutput stdout of `nexus-runtime.exe --version`
 * @param {string} commit full or short git SHA from package-manifest.json
 * @returns {boolean}
 */
export function matchesBuildId(versionOutput, commit) {
  const short = (commit || "").trim().slice(0, 12);
  return short.length >= 7 && versionOutput.includes(short);
}

function main() {
  const args = process.argv.slice(2);
  const get = (flag) => {
    const i = args.indexOf(flag);
    return i >= 0 ? args[i + 1] : undefined;
  };
  const outDir = resolve(get("--out") || ".");
  const manifestPath = join(outDir, "package-manifest.json");
  if (!existsSync(manifestPath)) {
    console.error(`Missing manifest: ${manifestPath}`);
    process.exit(1);
  }
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const nsis = (manifest.installers || []).find((i) => i.type === "nsis");
  if (!nsis) {
    console.error("No NSIS installer entry in package-manifest.json");
    process.exit(1);
  }
  const installerPath = join(outDir, nsis.file);
  const localAppData = process.env.LOCALAPPDATA;
  if (!localAppData) {
    console.error("LOCALAPPDATA is not set");
    process.exit(1);
  }

  const stale = findStaleInstalls(readdirSync(localAppData));
  if (stale.length > 0) {
    console.warn(`WARNING: sibling/stale NEXUS install folders found in ${localAppData}: ${stale.join(", ")}`);
  }

  const installRes = spawnSync(installerPath, ["/S"], { stdio: "inherit" });
  if (installRes.status !== 0) {
    console.error(`Installer exited with ${installRes.status}`);
    process.exit(1);
  }

  const runtimeExe = join(localAppData, PRIMARY_DIR, "bin", "nexus-runtime.exe");
  const verRes = spawnSync(runtimeExe, ["--version"], { encoding: "utf8" });
  const out = `${verRes.stdout || ""}${verRes.stderr || ""}`.trim();
  console.log(`Installed version: ${out}`);
  if (!matchesBuildId(out, manifest.commit)) {
    console.error(`Build ID mismatch: expected ${manifest.commit.slice(0, 12)} in "${out}"`);
    process.exit(1);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
