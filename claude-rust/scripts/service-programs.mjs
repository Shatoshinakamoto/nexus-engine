/**
 * File: claude-rust/scripts/service-programs.mjs
 * Purpose: Says which programs of the engine an installer of NEXUS Desktop carries in its bin/ folder (used by
 *          package.mjs with --services).
 * Inputs: the platform. Outputs: a list of {name, pkg, why}; package.mjs checks and copies each one.
 * Security: a fixed list of names (CWE-73, NIST CM-7): what is not on it is never bundled. A program that cannot work
 *           on a system is left out there, so the installer holds nothing that only fails.
 * Dependencies: none.
 */

/**
 * The programs from the --services folder for one platform.
 * @param {string} platform process.platform: "win32", "linux", "darwin".
 * @returns {{name: string, pkg: string, why: string, feature?: string}[]} file name without ".exe", the cargo package
 *          that builds it, what the app uses it for, and the cargo feature it is built with (when it needs one).
 */
export function servicePrograms(platform) {
  const list = [
    { name: "nexus-proxy", pkg: "nexus-proxy", why: "the proxy service" },
    { name: "nexus-runtime", pkg: "nexus-runtime", why: "the runtime service" },
    // The S2 sandbox's converter ships next to the runtime, which pins it from its own folder (mock audit MA-10).
    { name: "nexus-s2-converter", pkg: "nexus-runtime", why: "PyTorch files, for the runtime's sandbox" },
  ];
  // NTI-159: the runtime, `nexus-catdb` and `nexus-sitelearn` look for this helper beside themselves (never on PATH) to
  // turn office files, PDFs and e-books into Markdown. Until 2027-01-02 no installer had it, so an installed NEXUS
  // refused every such file with `docconv-unavailable`.
  // SECURITY: the parsers run only in this separate, locked-down program (CWE-400, NIST SC-39). Not on macOS, which has
  //           no isolation for it yet: there the helper refuses these files itself, so shipping it would add nothing.
  if (platform === "linux" || platform === "win32") {
    list.push({ name: "nexus-docconv", pkg: "nexus-runtime", feature: "docconv", why: "office files and PDFs to Markdown" });
  }
  // NTI-78: Tools › Browser agent starts it. Not on Windows, where the browser agent does not run (the browser broker
  // needs the Unix DevTools pipe) and the app says so before it looks for the program.
  if (platform !== "win32") list.push({ name: "nexus-browse", pkg: "nexus-proxy", why: "Tools › Browser agent" });
  return list;
}

/**
 * The command that builds every program of {@link servicePrograms}; shown when one is missing.
 * @param {string} platform process.platform.
 * @returns {string} one cargo command line, for a person to copy (it is never run from here).
 */
export function buildCommand(platform) {
  const list = servicePrograms(platform);
  const pkgs = [...new Set(list.map((p) => p.pkg))].map((p) => `-p ${p}`).join(" ");
  const features = list.filter((p) => p.feature).map((p) => `${p.pkg}/${p.feature}`);
  return `cargo build --release --locked ${pkgs}${features.length > 0 ? ` --features ${features.join(",")}` : ""}`;
}
