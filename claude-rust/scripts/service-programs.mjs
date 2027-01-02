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
 * @returns {{name: string, pkg: string, why: string}[]} file name without ".exe", the cargo package that builds it, and
 *          what the app uses it for.
 */
export function servicePrograms(platform) {
  const list = [
    { name: "nexus-proxy", pkg: "nexus-proxy", why: "the proxy service" },
    { name: "nexus-runtime", pkg: "nexus-runtime", why: "the runtime service" },
    // The S2 sandbox's converter ships next to the runtime, which pins it from its own folder (mock audit MA-10).
    { name: "nexus-s2-converter", pkg: "nexus-runtime", why: "PyTorch files, for the runtime's sandbox" },
    // AUDIT-SEC-09: works on every system; without a sandbox it does its own reading checks and says what it left out.
    { name: "nexus-audit", pkg: "nexus-audit", why: "Develop › Quality, full project audit" },
  ];
  // NTI-78: Tools › Browser agent starts it. Not on Windows, where the browser agent does not run (the browser broker
  // needs the Unix DevTools pipe) and the app says so before it looks for the program.
  if (platform !== "win32") list.push({ name: "nexus-browse", pkg: "nexus-proxy", why: "Tools › Browser agent" });
  return list;
}
