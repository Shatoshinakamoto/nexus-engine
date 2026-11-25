// src/lib/binaries.ts
/**
 * Inventory of bundled NEXUS binaries.
 * The data mirrors the manifest generated at build time (package-manifest.json).
 * For now we expose a static list; the UI can import this module to show version/status.
 */
export interface BinaryInfo {
  name: string;
  path: string;
  version: string;
  sha256: string;
  role: "proxy" | "runtime" | "gateway" | "helper";
  bundled: boolean;
}

export const BINARIES: BinaryInfo[] = [
  {
    name: "nexus-proxy",
    path: "/usr/local/bin/nexus-proxy",
    version: "0.9.0",
    sha256: "<placeholder-sha>",
    role: "proxy",
    bundled: true,
  },
  {
    name: "nexus-runtime",
    path: "/usr/local/bin/nexus-runtime",
    version: "0.9.0",
    sha256: "<placeholder-sha>",
    role: "runtime",
    bundled: true,
  },
  {
    name: "nexus-gateway",
    path: "/usr/local/bin/nexus-gateway",
    version: "0.9.0",
    sha256: "<placeholder-sha>",
    role: "gateway",
    bundled: true,
  },
];

export function getBinaryInfo(name: string): BinaryInfo | undefined {
  return BINARIES.find((b) => b.name === name);
}
