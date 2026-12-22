/**
 * File: claude-ui/src/lib/localConnectors.ts
 * Purpose: Local connectors (plan DEV-36): MCP servers NEXUS Desktop starts on this computer, the way Claude
 *          Desktop, LM Studio and AnythingLLM run `npx …` / `uvx …` servers. This file holds the presets (pinned
 *          versions of well-known servers), a quote-aware command-line splitter, the id helper and a light
 *          client-side check that mirrors the shell's (crate::mcp_stdio::check_local) so the form can explain a
 *          refusal before the person presses Save.
 * Inputs: what the person types (untrusted). Outputs: an argv array for localMcp.save; never a shell string.
 * Security: the shell is the authority. It refuses shells, sudo and inline code, asks in a native dialog showing
 *           every argument, and runs the program in bubblewrap on Linux (CWE-78, CWE-250, NIST AC-3). Presets pin
 *           exact versions (supply chain, NIST SP 800-161); OSV.dev showed no advisories for them on 2026-12-06.
 * Dependencies: none.
 */

export interface LocalPreset {
  id: string;
  name: string;
  /** argv; `{folder}` is replaced by the folder the person picks. */
  argv: string[];
  /** True when the preset needs a folder (shared writable with the program). */
  needsFolder?: boolean;
  /** Key variables the server reads, with a suggested key name. */
  keys?: { var: string; key: string }[];
  network: boolean;
  note: string;
  /** Licence of the server package (shown, not enforced). */
  licence: string;
}

/** How the shell isolates a local connector on this computer (`localMcp.list().isolation`). */
export type ConnectorIsolation = "bubblewrap" | "seatbelt" | "windows-job" | "windows-low-integrity" | "none";

/**
 * True when the isolation limits files and can switch the network off. Mirrors `Isolation::confines` in the shell
 * (claude-rust core/src/mcp_stdio.rs): a Windows Job Object and the low-integrity start do neither.
 * Security: the card says "network off" only where that is true (CWE-693, CWE-451).
 */
export function isolationConfines(iso: string): boolean {
  return iso === "bubblewrap" || iso === "seatbelt";
}

/** The hint next to the Network switch of the connector form. Pure (tests/local-connectors.test.ts). */
export function networkHint(network: boolean, iso: string): string {
  if (network) return "Needed to download npx / uvx packages the first time.";
  return isolationConfines(iso) ? "No network access inside the sandbox." : "Not blocked: this computer has no sandbox that can switch the network off.";
}

/** Pinned presets (versions checked on npm / PyPI 2026-12-06). */
export const LOCAL_PRESETS: LocalPreset[] = [
  { id: "filesystem", name: "Files", argv: ["npx", "-y", "@modelcontextprotocol/server-filesystem@2.4.2", "{folder}"], needsFolder: true, network: true, note: "Reads and edits files in one folder you share.", licence: "MIT / Apache-2.0" },
  { id: "memory", name: "Memory", argv: ["npx", "-y", "@modelcontextprotocol/server-memory@2.2.3"], network: true, note: "A small knowledge graph the model can keep notes in.", licence: "MIT / Apache-2.0" },
  { id: "sequential-thinking", name: "Sequential thinking", argv: ["npx", "-y", "@modelcontextprotocol/server-sequential-thinking@2.2.1"], network: true, note: "Step-by-step thinking tool.", licence: "MIT / Apache-2.0" },
  { id: "everything", name: "Everything (test server)", argv: ["npx", "-y", "@modelcontextprotocol/server-everything@2.4.1"], network: true, note: "The MCP test server: echo, add and sample tools.", licence: "MIT / Apache-2.0" },
  { id: "playwright", name: "Playwright browser", argv: ["npx", "-y", "@playwright/mcp@0.0.86", "--headless", "--isolated"], network: true, note: "Drives a headless browser. Needs a browser Playwright can find.", licence: "Apache-2.0" },
  { id: "context7", name: "Context7 docs", argv: ["npx", "-y", "@upstash/context7-mcp@4.9.6"], keys: [{ var: "CONTEXT7_API_KEY", key: "CONTEXT7_API_KEY" }], network: true, note: "Up-to-date library documentation. The key is optional; remove the key row to go without.", licence: "MIT" },
  { id: "fetch", name: "Fetch web pages", argv: ["uvx", "mcp-server-fetch==2026.12.5"], network: true, note: "Reads web pages as Markdown. Needs uv.", licence: "MIT" },
  { id: "git", name: "Git", argv: ["uvx", "mcp-server-git==2026.12.5", "--repository", "{folder}"], needsFolder: true, network: true, note: "Reads and changes one Git repository. Needs uv.", licence: "MIT" },
  { id: "time", name: "Time", argv: ["uvx", "mcp-server-time==2026.12.5"], network: true, note: "Current time and time-zone conversion. Needs uv.", licence: "MIT" },
];

/**
 * Splits a command line into arguments like a POSIX shell would for plain words: whitespace separates, '…' is
 * literal, "…" allows \" and \\, a backslash outside quotes escapes the next character. Nothing is expanded
 * ($VAR, globs, ~ and pipes stay plain text), and the result is never run through a shell.
 * @returns the arguments, or null when a quote is not closed.
 */
export function splitCommandLine(text: string): string[] | null {
  const out: string[] = [];
  let cur = "";
  let has = false;
  let q: "'" | '"' | null = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q === "'") {
      if (ch === "'") q = null;
      else cur += ch;
    } else if (q === '"') {
      if (ch === '"') q = null;
      else if (ch === "\\" && (text[i + 1] === '"' || text[i + 1] === "\\")) cur += text[++i];
      else cur += ch;
    } else if (ch === "'" || ch === '"') {
      q = ch;
      has = true;
    } else if (ch === "\\" && i + 1 < text.length) {
      cur += text[++i];
      has = true;
    } else if (/\s/.test(ch)) {
      if (has || cur) out.push(cur);
      cur = "";
      has = false;
    } else {
      cur += ch;
      has = true;
    }
  }
  if (q) return null;
  if (has || cur) out.push(cur);
  return out;
}

/** Joins arguments for display and editing, quoting the ones that need it (the reverse of splitCommandLine). */
export function joinCommandLine(argv: readonly string[]): string {
  return argv.map((a) => (a && /^[A-Za-z0-9_@%+=:,./\\-]+$/.test(a) ? a : `'${a.replace(/'/g, `'"'"'`)}'`)).join(" ");
}

/** A `stdio-` id from a display name, not in `taken`. */
export function localId(name: string, taken: readonly string[]): string {
  const base = `stdio-${name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 22) || "connector"}`;
  let id = base;
  for (let n = 2; taken.includes(id); n++) id = `${base}-${n}`.slice(0, 32);
  return id;
}

/** On Windows npx and npm are .cmd files, which a program must name with the extension. */
export function forPlatform(argv: readonly string[], platform: string): string[] {
  if (!/^win/i.test(platform) || !argv.length) return [...argv];
  const [first, ...rest] = argv;
  return [/^(npx|npm)$/i.test(first) ? `${first}.cmd` : first, ...rest];
}

/** The preset's argv with `{folder}` filled in. */
export function presetArgv(p: LocalPreset, folder: string, platform: string): string[] {
  return forPlatform(p.argv.map((a) => (a === "{folder}" ? folder : a)), platform);
}

const SHELLS = /^(bash|sh|zsh|dash|fish|pwsh|powershell|cmd|env|xargs|sudo|su|doas|runas|pkexec|gsudo)(\.exe)?$/i;
const INLINE_FLAGS = new Set(["-c", "-e", "--eval", "-Command", "/c", "/C"]);

/**
 * Why the shell will refuse this command line, or null when it looks acceptable (the shell checks again).
 */
export function localProblem(argv: readonly string[]): string | null {
  if (!argv.length || !argv[0].trim()) return "Type the command line, for example: npx -y @modelcontextprotocol/server-memory@2.2.3";
  if (argv.length > 32) return "At most 32 parts.";
  if (argv.some((a) => a.length > 512)) return "Each part may have at most 512 characters.";
  // eslint-disable-next-line no-control-regex
  if (argv.some((a) => /[\u0000-\u001f\u007f​-‏‪-‮⁦-⁩]/.test(a))) return "Remove control characters.";
  const base = (argv[0].split(/[\\/]/).pop() ?? "").toLowerCase();
  if (SHELLS.test(base)) return "Start the program directly: shells and sudo are not allowed.";
  const interp = /^python|^(node|deno|bun|perl|ruby|php)(\.exe)?$/.test(base);
  if (interp && argv.slice(1).some((a) => INLINE_FLAGS.has(a))) return "Inline code (-c / -e) is not allowed; run a script file instead.";
  return null;
}

/** True for an env variable the shell accepts for a key (mirrors crate::mcp_stdio). */
export function envVarAllowed(v: string): boolean {
  if (!/^[A-Z_][A-Z0-9_]{0,63}$/.test(v)) return false;
  const exact = ["PATH", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TMPDIR", "TEMP", "TMP", "NODE_OPTIONS", "NODE_PATH", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PERL5LIB", "RUBYOPT", "BASH_ENV", "ENV", "IFS", "SHELLOPTS"];
  return !exact.includes(v) && !/^(LD_|DYLD_|NPM_CONFIG_|UV_)/.test(v);
}
