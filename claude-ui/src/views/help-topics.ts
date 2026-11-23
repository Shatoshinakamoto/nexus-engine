/**
 * File: claude-ui/src/views/help-topics.ts
 * Purpose: The help topics bundled into the app (plan §5.7): the in-app basics page plus repository docs imported
 *          as text at build time, so Help works offline and shows exactly the docs of this release.
 * Inputs: Markdown files from this repository (trusted at build time, still rendered by the safe renderer).
 * Outputs: the topic list used by the Help view.
 * Security: files are bundled as plain strings (`?raw`) and rendered only as React text by lib/markdown.tsx, so
 *           nothing in a doc can run code (CWE-79). Research notes, reports and roadmaps are left out on purpose
 *           because they describe goals and would read as shipped features (plan §5.7).
 * Dependencies: Vite's `?raw` import (build time only).
 */

import gettingStarted from "../../../docs/user-guide/getting-started.md?raw";
import usingWithClients from "../../../docs/user-guide/using-with-clients.md?raw";
import deploymentAndSecurity from "../../../docs/user-guide/deployment-and-security.md?raw";
import nexusProxy from "../../../docs/features/nexus-proxy.md?raw";
import nexusPacker from "../../../docs/features/nexus-packer.md?raw";
import nexusAirlock from "../../../docs/features/nexus-airlock.md?raw";
import nexusStore from "../../../docs/features/nexus-store.md?raw";
import mcpGateway from "../../../docs/features/mcp-gateway.md?raw";
import nexusOllama from "../../../docs/features/nexus-ollama.md?raw";
import baselineRunner from "../../../docs/features/baseline-runner.md?raw";
import nexusRuntime from "../../../docs/features/nexus-runtime.md?raw";
import environmentVariables from "../../../docs/configuration/environment-variables.md?raw";
import mcpServers from "../../../docs/configuration/mcp-servers.md?raw";
import proxyCommand from "../../../docs/commands/nexus-proxy.md?raw";

export interface HelpTopic {
  id: string;
  group: "Start here" | "How NEXUS works" | "Reference";
  title: string;
  summary: string;
  /** Repository path, used to resolve links between topics. In-app pages use an `app/` path. */
  path: string;
  text: string;
  experimental?: boolean;
}

/** Short in-app guide to the desktop app itself. Plain English; kept in sync with the views it describes. */
const BASICS = `# Using NEXUS Desktop

NEXUS Desktop runs the NEXUS engine on this computer and gives you one place to chat, manage models and tools, and see what the engine saved you.

## The services

- **NEXUS Proxy** (port 11435) sits between your apps and Ollama. It packs prompts, keeps large tool output out of the prompt and remembers useful facts. Start it on **Home**.
- **Ollama** (port 11434) runs the models. NEXUS Desktop finds it when it is installed; it does not install it for you.
- **MCP Gateway** (port 11437) connects tool servers such as a filesystem or git server. Add them in **Tools › Toolkits**.
- **NEXUS Runtime** (port 11436) runs .nexus and .nxm models natively. It is **experimental**.

Every service listens on this computer only (127.0.0.1). Nothing on your network can reach them.

## Approvals

Before anything runs a tool, deletes data, changes safety settings or downloads a model, NEXUS Desktop asks you in a **system dialog**. Approvals never appear inside the app window, so a web page or a model reply cannot fake one. Each answer is written to **Activity**, and the log is hash-chained so changes to it can be detected.

## Keys

Keys such as a Hugging Face token are stored in your operating system's keychain. The app never shows them again and never writes them to its settings file. Add and remove them in **Settings › Keys**. In tool settings, refer to a key as \`\${secret:NAME}\`.

## Your data

Conversations, saved workflows and the savings ledger are encrypted on disk with a key from the keychain. Settings live in the app data folder shown in **Help › About**. Export them from **Settings › Backup**; exports never contain keys.

## Connect your other apps

Point any Ollama client at \`http://127.0.0.1:11435\`. See **Connect a client** in Help for ready-made snippets.

## Shortcuts

Press **Ctrl K** (⌘ K on a Mac) to search and run any command, and **?** for the full list of shortcuts.
`;

export const HELP_TOPICS: HelpTopic[] = [
  { id: "basics", group: "Start here", title: "Using NEXUS Desktop", summary: "Services, approvals, keys and your data", path: "app/basics.md", text: BASICS },
  { id: "getting-started", group: "Start here", title: "Getting started with the engine", summary: "Run the proxy and send a first request", path: "docs/user-guide/getting-started.md", text: gettingStarted },
  { id: "clients", group: "Start here", title: "Using NEXUS with other apps", summary: "Continue, Open WebUI, curl and SDKs", path: "docs/user-guide/using-with-clients.md", text: usingWithClients },
  { id: "deployment", group: "Start here", title: "Deployment and security", summary: "Network exposure, containers and hardening", path: "docs/user-guide/deployment-and-security.md", text: deploymentAndSecurity },
  { id: "proxy", group: "How NEXUS works", title: "NEXUS Proxy", summary: "The Ollama-compatible proxy and its routes", path: "docs/features/nexus-proxy.md", text: nexusProxy },
  { id: "packer", group: "How NEXUS works", title: "Context packer", summary: "How prompts are packed and cached", path: "docs/features/nexus-packer.md", text: nexusPacker },
  { id: "airlock", group: "How NEXUS works", title: "Data Airlock", summary: "Keeping large tool output out of prompts", path: "docs/features/nexus-airlock.md", text: nexusAirlock },
  { id: "store", group: "How NEXUS works", title: "State store", summary: "Memories, task graph and tool cards", path: "docs/features/nexus-store.md", text: nexusStore },
  { id: "gateway", group: "How NEXUS works", title: "MCP Gateway", summary: "Connecting MCP tool servers", path: "docs/features/mcp-gateway.md", text: mcpGateway },
  { id: "ollama", group: "How NEXUS works", title: "Ollama client", summary: "How the engine talks to Ollama", path: "docs/features/nexus-ollama.md", text: nexusOllama },
  { id: "baseline", group: "How NEXUS works", title: "Baseline runner", summary: "Measuring savings against plain Ollama", path: "docs/features/baseline-runner.md", text: baselineRunner },
  { id: "runtime", group: "How NEXUS works", title: "NEXUS Runtime", summary: "Native .nexus and .nxm execution", path: "docs/features/nexus-runtime.md", text: nexusRuntime, experimental: true },
  { id: "env", group: "Reference", title: "Environment variables", summary: "Every NEXUS_* setting", path: "docs/configuration/environment-variables.md", text: environmentVariables },
  { id: "mcp-servers", group: "Reference", title: "MCP server configuration", summary: "Server entries, policies and secrets", path: "docs/configuration/mcp-servers.md", text: mcpServers },
  { id: "proxy-command", group: "Reference", title: "nexus-proxy command", summary: "Command-line flags", path: "docs/commands/nexus-proxy.md", text: proxyCommand },
];

export function topicByPath(path: string): HelpTopic | undefined {
  return HELP_TOPICS.find((t) => t.path === path);
}
