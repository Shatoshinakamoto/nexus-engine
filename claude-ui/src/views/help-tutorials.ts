/**
 * File: claude-ui/src/views/help-tutorials.ts
 * Purpose: Plain-English summaries for bundled Help topics (`UIP-10` dual-mode reading) and Interactive
 *          Step-by-Step Desktop Tutorials ported from NEXUS Studio (`deprecated/nexus-desktop`).
 * Inputs: static instructional data and persistent completion state in `localStorage`.
 * Outputs: `PLAIN_ENGLISH_SUMMARIES` and `INTERACTIVE_TUTORIALS`.
 * Security: static plain text only (no HTML, CWE-79); `localStorage` holds only completed tutorial step IDs.
 */

import type { ViewId } from "../lib/store";

export interface PlainSummary {
  tldr: string;
  takeaways: string[];
}

export const PLAIN_ENGLISH_SUMMARIES: Record<string, PlainSummary> = {
  basics: {
    tldr: "NEXUS Desktop runs four local programs on 127.0.0.1: Proxy (11435), Ollama (11434), MCP Gateway (11437), and experimental Runtime (11436). Sensitive actions always pop an OS approval dialog and log to a tamper-evident SHA-256 chain.",
    takeaways: [
      "Keys live inside your OS keychain, referenced by ${secret:NAME} rather than plaintext JSON.",
      "Your conversations and workflows are AES-256-GCM encrypted before touching disk.",
      "Nothing leaves your machine unless you turn off Offline Mode or add a remote connection.",
    ],
  },
  "getting-started": {
    tldr: "Start NEXUS Proxy on Home, keep Ollama running locally, and open Chat or point any OpenAI/Ollama client at http://127.0.0.1:11435.",
    takeaways: [
      "Prompts pass through the 5-stage Context Packer before hitting the model.",
      "Every reply shows an honest token-savings receipt you can inspect step-by-step.",
    ],
  },
  clients: {
    tldr: "Drop http://127.0.0.1:11435 (or /v1 for OpenAI SDKs) into Continue, Open WebUI, LangChain, LlamaIndex, or curl with zero code rewrites.",
    takeaways: [
      "Localhost binding protects your machine from external LAN scans.",
      "Use Settings › Keys for remote P2P-AI gateways instead of exposing the local proxy.",
    ],
  },
};

export interface InteractiveTutorial {
  id: string;
  title: string;
  goal: string;
  targetView: ViewId;
  steps: string[];
}

export const INTERACTIVE_TUTORIALS: InteractiveTutorial[] = [
  {
    id: "tut-first-chat",
    title: "1. First Local Chat & 5-Stage Pipeline X-Ray",
    goal: "Send a chat turn, inspect its Context Packer receipt, and view the 5-stage flow SVG.",
    targetView: "chat",
    steps: [
      "Ensure NEXUS Proxy is running on Home.",
      "Open Chat, pick a mode preset on the Quick 4-Mode bar, and send a question.",
      "Click Inspect on the reply receipt and switch to the 5-Stage pipeline tab.",
    ],
  },
  {
    id: "tut-models-fit",
    title: "2. Model Tags, Safety Classes & Live Fit Check",
    goal: "Inspect local model files and verify .nexus/.nxm Merkle roots.",
    targetView: "models",
    steps: [
      "Open Models › On this computer and filter by format or task group.",
      "Start NEXUS Runtime and click Fit & Card on a model file to run Live fit check.",
      "Switch to Backends & Stores to see the engines, and the formats and capabilities the runtime knows.",
    ],
  },
  {
    id: "tut-mcp-toolkits",
    title: "3. Safe MCP Tool Routing & Custom Toolkit Import",
    goal: "Test tool routing with zero execution and import or stage a custom MCP server.",
    targetView: "tools",
    steps: [
      "Open Tools › Why these tools? and route a sample prompt like 'read config file'.",
      "Open Toolkits and inspect the Custom Multi-Runtime MCP Builder or .nxmcp.json importer.",
      "Check Activity afterwards to verify sensitive changes prompt natively and record to the hash chain.",
    ],
  },
  {
    id: "tut-nxm-compose",
    title: "4. Compose .nxm v2.1 Multi-Modal Bundles & Provenance",
    goal: "Assemble a linked/packed container and record an inherited-licence provenance entry.",
    targetView: "models",
    steps: [
      "Open Models › Model Workshop and test a conversion recipe or live job.",
      "Switch to Compose .nxm v2.1 and select compatible local components.",
      "Switch to Provenance & License and record a ProductionRecordV1 entry.",
    ],
  },
  {
    id: "tut-fourth-mode",
    title: "5. Fourth Mode Shared-Trunk Slicing & Cortical Heatmap",
    goal: "Compare Shared-Trunk vs. Naive M×#B RAM usage and run an incremental sweep step.",
    targetView: "fourth",
    steps: [
      "Open Fourth mode and review the Shared-Trunk vs. Naive RAM SVG gauge.",
      "Pick a context preset (e.g. 10M tokens) and click Preview decision.",
      "Click Step sweep to light up cortical slices and generate an nxcert_ certificate.",
    ],
  },
  {
    id: "tut-quorums",
    title: "6. Quorum Deliberation & Safeguards Policy Dry-Run",
    goal: "Simulate a veto vote on a custom quorum topology and see what a stored safeguard rule answers, without changing a switch.",
    targetView: "runtime",
    steps: [
      "Open Runtime › Quorums, switch between Clean and Adversarial presets, and click Simulate a vote.",
      "Open Quorum designer & .nxquorum.json to customize seat weights or VETO powers.",
      "Switch to Safeguards and run the Dry-Run Policy Evaluator to see the answer and its nxguard_ receipt. The answer blocks nothing by itself.",
    ],
  },
  {
    id: "tut-offline-audit",
    title: "7. Offline Privacy Lock & Tamper-Evident Audit Check",
    goal: "Confirm Offline Mode stops outbound traffic and verify the SHA-256 audit log chain.",
    targetView: "activity",
    steps: [
      "Confirm the green Offline pill is active in the top bar (no telemetry is ever sent).",
      "Open Activity and click Check the log to verify every SHA-256 chain link.",
      "Open Settings › Appearance to test WCAG 2.2 AA accents and text scale.",
    ],
  },
];
