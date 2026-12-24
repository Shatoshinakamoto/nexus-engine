/**
 * File: claude-ui/src/lib/mcpRouting.ts
 * Purpose: Visual MCP tool routing (Peer Sandbox vs Local Host vs Hybrid), containment backend
 *          selection (Bubblewrap / Podman / Docker / VM / opt-in Direct), and dynamic sandbox
 *          template types (MCP-ROUTE-01..04, SBX-CLOUD-01; CCR-2, CCR-3, CCR-6).
 */

export type McpRouteMode = "peer-sandbox" | "local-host" | "hybrid";
export type ContainmentBackend = "bubblewrap" | "podman" | "docker" | "vm" | "direct";
export type SandboxTemplateKind = "language-runtime" | "docker-compose" | "podman-compose" | "kernel-microvm";

export const MCP_ROUTE_LABEL: Record<McpRouteMode, string> = {
  "peer-sandbox": "Peer Sandbox Only (remote, zero local access)",
  "local-host": "Local Host MCP Only (your installed tools)",
  hybrid: "Hybrid (Peer Sandbox + Approved Local MCP)",
};

export const CONTAINMENT_LABEL: Record<ContainmentBackend, string> = {
  bubblewrap: "Bubblewrap (bwrap namespace)",
  podman: "Podman (rootless container)",
  docker: "Docker (isolated container)",
  vm: "VM / microVM (kernel & OS audit lab)",
  direct: "Direct host (uncontained, opt-in only)",
};

export const SANDBOX_TEMPLATE_LABEL: Record<SandboxTemplateKind, string> = {
  "language-runtime": "Any Language Runtime (Replit/Vercel style)",
  "docker-compose": "Docker Compose Stack",
  "podman-compose": "Podman Compose Stack (rootless)",
  "kernel-microvm": "Kernel / OS microVM Lab",
};

export interface McpRoutingPolicy {
  routeMode: McpRouteMode;
  containment: ContainmentBackend;
  sandboxTemplate: SandboxTemplateKind;
  allowUncontainedDirect: boolean;
  approvedLocalTools: readonly string[];
}

export function defaultMcpRoutingPolicy(): McpRoutingPolicy {
  return {
    routeMode: "peer-sandbox",
    containment: "bubblewrap",
    sandboxTemplate: "language-runtime",
    allowUncontainedDirect: false,
    approvedLocalTools: [],
  };
}

/**
 * Validates whether a peer/model may invoke a local MCP tool under the active policy.
 */
export function authorizePeerLocalMcpCall(
  policy: McpRoutingPolicy,
  toolName: string,
): { ok: true } | { ok: false; reason: string } {
  const cleanTool = toolName.trim();
  if (!cleanTool) {
    return { ok: false, reason: "tool name is required" };
  }
  if (policy.routeMode === "peer-sandbox") {
    return {
      ok: false,
      reason: "MCP route is Peer Sandbox Only; local host MCP tools are disabled",
    };
  }
  if (policy.containment === "direct" && !policy.allowUncontainedDirect) {
    return {
      ok: false,
      reason: "uncontained Direct host MCP execution requires explicit opt-in",
    };
  }
  if (!policy.approvedLocalTools.includes(cleanTool)) {
    return {
      ok: false,
      reason: `local MCP tool '${cleanTool}' is not in approvedLocalTools`,
    };
  }
  return { ok: true };
}

export function formatMcpRouteBadge(policy: Pick<McpRoutingPolicy, "routeMode" | "containment" | "sandboxTemplate">): string {
  const route =
    policy.routeMode === "peer-sandbox"
      ? "Peer Sandbox"
      : policy.routeMode === "local-host"
        ? "Local Host MCP"
        : "Hybrid MCP";
  return `${route} · ${policy.containment} · ${policy.sandboxTemplate}`;
}
