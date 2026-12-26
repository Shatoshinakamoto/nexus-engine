/**
 * File: claude-ui/src/lib/mcpRouting.ts
 * Purpose: Rules for where an MCP tool may run (peer sandbox, this computer, or both) and what must confine it
 *          (MCP-ROUTE-01..05, SBX-CLOUD-01; CCR-2, CCR-3, CCR-6).
 * Status: NOT CONNECTED. No page, tool call or service uses these rules, so nothing in the app may show their result
 *         as if it were in force. Today an MCP gateway server runs on this computer without a sandbox, and a local
 *         connector is confined as core/src/mcp_stdio.rs `Isolation::detect` finds.
 * Security: the checks deny by default (CWE-862, NIST AC-3), but a check that nobody calls protects nothing (CWE-693).
 *           Connect them where the call is made (the shell and the gateway), not only in this window.
 * Dependencies: none.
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

export type McpFilesystemScope = "none" | "workspace-read" | "workspace-write" | "explicit-paths";
export type McpNetworkScope = "none" | "allow-listed";
export type McpApprovalState = "required" | "approved" | "denied";

/**
 * The complete execution envelope shown before a Chat/Develop run starts. Keeping these fields
 * together prevents a route badge from saying "Peer" while an unstated local filesystem or
 * network permission is still active (MCP-ROUTE-05, CCR-2/3/6).
 */
export interface McpSessionPolicyRequest {
  sessionId: string;
  modelId: string;
  routing: McpRoutingPolicy;
  peerId?: string;
  sandboxSessionId?: string;
  filesystemScope: McpFilesystemScope;
  filesystemPaths?: readonly string[];
  networkScope: McpNetworkScope;
  networkHosts?: readonly string[];
  approvalState: McpApprovalState;
}

export interface McpSessionPolicy extends Omit<McpSessionPolicyRequest, "peerId" | "sandboxSessionId" | "filesystemPaths" | "networkHosts"> {
  peerId: string | null;
  sandboxSessionId: string | null;
  filesystemPaths: readonly string[];
  networkHosts: readonly string[];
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

/** Validates and normalizes the policy that is persisted with an individual model/tool run. */
export function validateMcpSessionPolicy(
  input: McpSessionPolicyRequest,
): { ok: true; policy: McpSessionPolicy } | { ok: false; reason: string } {
  const sessionId = input.sessionId.trim();
  const modelId = input.modelId.trim();
  if (!sessionId || sessionId.length > 128 || /[\\/\0]/.test(sessionId)) {
    return { ok: false, reason: "sessionId must be a bounded identifier without path separators" };
  }
  if (!modelId || modelId.length > 256 || /[\0]/.test(modelId)) {
    return { ok: false, reason: "modelId is required and bounded" };
  }

  const routing = input.routing;
  if (!Object.hasOwn(MCP_ROUTE_LABEL, routing.routeMode) || !Object.hasOwn(CONTAINMENT_LABEL, routing.containment) || !Object.hasOwn(SANDBOX_TEMPLATE_LABEL, routing.sandboxTemplate)) {
    return { ok: false, reason: "routing contains an unknown route, containment backend, or sandbox template" };
  }
  if (routing.containment === "direct" && !routing.allowUncontainedDirect) {
    return { ok: false, reason: "uncontained Direct host execution requires explicit opt-in" };
  }
  const approvedLocalTools = [...routing.approvedLocalTools].map((tool) => tool.trim()).filter(Boolean);
  if (new Set(approvedLocalTools).size !== approvedLocalTools.length) {
    return { ok: false, reason: "approvedLocalTools must not contain duplicates" };
  }
  if (routing.routeMode === "peer-sandbox" && approvedLocalTools.length > 0) {
    return { ok: false, reason: "Peer Sandbox Only cannot carry approved local MCP tools" };
  }

  const peerId = input.peerId?.trim() || null;
  const sandboxSessionId = input.sandboxSessionId?.trim() || null;
  if ((routing.routeMode === "peer-sandbox" || routing.routeMode === "hybrid") && (!peerId || !sandboxSessionId)) {
    return { ok: false, reason: "Peer and Hybrid routes require both peerId and sandboxSessionId" };
  }
  if (peerId && (peerId.length > 128 || /[\\/\0]/.test(peerId))) {
    return { ok: false, reason: "peerId must be a bounded identifier without path separators" };
  }
  if (sandboxSessionId && (sandboxSessionId.length > 128 || /[\\/\0]/.test(sandboxSessionId))) {
    return { ok: false, reason: "sandboxSessionId must be a bounded identifier without path separators" };
  }

  const filesystemPaths = [...(input.filesystemPaths ?? [])].map((value) => value.trim()).filter(Boolean);
  if (input.filesystemScope === "none" && filesystemPaths.length > 0) {
    return { ok: false, reason: "filesystemPaths must be empty when filesystemScope is none" };
  }
  for (const filePath of filesystemPaths) {
    const normalized = filePath.replaceAll("\\", "/");
    if (normalized.startsWith("/") || normalized === ".." || normalized.startsWith("../") || normalized.includes("\0") || normalized.includes("//")) {
      return { ok: false, reason: "filesystemPaths must stay relative to the selected workspace" };
    }
  }

  const networkHosts = [...(input.networkHosts ?? [])].map((value) => value.trim().toLowerCase()).filter(Boolean);
  if (input.networkScope === "none" && networkHosts.length > 0) {
    return { ok: false, reason: "networkHosts must be empty when networkScope is none" };
  }
  if (input.networkScope === "allow-listed" && networkHosts.length === 0) {
    return { ok: false, reason: "allow-listed network scope requires at least one host" };
  }
  if (networkHosts.some((host) => /[\\/@?#\0*]/.test(host) || host.endsWith(".local") || host === "localhost")) {
    return { ok: false, reason: "networkHosts contains a local, wildcard, or URL-like host" };
  }
  if (!(["none", "workspace-read", "workspace-write", "explicit-paths"] as const).includes(input.filesystemScope)) {
    return { ok: false, reason: "unknown filesystemScope" };
  }
  const validNetworkScopes: readonly string[] = ["none", "allow-listed"];
  if (!validNetworkScopes.includes(input.networkScope)) {
    return { ok: false, reason: "unknown networkScope" };
  }
  const validApprovalStates: readonly string[] = ["required", "approved", "denied"];
  if (!validApprovalStates.includes(input.approvalState)) {
    return { ok: false, reason: "unknown approvalState" };
  }
  return {
    ok: true,
    policy: {
      ...input,
      sessionId,
      modelId,
      routing: { ...routing, approvedLocalTools },
      peerId,
      sandboxSessionId,
      filesystemPaths,
      networkHosts,
    },
  };
}

/** Safe, non-secret summary for the composer badge and tamper-evident audit event. */
export function formatMcpSessionPolicySummary(policy: McpSessionPolicy): string {
  const route = formatMcpRouteBadge(policy.routing);
  const peer = policy.peerId ? ` · peer=${policy.peerId}` : "";
  const sandbox = policy.sandboxSessionId ? ` · sandbox=${policy.sandboxSessionId}` : "";
  return `${route}${peer}${sandbox} · fs=${policy.filesystemScope} · net=${policy.networkScope} · approval=${policy.approvalState}`;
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
