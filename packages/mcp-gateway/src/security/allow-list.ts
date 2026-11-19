// =============================================================================
// File: packages/mcp-gateway/src/security/allow-list.ts
// Purpose: Server and tool allow-list validation engine (`F-11`).
// Inputs: Server names, tool names, and administrative configuration.
// Outputs: Boolean authorization determination (permitted / forbidden).
// Trust Boundaries:
//   - Discovered or requested MCP servers and tool invocations.
// Security Controls:
//   - CWE-284 (Improper Access Control) & CWE-863 (Incorrect Authorization):
//     Enforces explicit allow-lists and denies unapproved tools or servers.
//   - NIST SP 800-53 AC-3 / AC-6: Principle of least privilege.
// Dependencies: None.
// =============================================================================

export class AllowListEnforcer {
  private readonly allowedServers: Set<string>;
  private readonly allowedTools: Set<string> | null;

  /**
   * Initializes allow-list filters.
   *
   * @param allowedServers Explicitly permitted server names; omitted or empty denies all servers.
   * @param allowedTools List of permitted tool names, or undefined for all.
   */
  constructor(allowedServers?: string[], allowedTools?: string[]) {
    // SECURITY: An absent or empty server allow-list denies all servers (fail closed).
    this.allowedServers = new Set((allowedServers ?? []).map((s) => s.trim().toLowerCase()).filter(Boolean));
    this.allowedTools = allowedTools && allowedTools.length > 0
      ? new Set(allowedTools.map((t) => t.trim().toLowerCase()))
      : null;
  }

  /**
   * Validates if a server is authorized.
   *
   * @param serverName Name of the server.
   * @returns boolean true if allowed, false if rejected.
   */
  public isServerAllowed(serverName: string): boolean {
    // SECURITY: Deny-by-default, including when no allow-list was configured (CWE-284).
    return this.allowedServers.has(serverName.trim().toLowerCase());
  }

  /**
   * Validates if a specific tool is authorized.
   *
   * @param serverName Name of the server providing the tool.
   * @param toolName Name of the tool.
   * @returns boolean true if both server and tool are allowed.
   */
  public isToolAllowed(serverName: string, toolName: string): boolean {
    if (!this.isServerAllowed(serverName)) {
      return false;
    }

    if (!this.allowedTools) {
      return true;
    }

    const normalizedTool = toolName.trim().toLowerCase();
    const qualifiedTool = `${serverName.trim().toLowerCase()}:${normalizedTool}`;

    // SECURITY: Check both tool name and server:tool qualified name (CWE-863)
    return this.allowedTools.has(normalizedTool) || this.allowedTools.has(qualifiedTool);
  }
}
