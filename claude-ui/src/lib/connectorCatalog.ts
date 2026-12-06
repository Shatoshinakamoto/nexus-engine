/**
 * File: claude-ui/src/lib/connectorCatalog.ts
 * Purpose: Connector presets for Connections › Browse connectors (owner request 2026-12-06: "all the default
 *          connections that Claude supports, and many more"). Each preset is a vendor's own remote MCP server as
 *          listed in the official MCP Registry (registry.modelcontextprotocol.io, checked 2026-12-06) or the
 *          vendor's documentation. Claude's built-in Google Drive, Gmail and Google Calendar connectors are run by
 *          Anthropic for Claude itself and have no public MCP address, so they are listed as not available.
 * Inputs: none (static data).
 * Security: data only; every address is https and is checked again by the shell (connections::check_base_url).
 *           A preset never carries a key; sign-in happens in the shell (OAuth) or with a key the person stores.
 */

export type ConnectorAuth = "oauth" | "key" | "none" | "oauth-or-key";

export interface ConnectorPreset {
  id: string;
  name: string;
  /** Streamable HTTP address, or null when there is no public one. */
  url: string | null;
  auth: ConnectorAuth;
  /** Suggested key name for Settings › Keys when a key is used. */
  keyName?: string;
  /** True for the connectors Claude offers by default. */
  claudeDefault?: boolean;
  note?: string;
}

export const CONNECTORS: ConnectorPreset[] = [
  // Claude's default (prebuilt) connectors.
  { id: "github", name: "GitHub", url: "https://api.githubcopilot.com/mcp", auth: "key", keyName: "GITHUB_TOKEN", claudeDefault: true, note: "GitHub's own MCP server. Use a fine-grained personal access token; GitHub's OAuth needs a registered app." },
  { id: "slack", name: "Slack", url: "https://mcp.slack.com/mcp", auth: "oauth", claudeDefault: true, note: "Slack's own MCP server. Slack may only let approved apps sign in." },
  { id: "microsoft-learn", name: "Microsoft Learn", url: "https://learn.microsoft.com/api/mcp", auth: "none", claudeDefault: true, note: "Public Microsoft docs. For Microsoft 365 (Outlook, Teams, SharePoint) your organisation's Work IQ addresses include its tenant id: add them by hand." },
  { id: "google-drive", name: "Google Drive", url: null, auth: "oauth", claudeDefault: true, note: "Claude's Google Drive connector is run by Anthropic for Claude only; Google publishes no public MCP address for it." },
  { id: "gmail", name: "Gmail", url: null, auth: "oauth", claudeDefault: true, note: "Run by Anthropic for Claude only; no public MCP address." },
  { id: "google-calendar", name: "Google Calendar", url: null, auth: "oauth", claudeDefault: true, note: "Run by Anthropic for Claude only; no public MCP address." },
  // Vendors' own servers from the official MCP Registry.
  { id: "notion", name: "Notion", url: "https://mcp.notion.com/mcp", auth: "oauth" },
  { id: "linear", name: "Linear", url: "https://mcp.linear.app/mcp", auth: "oauth-or-key", keyName: "LINEAR_API_KEY" },
  { id: "atlassian", name: "Atlassian (Jira, Confluence)", url: "https://mcp.atlassian.com/v2/mcp", auth: "oauth" },
  { id: "stripe", name: "Stripe", url: "https://mcp.stripe.com", auth: "oauth-or-key", keyName: "STRIPE_RESTRICTED_KEY", note: "Prefer a restricted key with only the rights you want a chat to have." },
  { id: "sentry", name: "Sentry", url: "https://mcp.sentry.dev/mcp", auth: "oauth" },
  { id: "vercel", name: "Vercel", url: "https://mcp.vercel.com", auth: "oauth" },
  { id: "figma", name: "Figma", url: "https://mcp.figma.com/mcp", auth: "oauth" },
  { id: "canva", name: "Canva", url: "https://mcp.canva.com/mcp", auth: "oauth" },
  { id: "airtable", name: "Airtable", url: "https://mcp.airtable.com/mcp", auth: "oauth" },
  { id: "gitlab", name: "GitLab", url: "https://gitlab.com/api/v4/mcp", auth: "oauth" },
  { id: "supabase", name: "Supabase", url: "https://mcp.supabase.com/mcp", auth: "oauth" },
  { id: "huggingface", name: "Hugging Face", url: "https://huggingface.co/mcp", auth: "oauth-or-key", keyName: "HF_TOKEN" },
  { id: "monday", name: "monday.com", url: "https://mcp.monday.com/mcp", auth: "key", keyName: "MONDAY_API_TOKEN" },
  { id: "paypal", name: "PayPal", url: "https://mcp.paypal.com/mcp", auth: "oauth-or-key", keyName: "PAYPAL_ACCESS_TOKEN" },
  { id: "postman", name: "Postman", url: "https://mcp.postman.com/mcp", auth: "key", keyName: "POSTMAN_API_KEY" },
  { id: "webflow", name: "Webflow", url: "https://mcp.webflow.com/mcp", auth: "oauth" },
  { id: "zapier", name: "Zapier", url: "https://mcp.zapier.com/api/v1/connect", auth: "oauth" },
  { id: "cloudflare-docs", name: "Cloudflare docs", url: "https://docs.mcp.cloudflare.com/mcp", auth: "none" },
  { id: "cloudflare-observability", name: "Cloudflare observability", url: "https://observability.mcp.cloudflare.com/mcp", auth: "oauth-or-key", keyName: "CLOUDFLARE_API_TOKEN" },
  { id: "cloudflare-radar", name: "Cloudflare Radar", url: "https://radar.mcp.cloudflare.com/mcp", auth: "oauth-or-key", keyName: "CLOUDFLARE_API_TOKEN" },
  { id: "deepwiki", name: "DeepWiki (public repository docs)", url: "https://mcp.deepwiki.com/mcp", auth: "none" },
  { id: "exa", name: "Exa search", url: "https://mcp.exa.ai/mcp", auth: "oauth-or-key", keyName: "EXA_API_KEY" },
];

/** What the auth kind means for the person, in one line. */
export const AUTH_LABEL: Record<ConnectorAuth, string> = {
  oauth: "Sign in with the service",
  key: "Needs a key from the service",
  none: "No sign-in",
  "oauth-or-key": "Sign in, or use a key",
};
