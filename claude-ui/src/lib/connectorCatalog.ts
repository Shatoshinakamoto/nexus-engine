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
  /** Other apps that offer the same connector (owner request 2026-12-06: Antigravity, LM Studio ...). */
  alsoIn?: string[];
  note?: string;
}

export const CONNECTORS: ConnectorPreset[] = [
  // Claude's default (prebuilt) connectors.
  { id: "github", name: "GitHub", url: "https://api.githubcopilot.com/mcp", auth: "key", keyName: "GITHUB_TOKEN", claudeDefault: true, alsoIn: ["Antigravity"], note: "GitHub's own MCP server. Use a fine-grained personal access token; GitHub's OAuth needs a registered app." },
  { id: "slack", name: "Slack", url: "https://mcp.slack.com/mcp", auth: "oauth", claudeDefault: true, note: "Slack's own MCP server. Slack may only let approved apps sign in." },
  { id: "microsoft-learn", name: "Microsoft Learn", url: "https://learn.microsoft.com/api/mcp", auth: "none", claudeDefault: true, note: "Public Microsoft docs. For Microsoft 365 (Outlook, Teams, SharePoint) your organisation's Work IQ addresses include its tenant id: add them by hand." },
  { id: "google-drive", name: "Google Drive", url: null, auth: "oauth", claudeDefault: true, note: "Claude's Google Drive connector is run by Anthropic for Claude only; Google publishes no public MCP address for it." },
  { id: "gmail", name: "Gmail", url: null, auth: "oauth", claudeDefault: true, note: "Run by Anthropic for Claude only; no public MCP address." },
  { id: "google-calendar", name: "Google Calendar", url: null, auth: "oauth", claudeDefault: true, note: "Run by Anthropic for Claude only; no public MCP address." },
  // Vendors' own servers from the official MCP Registry.
  { id: "notion", name: "Notion", url: "https://mcp.notion.com/mcp", auth: "oauth", alsoIn: ["Antigravity", "LM Studio"] },
  { id: "linear", name: "Linear", url: "https://mcp.linear.app/mcp", auth: "oauth-or-key", keyName: "LINEAR_API_KEY", alsoIn: ["Antigravity", "LM Studio"] },
  { id: "atlassian", name: "Atlassian (Jira, Confluence)", url: "https://mcp.atlassian.com/v2/mcp", auth: "oauth", alsoIn: ["LM Studio"] },
  { id: "stripe", name: "Stripe", url: "https://mcp.stripe.com", auth: "oauth-or-key", keyName: "STRIPE_RESTRICTED_KEY", note: "Prefer a restricted key with only the rights you want a chat to have." },
  { id: "sentry", name: "Sentry", url: "https://mcp.sentry.dev/mcp", auth: "oauth", alsoIn: ["LM Studio"] },
  { id: "vercel", name: "Vercel", url: "https://mcp.vercel.com", auth: "oauth" },
  { id: "figma", name: "Figma", url: "https://mcp.figma.com/mcp", auth: "oauth" },
  { id: "canva", name: "Canva", url: "https://mcp.canva.com/mcp", auth: "oauth" },
  { id: "airtable", name: "Airtable", url: "https://mcp.airtable.com/mcp", auth: "oauth" },
  { id: "gitlab", name: "GitLab", url: "https://gitlab.com/api/v4/mcp", auth: "oauth" },
  { id: "supabase", name: "Supabase", url: "https://mcp.supabase.com/mcp", auth: "oauth", alsoIn: ["Antigravity"] },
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
  // More vendors' own servers (owner request 2026-12-06: what Antigravity, LM Studio and others offer). Each address
  // answered an MCP initialize on 2026-12-06 (401 with a sign-in challenge, or a tool list for the open ones).
  { id: "neon", name: "Neon (Postgres)", url: "https://mcp.neon.tech/mcp", auth: "oauth-or-key", keyName: "NEON_API_KEY", alsoIn: ["Antigravity"] },
  { id: "netlify", name: "Netlify", url: "https://netlify-mcp.netlify.app/mcp", auth: "oauth", alsoIn: ["Antigravity"] },
  { id: "heroku", name: "Heroku", url: "https://mcp.heroku.com/mcp", auth: "oauth", alsoIn: ["Antigravity"] },
  { id: "google-developer-knowledge", name: "Google developer docs", url: "https://developerknowledge.googleapis.com/mcp", auth: "none", alsoIn: ["Antigravity"], note: "Google's documentation search; lists its tools without sign-in." },
  { id: "google-maps", name: "Google Maps tools", url: "https://mapstools.googleapis.com/mcp", auth: "none", note: "Lists its tools without sign-in; some calls may need a Google Maps Platform key." },
  { id: "mongodb", name: "MongoDB Atlas", url: "https://mcp.mongodb.com/mcp", auth: "oauth" },
  { id: "prisma", name: "Prisma Postgres", url: "https://mcp.prisma.io/mcp", auth: "oauth" },
  { id: "asana", name: "Asana", url: "https://mcp.asana.com/v2/mcp", auth: "oauth" },
  { id: "clickup", name: "ClickUp", url: "https://mcp.clickup.com/mcp", auth: "oauth" },
  { id: "hubspot", name: "HubSpot", url: "https://mcp.hubspot.com/", auth: "oauth" },
  { id: "intercom", name: "Intercom", url: "https://mcp.intercom.com/mcp", auth: "oauth" },
  { id: "box", name: "Box", url: "https://mcp.box.com", auth: "oauth" },
  { id: "dropbox", name: "Dropbox", url: "https://mcp.dropbox.com/mcp", auth: "oauth" },
  { id: "miro", name: "Miro", url: "https://mcp.miro.com/", auth: "oauth" },
  { id: "wix", name: "Wix", url: "https://mcp.wix.com/mcp", auth: "oauth" },
  { id: "square", name: "Square", url: "https://mcp.squareup.com/mcp", auth: "oauth" },
  { id: "jam", name: "Jam (bug reports)", url: "https://mcp.jam.dev/mcp", auth: "oauth" },
  { id: "posthog", name: "PostHog", url: "https://mcp.posthog.com/mcp", auth: "oauth" },
  { id: "grafana", name: "Grafana Cloud", url: "https://mcp.grafana.com/mcp", auth: "oauth" },
  { id: "datadog", name: "Datadog (US1)", url: "https://mcp.datadoghq.com/api/unstable/mcp-server/mcp", auth: "oauth", note: "For Datadog's US1 site; other sites use their own address." },
  { id: "honeycomb", name: "Honeycomb", url: "https://mcp.honeycomb.io/mcp", auth: "oauth" },
  { id: "pagerduty", name: "PagerDuty", url: "https://mcp.pagerduty.com/mcp", auth: "oauth-or-key", keyName: "PAGERDUTY_API_KEY" },
  { id: "launchdarkly", name: "LaunchDarkly", url: "https://mcp.launchdarkly.com/mcp", auth: "oauth" },
  { id: "buildkite", name: "Buildkite", url: "https://mcp.buildkite.com/mcp", auth: "oauth-or-key", keyName: "BUILDKITE_API_TOKEN" },
  { id: "semgrep", name: "Semgrep", url: "https://mcp.semgrep.ai/mcp", auth: "oauth" },
  { id: "context7", name: "Context7 (library docs)", url: "https://mcp.context7.com/mcp", auth: "none", note: "Up-to-date docs for libraries; a free key (CONTEXT7_API_KEY) raises the limits." },
  { id: "twilio", name: "Twilio", url: "https://mcp.twilio.com/mcp", auth: "none", note: "Step-by-step guides for a Twilio account; account actions ask for Twilio's own sign-in." },
  { id: "tavily", name: "Tavily search", url: "https://mcp.tavily.com/mcp", auth: "oauth-or-key", keyName: "TAVILY_API_KEY" },
  { id: "firecrawl", name: "Firecrawl (web pages)", url: "https://mcp.firecrawl.dev/mcp", auth: "none", note: "Works without an account within a daily limit." },
  { id: "browserbase", name: "Browserbase (cloud browser)", url: "https://mcp.browserbase.com/mcp", auth: "none", note: "Runs a browser in Browserbase's cloud; pages you open there are seen by that service." },
  { id: "apify", name: "Apify", url: "https://mcp.apify.com/", auth: "oauth-or-key", keyName: "APIFY_TOKEN" },
];

/** What the auth kind means for the person, in one line. */
export const AUTH_LABEL: Record<ConnectorAuth, string> = {
  oauth: "Sign in with the service",
  key: "Needs a key from the service",
  none: "No sign-in",
  "oauth-or-key": "Sign in, or use a key",
};
