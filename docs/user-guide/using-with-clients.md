# Using NEXUS Engine with Popular Clients

Once the proxy is running (see [Getting Started](./getting-started.md)), use the Ollama chat connection for live forwarding. OpenAI-shaped proxy chat is available only as a labeled mock fixture.

Default endpoint: `http://127.0.0.1:11435`

---

## 1. Continue.dev (VS Code / JetBrains)

In your Continue config (`~/.continue/config.json` or the UI settings):

```json
{
  "models": [
    {
      "title": "NEXUS (local)",
      "provider": "ollama",
      "model": "llama3.2",
      "apiBase": "http://127.0.0.1:11435"
    }
  ]
}
```

For mock-only testing, an OpenAI-compatible provider can use this configuration (live proxy mode returns HTTP 501):

```json
{
  "models": [
    {
      "title": "NEXUS",
      "provider": "openai",
      "model": "llama3.2",
      "apiBase": "http://127.0.0.1:11435/v1",
      "apiKey": "not-needed"
    }
  ]
}
```

---

## 2. Open WebUI

Use the Ollama connection for live proxy chat. The proxy's OpenAI-shaped chat
route returns a synthetic fixture only with mock mode enabled; live mode returns
HTTP 501 and does not forward model inference. See the [source audit](../reports/20261120-deep-source-followup.md).

1. Go to **Admin Panel → Settings → Connections**.
2. Add a new Ollama connection.
3. Set the base URL to `http://127.0.0.1:11435`.
4. Save and refresh models.

NEXUS will appear as a normal Ollama instance. Large tool outputs will be airlocked automatically.

---

## 3. curl / scripts

With `--mock-ollama` enabled, the following OpenAI-shaped proxy response is synthetic, not a live model response. Otherwise this request returns HTTP 501:

```bash
# Synthetic chat completion (OpenAI style)
curl http://127.0.0.1:11435/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{
    "model": "llama3.2",
    "messages": [{"role": "user", "content": "Summarize the benefits of the Data Airlock"}],
    "stream": false
  }'

# Health check
curl http://127.0.0.1:11435/health
```

---

## 4. Custom agents / LangChain / LlamaIndex

Client integration requires route-by-route validation; the following OpenAI client example receives a synthetic proxy response only in mock mode and HTTP 501 otherwise, not live inference. Use the proxy's tested Ollama chat path for live Ollama, and verify the client's supported features separately.

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:11435/v1",
    api_key="not-needed"
)

resp = client.chat.completions.create(
    model="llama3.2",
    messages=[{"role": "user", "content": "Hello from NEXUS"}]
)
print(resp.choices[0].message.content)
```

---

## Tips

- Keep the proxy on loopback (`127.0.0.1`) unless you intentionally want network access.
- Use `NEXUS_MOCK_OLLAMA=1` while developing clients so you don’t need a GPU or real model.
- After tool-heavy sessions, inspect state with `nexus-cli status` or `nexus-cli graph inspect`.

For MCP server configuration, see [docs/configuration/mcp-servers.md](../configuration/mcp-servers.md).
