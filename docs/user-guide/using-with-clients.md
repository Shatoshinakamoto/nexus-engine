# Using NEXUS Engine with Popular Clients

Once the proxy is running (see [Getting Started](./getting-started.md)), point any OpenAI-compatible or Ollama-compatible client at it.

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

Or with the OpenAI-compatible provider:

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

1. Go to **Admin Panel → Settings → Connections**.
2. Add a new Ollama connection (or OpenAI-compatible).
3. Set the base URL to `http://127.0.0.1:11435`.
4. Save and refresh models.

NEXUS will appear as a normal Ollama instance. Large tool outputs will be airlocked automatically.

---

## 3. curl / scripts

```bash
# Chat completion (OpenAI style)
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

Any library that accepts an `base_url` or `api_base` for Ollama or OpenAI can use NEXUS:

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
