# Using NEXUS Engine with Popular Clients

Once the proxy is running (see [Getting Started](./getting-started.md)), a client can chat over either of its two APIs:
the Ollama one (`/api/chat`) or the OpenAI one (`/v1/chat/completions`). Both go to a real model. Only a proxy started
with `--mock-ollama` or `NEXUS_MOCK_OLLAMA=1` answers with labeled test text; the Compose file does so by default.

Default endpoint: `http://127.0.0.1:11435`

### Which models answer

Without other options the proxy asks Ollama (`http://127.0.0.1:11434`; `--ollama-url` changes it). To use the models of
the native NEXUS runtime too, start the runtime and give the proxy its address:

```bash
nexus-runtime serve --models-dir ~/models          # listens on 127.0.0.1:11436
nexus-proxy --runtime-url http://127.0.0.1:11436   # listens on 127.0.0.1:11435 (in a second terminal)
```

The proxy then lists the models of both (`curl http://127.0.0.1:11435/v1/models`). A chat goes to the runtime when the
runtime lists the model, and to Ollama otherwise. NEXUS Desktop adds `--runtime-url` to the proxy it starts when its
runtime service is on.

Two calls always go to Ollama: `/api/embed` and `/api/ps`. For an embedding model of the runtime, give the client the
runtime's own address, `http://127.0.0.1:11436` ([native embeddings](../features/native-embeddings.md)).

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

An OpenAI-compatible provider can use this configuration. The proxy forwards the chat to the OpenAI-compatible endpoint of the runtime or of Ollama, whichever has the model, and answers HTTP 502 when that one cannot be reached:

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

Use the Ollama connection (the most tested path). An OpenAI connection with the
base URL `http://127.0.0.1:11435/v1` reaches the same models. Both answer HTTP 502
when the model's server cannot be reached. The proxy forwards OpenAI-shaped chat
since 2026-11-22; the [source audit](../reports/20261120-deep-source-followup.md)
describes the state before that.

1. Go to **Admin Panel → Settings → Connections**.
2. Add a new Ollama connection.
3. Set the base URL to `http://127.0.0.1:11435`.
4. Save and refresh models.

NEXUS will appear as a normal Ollama instance. Large tool outputs will be airlocked automatically.

---

## 3. curl / scripts

Use a model name from `/v1/models`. The `Content-Type` header is needed: without it the proxy and the runtime refuse the request with HTTP 415. With `--mock-ollama` the answer is test text and carries `"nexus_execution_mode": "mock"`.

```bash
# The models you can ask
curl http://127.0.0.1:11435/v1/models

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

The following OpenAI client example gets the reply of the model you name, from the runtime or from Ollama (test text in mock mode). Check the features your client needs, such as streaming and tool calls, separately.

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

- The proxy listens on loopback (`127.0.0.1`). It accepts another address only with the [P2P-AI profile](../features/p2p-ai-profile.md) and its token.
- Use `NEXUS_MOCK_OLLAMA=1` while developing clients so you don’t need a GPU or real model.
- After tool-heavy sessions, inspect state with `nexus-cli status` or `nexus-cli graph inspect`.

For MCP server configuration, see [docs/configuration/mcp-servers.md](../configuration/mcp-servers.md).
