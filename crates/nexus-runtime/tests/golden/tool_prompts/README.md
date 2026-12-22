# Golden tool prompts (PRC-19)

Texts rendered with jinja2 from the models' own Hugging Face chat templates (2026-12-22), read by the
`native_tool_prompts_match_the_models_own_templates` unit test in `src/tokenizer.rs`. Test data only; never shipped.

| File | Template |
|---|---|
| `harmony4.txt` | `openai/gpt-oss-20b` `chat_template.jinja` |
| `mistral2.txt`, `mistral4.txt` | `unsloth/mistral-7b-instruct-v0.3` `tokenizer_config.json` |
| `llama4.txt` | `unsloth/Llama-3.2-3B-Instruct` `chat_template.jinja`, `tools_in_user_message=false` |

The number is the count of messages: system, user, assistant call, tool result.
