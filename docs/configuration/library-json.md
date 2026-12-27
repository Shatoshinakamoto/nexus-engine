# `library.json`: switches of the open library in the runtime

Location: `<models folder>/.nexus-library/library.json` (folder created 0700 on Unix). Format: JSON, at most 8 KiB,
unknown keys refused. Written by `POST /v1/nexus/library/config` (the desktop's Library card; sensitive action with
native confirmation) and read on every library request, so a change applies at once without a restart. A missing
file means every switch is off. Code: `crates/nexus-runtime/src/library_routes.rs`. Feature:
[open library](../features/open-library.md).

| Key | Type | Default | Allowed | Required | What it does | Security impact and recommended value |
|---|---|---|---|---|---|---|
| `enabled` | bool | `false` | true/false | no | Master switch for search, preview, download and rules (all network work) | Off unless you use it (NIST CM-7). Offline mode overrides it |
| `non_commercial` | bool | `false` | true/false | no | Your use is non-commercial, so NC-licensed items may be taught | A statement about your use; leave off for any commercial work |
| `accept_share_alike` | bool | `false` | true/false | no | You accept share-alike duties, so SA/GPL/ODbL items may be taught and passed on | Leave off unless what you build will carry the same licence |
| `gutenberg_mirror` | string or null | null | HTTPS template with `{id}` and `{file}`, up to 300 characters | no | Where Project Gutenberg book files are fetched | Use a mirror you trust; its host is added for Gutenberg only (CWE-918 guard still applies) |
| `use_system_proxy` | bool | `false` | true/false | no | Send the library's requests through the system HTTPS proxy | The proxy sees which sources you search |

No value is secret; nothing here belongs in a secrets manager. API keys for sources (`KNOW-24`) will go to the OS key
store, never into this file.

Example:

```json
{
  "enabled": true,
  "non_commercial": false,
  "accept_share_alike": false,
  "gutenberg_mirror": "https://mirror.example.org/gutenberg/{id}/{file}",
  "use_system_proxy": false
}
```

Other files in the same folder: `store/` (downloaded files by SHA-256, one record per item, `ledger.jsonl`, the
Gutenberg catalogue cache). Delete an item with the Library card's Remove or `nexus-library forget`.
