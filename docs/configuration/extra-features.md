# Extra features (`extras` in the settings of NEXUS Desktop, `UIX-11`)

**Where:** Settings › Extra features. They are stored in the section `extras` of the app's settings file, [`claude-desktop.json`](claude-desktop-json.md), and only
when at least one is set. **Order:** a value set here becomes the environment variable of the service when the app starts it.
**Reload:** the app restarts the service concerned when you save. Controls: NIST SP 800-53 CM-7, IA-5, AC-3; CWE-1188, CWE-522.

| Key | Name on the screen | Allowed values | Default | Needs | Goes to | Security |
|---|---|---|---|---|---|---|
| `a2aClient` | Outside agents (A2A) | on or off | off | nothing | the app | Lets chats talk to agents on other computers. Keep off if unused (CM-7). |
| `otherAccounts` | Other accounts may use the services (in Settings › Privacy) | on or off | off | nothing | runtime and proxy: off sets `NEXUS_ONLY_MY_ACCOUNT=1` | Keep off, or everybody who is signed in can use your runtime ([page](../features/shared-computer.md), AC-3, CWE-306). |
| `database` | SQLite-NX database | on or off | off | nothing | proxy as `NEXUS_SQLITE_NX` | Opens a database route on this computer. |
| `databaseKey` | SQLite-NX seal key | name of a key-store entry | empty | `database` | proxy as `NEXUS_SQLITE_NX_SEAL_KEY` | Seals the database (SC-28). Set it before real data goes in. |
| `gatewaySetupDir` | P2P gateway setup folder | absolute folder, no `..` | empty | nothing | runtime as `NEXUS_P2P_GATEWAY_SETUP_DIR` | Holds files of your gateway. Choose a folder that only you can read (CWE-732). |
| `modelMemory` | Memory for models (GB) | whole number from 1 to 16384, or `off` | empty | nothing | runtime as `NEXUS_RESIDENCY_BUDGET_MB` (in MiB, `off` is 0) | Protects the computer from running out of memory (CWE-400). Empty lets the runtime decide; `off` takes the protection away. Also on Runtime › Overview |
| `artex` | ARTEX | on or off | off | nothing | proxy as `NEXUS_ARTEX` | A security testing tool. Only for systems you may test. |
| `artexAddress` | ARTEX address | web address; `http://` only on this computer | empty | `artex` | proxy as `NEXUS_ARTEX_ENDPOINT` | Token goes there. Use this computer or `https://` (SC-8). |
| `artexToken` | ARTEX token | name of a key-store entry | empty | `artex` | proxy as `NEXUS_ARTEX_TOKEN` | Secret: key store only (IA-5). |
| `artexAuthorized` | ARTEX authorization | one line, up to 500 characters | empty | `artex` | proxy as `NEXUS_ARTEX_AUTHORIZED` | Who allowed the test, and for what. |
| `decepticon` | Decepticon | on or off | off | nothing | proxy as `NEXUS_DECEPTICON` | A security testing tool. Only for systems you may test. |
| `decepticonAddress` | Decepticon address | web address; `http://` only on this computer | empty | `decepticon` | proxy as `NEXUS_DECEPTICON_ENDPOINT` | Token goes there. Use this computer or `https://` (SC-8). |
| `decepticonToken` | Decepticon token | name of a key-store entry | empty | `decepticon` | proxy as `NEXUS_DECEPTICON_TOKEN` | Secret: key store only (IA-5). |
| `decepticonAuthorized` | Decepticon authorization | one line, up to 500 characters | empty | `decepticon` | proxy as `NEXUS_DECEPTICON_AUTHORIZED` | Who allowed the test, and for what. |
| `decepticonRules` | Decepticon rules (SHA-256) | 64 hexadecimal digits | empty | `decepticon` | proxy as `NEXUS_DECEPTICON_ROE_SHA256` | Ties the run to one text of rules (SI-7). |

No key is required. Unknown keys are dropped, and one wrong value refuses the whole save (CWE-20).

- **Secrets.** `databaseKey`, `artexToken` and `decepticonToken` hold the name of an entry in the key store of your system. Add the
  entry under Settings › Keys first. If it is missing, the service starts without it.
- **Questions.** Turning a feature on or changing its value asks in a system dialog. Turning it off does not.
- **Not here.** 9router and the benchmark picks are options of a service: Settings › Services, under NEXUS Proxy and NEXUS Runtime.
- **Settings files.** Extras are never exported and never imported.

## Example

```json
{
  "extras": {
    "database": true,
    "databaseKey": "my-database-key",
    "gatewaySetupDir": "/home/you/gateway",
    "modelMemory": "16"
  }
}
```

The feature: [page](../features/forms-models-switches-and-training-data.md). All variables:
[environment variables](environment-variables.md).
