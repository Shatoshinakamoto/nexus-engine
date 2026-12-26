# NEXUS Desktop on a computer that several people use

*Added 2026-12-26 (`UIX-21`, first step; decision of the owner: system accounts, services locked). Code:
`crates/nexus-p2p-profile/src/{peer_account,local_gate}.rs`, `claude-rust/core/src/{extras,launch,supervisor,app}.rs`,
`claude-ui/src/views/Settings.tsx`. Controls: NIST SP 800-53 AC-3, AC-6, IA-3, SC-7, CM-5; CWE-306, CWE-668, CWE-290, CWE-636.
The next steps are in the [design](../roadmap/SHARED-COMPUTER-DESIGN.md).*

## 1. Overview

One person is one account of the system. Chats, projects, pictures, keys and settings were separate for each account before. The
runtime and the proxy were not: they listen on 127.0.0.1, and every account on a computer reaches that address. A second person
could use the runtime of the first one, look at its gallery and change some of its safeguards. Now both answer only the account
that started them.

## 2. How it works

```mermaid
flowchart LR
  A[New connection] --> B{Whose program is at the other end?}
  B -- the same account --> C[Host and Origin check] --> D[Answer]
  B -- another account, or not known --> E[403 other_account_refused]
```

| Part | What it does |
|---|---|
| Connection check | When a connection is accepted, the service asks the system who holds the other end. Linux: `/proc/self/net/tcp` and `tcp6`. Windows: the table of connections with process numbers, then the user of that process |
| `NEXUS_ONLY_MY_ACCOUNT=1` | Turns the check on. NEXUS Desktop sets it for the runtime and the proxy. nexus-router9 knows it too |
| Settings › Privacy › Other people on this computer | "Other accounts may use the services", off at first |
| NEXUS Desktop itself | Before it talks to a port, it looks whose program listens there. It sends nothing to a program of another person |

The design planned a secret token for this. The check of the account does the same job without a secret, so nothing can leak and no
editor or script needs a new key.

## 3. How it is secure

| Threat | Control |
|---|---|
| Another account calls the runtime or the proxy (CWE-306, CWE-668) | Refused on every route, `/health` too, before anything reads the request (AC-3) |
| A caller sends a request and closes at once, so that the system no longer names an owner | Refused: only an end that a program still holds counts (CWE-636) |
| Another person starts a program on the port first and collects chats (CWE-290) | The app sends nothing to it, does not count it as running, and says why |
| A page in the window opens the services | The system dialog asks first (CM-5). Closing them again does not ask |
| Many refused calls fill the log (CWE-779) | One line a minute, without text of the caller |

**Who may still call:** programs of the same account; root on Linux; a program with the
[management token](local-request-gate.md), if you started the service with one (the app sets none).

## 4. How to use it

- **In the app:** nothing to do. To open the services for everybody: Settings › Privacy › Other accounts may use the services › Save.
- **In a terminal:** `NEXUS_ONLY_MY_ACCOUNT=1 nexus-runtime serve`. Without it a service that you start yourself is open to every
  account, as before.
- **To see it work (Linux):** `sudo -u nobody curl -s http://127.0.0.1:11436/health` answers `other_account_refused`.

## 5. Dependencies

No new package. On Windows two more function groups of `windows-sys` 0.61.2 are used, which both lock files had already.

## 6. Limitations and known risks

- **macOS:** the services cannot tell accounts apart there yet. They say so in their log, and so does Settings.
- An administrator of the computer can read everything. No program can prevent that.
- Programs of the same account are not told apart. `NEXUS_MANAGEMENT_TOKEN` does that.
- Between two looks at a port (a few seconds) a program of another person could take the place of a service that has just stopped.
- The proxy itself does not look who runs Ollama. The app shows "belongs to somebody else" on the Ollama card.
- A service with an account of its own, such as a P2P-AI node or a reverse proxy, is another account and is refused.
  Open the services in Settings for it, or start the runtime yourself with a management token and give the program that token.
- Written for Windows and checked by the compiler for Windows; the test with a second account ran on Linux only.
- Not built yet: a models folder for everybody, and the roles Manager and Member.

## 7. Troubleshooting

| What you see | What to do |
|---|---|
| 403 `other_account_refused` | The program runs under another account. Start it as yourself, or open the services in Settings › Privacy |
| "Port 11436 is used by somebody else who is signed in on this computer" | Choose another port in Settings › Services |
| "The Ollama on this port belongs to somebody else" | Start your own Ollama on another port and enter that port in Settings › Services |

## 8. Test evidence

`crates/nexus-{runtime,proxy,router9}/tests/account_lock.rs` start the real program and call it as this account and as `nobody`, with and
without the lock. TESTRUNS
