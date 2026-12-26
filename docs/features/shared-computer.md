# NEXUS Desktop on a computer that several people use

*Added 2026-12-26 (`UIX-21`, first step; decision of the owner: system accounts, services locked). Code:
`crates/nexus-p2p-profile/src/{peer_account,local_gate}.rs`, `claude-rust/core/src/{extras,launch,supervisor,app}.rs`,
`claude-ui/src/views/Settings.tsx`. Controls: NIST SP 800-53 AC-3, AC-6, IA-3, SC-7, CM-5; CWE-306, CWE-668, CWE-290, CWE-636.
Roles and models folder (steps 2 and 3, same day): `claude-rust/core/src/{computer_policy,approvals,bridge,winacl}.rs`,
`claude-ui/src/{shared/roles.ts,components/SharedComputer.tsx}`. Reasons: [design](../roadmap/SHARED-COMPUTER-DESIGN.md).*

## 1. Overview

One person is one account of the system. Chats, projects, pictures, keys and settings were separate for each account before. The
runtime and the proxy were not: they listen on 127.0.0.1, and every account on a computer reaches that address. A second person
could use the runtime of the first one, look at its gallery and change some of its safeguards. Now both answer only the account
that started them.

One of these people can be the **manager**. The others are **members**: they chat, make pictures and keep projects as always, but do
not decide about models, safeguards, extra features, outside tools or sharing with other computers.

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

**Roles.** A [file that only an administrator can write](../files/computer-policy.md) names the managers. Without the file there are
no roles. The app reads it before each action that would open the confirmation dialog, and for each changed setting that would.

| Area (word in the file) | A member may not, unless the file allows the area |
|---|---|
| `models` | Download, convert, import, change or remove models, or move the downloads folder |
| `safeguards` | Change safety rules or the checks of the proxy, or show mature models |
| `features` | Turn on extra features, change programs or their arguments, install updates |
| `tools` | Add tool servers, connectors or web access, or let a tool run |
| `sharing` | Join networks or swarms, share or fetch models, change Offline Mode |

Turning off an extra feature or hiding mature models again is always allowed.

**One models folder.** Everybody can enter the same folder in Settings › Models as the first one. A note beside each folder says who
can use it: "Everybody reads, you change", "Belongs to somebody else", "Only you", or the warning "Others can change it".

## 3. How it is secure

| Threat | Control |
|---|---|
| Another account calls the runtime or the proxy (CWE-306, CWE-668) | Refused on every route, `/health` too, before anything reads the request (AC-3) |
| A caller sends a request and closes at once, so that the system no longer names an owner | Refused: only an end that a program still holds counts (CWE-636) |
| Another person starts a program on the port first and collects chats (CWE-290) | The app sends nothing to it, does not count it as running, and says why |
| A page in the window opens the services | The system dialog asks first (CM-5). Closing them again does not ask |
| A member writes an own roles file, or points the app at one (CWE-15, CWE-732) | The place is fixed. The file and its folder must belong to an administrator and be closed for changes by others |
| The roles file is damaged or cannot be read (CWE-636) | Everybody is a member, and the app says why |
| A new sensitive action is forgotten in the list (CWE-862) | It counts as managed. A test asks for every action of the runtime and proxy |
| A changed window asks anyway (CWE-602) | The shell refuses, not the window. Each refusal is in the activity log (AU-2) |
| Many refused calls fill the log (CWE-779) | One line a minute, without text of the caller |

**Who may still call:** programs of the same account; root on Linux; a program with the
[management token](local-request-gate.md), if you started the service with one (the app sets none).

## 4. How to use it

- **In the app:** nothing to do. To open the services for everybody: Settings › Privacy › Other accounts may use the services › Save.
- **Set up roles:** Settings › Privacy › Manager and members › Set up roles. Enter the managers, choose what members may decide too,
  copy the commands and run them once in a terminal with administrator rights. It holds at once.
- **Undo roles:** an administrator deletes the file.
- **Share the models (Linux):** `sudo install -d -o "$USER" -m 755 /srv/nexus-models`, then everybody adds that folder as the first
  one in Settings › Models. Only its owner can add models there.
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
- **Roles hold in NEXUS Desktop.** A member who may use a terminal can call their own runtime directly, use `nexus`, or run another
  program for models. For children, limit in the system which programs their account may start.
- What a member had turned on before the roles were set up stays on until somebody turns it off in that account.
- A member cannot send a request to the manager from the app; they have to ask in person.
- On Windows the note beside a folder does not say whether others can read it, and somebody could create the folder of the roles file
  first. That gives nobody rights: everybody is then a member until an administrator runs the commands.

## 7. Troubleshooting

| What you see | What to do |
|---|---|
| "The manager of this computer decides about …" | Ask a manager, or let the file allow the area for members |
| "The file with the roles cannot be used" | Run the commands from Settings again as an administrator |
| 403 `other_account_refused` | The program runs under another account. Start it as yourself, or open the services in Settings › Privacy |
| "Port 11436 is used by somebody else who is signed in on this computer" | Choose another port in Settings › Services |
| "The Ollama on this port belongs to somebody else" | Start your own Ollama on another port and enter that port in Settings › Services |

## 8. Test evidence

`crates/nexus-{runtime,proxy,router9}/tests/account_lock.rs` start the real program and call it as this account and as `nobody`, with and
without the lock. `computer_policy` and `uix21_a_member_is_refused_what_the_manager_decides` test the roles, and
`claude-rust/scripts/shared-computer-check.sh` tries the real file with two real accounts.
Runs: [runtime, proxy and router with a second account](../../HistoryTest/runs/2026-12-26_193304Z_runtime_6b80194/RUN.md), [desktop job](../../HistoryTest/runs/2026-12-26_195152Z_claude-rust_82d413f/RUN.md), [interface tests](../../HistoryTest/runs/2026-12-26_194743Z_claude-ui_82d413f/RUN.md), [browser test](../../HistoryTest/runs/2026-12-26_194827Z_claude-ui_82d413f/RUN.md).
[Roles with two real accounts](../../HistoryTest/runs/2026-12-26_195346Z_claude-rust_82d413f/RUN.md).
