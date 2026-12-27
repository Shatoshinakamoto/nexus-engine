# MCP servers in a container, in Bubblewrap or in a virtual machine

Status: built 2026-12-26 (row TRC-4 of the plan "Workspaces on peers, and control over where tools run" in
nexus-p2p-network, `docs/roadmap/PEER-SANDBOX-AND-TOOL-CONTROL-PLAN.md`; mono-repo row MCP-ROUTE-02). Requested by Pheonix
on 2026-12-26 (section A-3: choose whether one's own tools are "sandboxed or contained and done in a vm").

Code: `packages/mcp-gateway/src/host/containment.ts` (the walls), `claude-ui/src/components/ServerWalls.tsx` (the picker),
`claude-ui/src/shared/config.ts` and `claude-rust/core/src/config.rs` (the settings),
`crates/nexus-runtime/src/tool_share_connector.rs` (tells a project where shared tools run).

## 1. Overview

An MCP server is somebody else's program. Started the usual way it can read every file you can read. With this setting it
runs behind a wall instead, and you choose per server:

| Choice | Wall | Needs |
|---|---|---|
| This computer | none; it can do whatever you can | nothing |
| Docker, Podman | a container | the engine, and an image that is already on this computer |
| Docker or Podman with gVisor (`runsc`) | a container with a kernel of its own in user space | gVisor in the engine |
| Docker or Podman with Kata or krun | a virtual machine | that runtime in the engine, hardware virtualization |
| Bubblewrap | Linux namespaces; no image needed | Linux with `bwrap` |

## 2. How it works

```mermaid
flowchart LR
  U[Tools page: how a server runs] --> C[settings: contain]
  C --> G[MCP gateway]
  G -- "docker run / podman run / bwrap, stdin and stdout" --> S[MCP server behind the wall]
  G -- "runs_in" --> V[Tools page, tool shares, project runs]
```

The MCP gateway builds the command, starts it without a shell and talks to the server over stdin and stdout as before. The
gateway enforces the wall; the desktop only stores the choice. Every tool in `GET /v1/tools` carries `runs_in`: `host`,
`container`, `vm` or `remote`.

### Settings of one server (`contain` in `NEXUS_MCP_SERVERS`, or the Tools page)

| Key | Type | Default | Allowed | Description | Security |
|---|---|---|---|---|---|
| `with` | word | required | `docker`, `podman`, `bubblewrap` | what builds the wall | |
| `image` | image name | required for engines | a name, best with `@sha256:` | must be on this computer; it is never pulled | pin by digest (CWE-494) |
| `network` | bool | `false` | | `true` gives the internet **and your local network** | leave off (NIST SC-7) |
| `folders` | list | empty | at most 8 `{path, write}` | folders it may see, read-only unless `write` | see section 3 |
| `runtime` | word | the engine's own | `runsc`, `kata`, `kata-runtime`, `io.containerd.kata.v2`, `krun` | another wall inside the engine | stronger than a plain container (NIST SC-39) |
| `memory_mb` | integer | 1024 | 64-65536 | memory limit (engines only) | CWE-400 |
| `cpus` | integer | 2 | 1-64 | processor limit (engines only) | CWE-400 |

`NEXUS_MCP_REQUIRE_CONTAINMENT=true` makes the gateway refuse to start while any stdio server has no wall.

## 3. How it is secure

Assets: your files, keys, network and other programs. The server is not trusted, and a model may steer its arguments.

| Threat | Control |
|---|---|
| It reads your files or keys (CWE-552, CWE-668) | no folder unless you name it. Refused even then: your home folder or anything above it, folders with keys or sign-ins (`.ssh`, `.aws`, `.kube`, `AppData`…), system folders, a container engine's socket. Links are followed before the check (CWE-59) |
| It sends data out | no network by default |
| It gains rights (CWE-250, CWE-269) | not root, no capabilities, no new privileges, a read-only root file system |
| It eats the computer (CWE-400) | limits for memory, processors and 256 processes (containers; Bubblewrap has none, see section 6) |
| The wall is missing and nobody notices (CWE-636) | a wrong setting, a missing program or image stops the server's start; it never starts without its wall instead |
| Someone changes the settings from outside | a change of a wall is shown in the settings comparison and needs the same confirmation as a changed command |
| A secret shows up in the process list (CWE-214) | only names of variables are on the command line |
| Command injection (CWE-78, CWE-88) | an argument list, no shell; image and folder names cannot look like options |

Standards used as a guide: NIST SP 800-190, SP 800-53 AC-6, SC-7, SC-39, CM-7, OWASP ASVS V5, OWASP LLM06. This is no
statement of compliance.

## 4. How to use it

**NEXUS Desktop:** Tools, Gateway, then "Change where it runs" beside the server. Choose the wall, the image, and the folders
it may see. The line beside the server says "Runs directly on this computer" (as a warning), "Runs in a container", "Runs in
a sandbox" or "Runs in a virtual machine". Restart the gateway to apply it.

**Without the desktop:**

```bash
docker pull node:22-alpine
export NEXUS_MCP_SERVERS='[{"name":"files","options":{"type":"stdio","command":"node","args":["/opt/mcp/server.js","/home/me/project"],
  "contain":{"with":"docker","image":"node:22-alpine","folders":[{"path":"/opt/mcp"},{"path":"/home/me/project","write":true}]}}}]'
```

The command (`node` here) is the one inside the image.

**For a project's agent run:** share the tools as before ([tool-share-connector.md](tool-share-connector.md)). The project
sees "in a container" or "in a VM" beside them, and the person who started the run can choose whether tools run on your
computer at all (nexus-p2p-network, `docs/features/tool-places.md`).

## 5. Dependencies

No package was added. Docker, Podman, Bubblewrap and the runtimes are installed by you; keep them current.

## 6. Limitations & known risks

- A container shares this computer's kernel. For a server you do not trust at all choose a VM runtime.
- `network: true` also opens your local network. There is no list of allowed addresses yet.
- Bubblewrap sets no limits for memory, processors or processes.
- Checked on Linux with Docker, Podman and Bubblewrap. gVisor passed all 16 steps of a check on a PC (Docker in WSL 2,
  2026-12-26; its log is not stored here). Kata, krun, Docker Desktop, Windows and macOS were not tried;
  the path translation for Windows has unit tests only (row TRC-9).
- `runs_in` in a tool share is the claim of the computer that shares. The website of another person cannot check it.
- Servers that `npx` would download at start need an image that already holds them, because nothing is pulled and there is
  no network.

## 7. Troubleshooting

| Message or sign | What to do |
|---|---|
| "docker is not installed" or the engine does not answer | Install or start it. The server stays off until then. |
| The image is not on this computer | `docker pull <image>` first. |
| The folder is refused | Choose a folder inside your project, not your home folder. |
| "a folder under /root cannot be used" | The server inside is never root, and the images keep their own `/root` closed. Move the folder, for example to `/srv`. |
| "its command does not exist inside the container" | The command must exist inside the image. |
| "a file it needs is not there inside the container" | Its files must be in a named folder that other users may read. |
| "it ended inside the container before it answered" | Start the command by hand in the same image. Its own output is not shown, because it may hold keys. |
| `NEXUS_MCP_REQUIRE_CONTAINMENT` stops the gateway | One stdio server has no wall. The message names it. |

## 8. Test evidence

| Run | What it showed |
|---|---|
| [2026-12-26_142835Z_mcp-containment_4ca4e65](../../HistoryTest/runs/2026-12-26_142835Z_mcp-containment_4ca4e65/RUN.md) | Cloud: MCP gateway suite, 132 of 132, nothing skipped; servers started for real in Docker, Podman and Bubblewrap |
| [2026-12-26_144254Z_claude-rust_4ca4e65](../../HistoryTest/runs/2026-12-26_144254Z_claude-rust_4ca4e65/RUN.md) | Cloud: desktop core tests, with the settings and the launch |
| [2026-12-26_143941Z_e2e_4ca4e65](../../HistoryTest/runs/2026-12-26_143941Z_e2e_4ca4e65/RUN.md) | Cloud: end-to-end tiers 1 to 4 with release binaries, 234 of 234 |
| [2026-12-26_151400Z_runtime_4ca4e65](../../HistoryTest/runs/2026-12-26_151400Z_runtime_4ca4e65/RUN.md) | Cloud: every nexus-runtime integration test, 1905 passed; 5 need downloaded models and did not run |
| [2026-12-26_162107Z_mcp-containment_a8ab248](../../HistoryTest/runs/2026-12-26_162107Z_mcp-containment_a8ab248/RUN.md) | Cloud: MCP gateway suite, 135 of 135, nothing skipped; a start that fails says why |

On a Windows PC on 2026-12-26, not archived here: 16 of 16 checks with gVisor 20261226.0 in a WSL 2 system with its own Docker
(29.1.3). Before that run a folder under `/root` had failed without a reason; that is fixed.

Not tested yet: gVisor, Kata and krun, Docker Desktop, and Windows or macOS as the host.
