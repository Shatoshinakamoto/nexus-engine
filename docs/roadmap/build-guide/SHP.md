# Full build steps: Sheprd concept rows

Written 2027-01-02. Rows and full acceptance text: [SHEPRD-CONCEPTS-PLAN.md](../SHEPRD-CONCEPTS-PLAN.md). Rules and the
completion check: [BUILD-GUIDE.md](../BUILD-GUIDE.md) sections 0 and 1. Every row here was not `[x]` in the plan on `main`
on 2027-01-02. **Re-read the status cell first.** The Claude thread "Brainstorm Sheprd ideas for NEXUS and IDE" is active:
it was asked which rows it is building; if a row has an open pull request, leave it.

Rules for all rows: concepts only, copy no code from the source project; agents never run what a person did not approve;
a hint is never permission; secrets are redacted before anything is stored or sent; new routes pass the local request gate.

Targets: **E** engine and `nexus` command (`claude-rust/core/src`, `crates/`), **I** `nexus-p2p-ide`, **T** TandemForge,
**N** `nexus-p2p-network`.

## Order

`SHP-22` (one command table) and `SHP-13` (event cursors) first, then `SHP-11`, then the engine halves, then fleet rows.

## Engine halves of rows the IDE already has

The IDE code is the reference for behaviour: same rules, same refusals. Write engine tests with the same cases.

| Row | What the IDE has | Steps for the engine half | Check |
|---|---|---|---|
| `SHP-1` path locks | `core/src/agent_locks.rs` | port the rules into `claude-rust/core`; agent write tools (`agent_tools.rs`) claim before writing and release at turn end; force unlock only by the person | `src/foo` and `src/foobar` do not conflict; a cycle is refused at once; idle lock expires |
| `SHP-2` checkpoints | `checkpoints.rs` | hidden refs `refs/nexus/checkpoints/<branch>/<n>` through a temporary index; newest 50; restore saves first | the person's index is untouched; ignored files and likely secrets left out; refuses during merge |
| `SHP-3` worktrees | `agent_worktrees.rs` | Develop threads (`develop.rs`) may own a worktree under the app data folder; missions in the IDE wired too | never inside the repository; removal needs a report and a second yes |
| `SHP-4` overlap | `agent_locks.rs`, plans | `plan PATH [SYMBOL]` in the engine store; other machines over `nexus-swarm` | two worktrees touching one symbol are reported; a report never blocks |
| `SHP-5` repository memory | Agent workspace panel | same Markdown files, index in catdb or NXDB; two separate character budgets | an unscoped query is refused; a long `MEMORY.md` does not push out recall |
| `SHP-6` review notes | built | nothing for E; check the TandemForge half | notes become one prompt; only new or edited ones |
| `SHP-8` test rail | `testparse.rs`, `docs/features/test-rail.md` | `nexus rail run -- <cmd>` with the same parsers | exit status is the command's; no shell string is built |
| `SHP-9` rewind, fork | Agent chat | same in Develop threads, using `SHP-2` checkpoints | typed confirmation; tool calls are never replayed |
| `SHP-14` budgets | `agent_turn.rs` | one root ledger for `nexus` missions; reserve before dispatch, return on refusal | children share the root's limit; paused means nothing is dispatched |
| `SHP-17` machine lease | gateway queues (N built) | engine side: ask the gateway for the lease before driving a machine; person beats agent beats automation | a person takes over at once; watchers cannot type |

The IDE screens these rows extend are pictured in `nexus-p2p-ide`, `docs/images/` (for example `review-change.png`).

## New engine rows

### SHP-7 annotate a page, SHP-19 needs-you, SHP-21 add-ons
Steps and mock-ups: [BUILD-GUIDE.md section M](../BUILD-GUIDE.md).

### SHP-22 one command catalog
Where: `claude-rust/core/src/bin/nexus-develop.rs`, `nexus.rs`, `mcp_bridge.rs`.
1. One table: name, arguments with types and limits, who may call it.
2. Generate the subcommands, MCP tools and palette entries from it.
3. Move existing actions over one group at a time.
Check: a test walks the table and finds each entry in all three places; an unknown argument is refused.

### SHP-13 event stream with cursors
Where: `coord.rs`, `develop.rs`.
1. Number each stored event; a cursor is `INSTANCE:SEQ`.
2. Add `wait --after CURSOR` with a time limit. A cursor from another instance is an error, not silence.
Check: no event is lost or repeated across a restart; waiting uses no busy loop.

### SHP-11 durable turns
Where: `develop.rs`, `coord_runner.rs`, held tool calls.
1. Write the turn and its queue (prompt, attachment paths, origin) to disk before dispatch.
2. After a crash, hold everything for review. Set `dispatch_uncertain` when a send may already have happened.
Check: kill between write and send, and between send and answer; nothing is sent twice without the person.

### SHP-10 review service over MCP
Where: the Quality hub code behind the Develop Quality tab, `mcp_bridge.rs`.
1. Read-only tool "review this change" and a tool that accepts outside findings, size-capped.
2. Outside findings are shown as untrusted text in the Develop rail.
Check: a finding with markup or instructions is shown as text and starts nothing.

### SHP-12 session daemon
Where: `claude-rust/core/src/supervisor.rs`.
1. Threat model first: who may talk to the daemon (same user only, over a private pipe or socket).
2. Add a session role that runs Develop loops; the desktop and IDE attach as clients.
3. A visible way to stop it; it never holds approvals by itself.
Check: close the desktop, the task continues; another user on the machine cannot attach.

### SHP-15 provider failover
Where: the provider error types used by the agent (`agent_stream.rs`).
1. Only a typed usage-limit error triggers the offer, never matched text.
2. Offer "switch and share context with X" or "stay"; queued prompts stay held.
Check: other errors make no offer; a tool call is never sent again.

### SHP-16 traces
1. Index NEXUS sessions with full-text search after redaction; other tools' session files only when switched on.
2. Answer "which session edited this file" and export receipts.
Check: planted keys do not appear in the index; switching a source off removes it from the index.

### SHP-18 and SHP-N7 teleport a worktree
Where: `nexus-swarm`, node workspace sync.
1. Bundle unpushed commits and uncommitted changes; scan for secrets; refuse links and submodules.
2. Send only to a member of your own fleet; verify the hash; re-check the source right before retiring it.
Check: a planted key stops the send; a changed source stops the retire; a wrong machine refuses.

### SHP-20 capped automations
1. Declarative TOML or JSON steps only (pull, run check, start agent). Token and time caps are required.
2. Approval is bound to the SHA-256 of the file; any change needs approval again. Keep the last 50 runs.
Check: over a cap stops the run; an edited file does not run; secrets are filtered from logs.

### SHP-23 demo mode
1. A scripted fake back end behind the same bridge types as the real one, with a journal of what would have happened.
2. Use it in the click-through screenshot scripts.
Check: in demo mode no network call and no file write outside the demo folder.

### SHP-24 local merge queue, and SHP-N14 fleet runners
1. Threads offer a commit. A private checkout builds the future branch and runs the local CI replay once per group.
2. A failure goes back to the thread that caused it (bisect the group). It never pushes by itself.
3. `N14`: a fleet machine takes a queued job with caps and signs the result.
Check: one bad commit in three is found and the other two pass; an unsigned result is refused.

### SHP-25 nightly consolidation
1. Summarise the day's notes and lessons into proposals. Nothing changes memory until the person approves.
Check: a refused proposal leaves memory byte for byte unchanged.

## Fleet rows (`nexus-p2p-network`, `P2P-AI-Gateways/Go/internal/fleet`)

Every fleet request is signed by a live member of the same fleet; a removed machine is refused first. Threat model before
code for `N3`, `N9`, `N10`.

| Row | Steps | Check |
|---|---|---|
| `N1` remaining | signers in desktop and phone, Python node, LAN gossip only with a transport that proves both keys (status lists the gaps) | a removal travels before additions; a forged entry is refused |
| `N3` tunnel | hybrid X25519 + ML-KEM-768 inside the relayed stream using rustls with aws-lc-rs groups; no handshake of our own | the relay capture holds no plaintext; a wrong key fails closed |
| `N6` remaining | from the ranked answer, start the job on the chosen machine after the person's yes | a full or removed machine is not chosen |
| `N8` borrow a sandbox | the same claim commands as local, on a fleet machine, with its caps | claim beyond the cap refused; release on disconnect |
| `N9` phone control | pairing code confirmed on both sides; follow and answer; notifications without text by default | one-sided confirmation does not pair; revoked phone refused |
| `N10` typed host API | chats, terminals and files through the node API when SSH is off, with the same permissions as SSH | policy off means every call refused and logged |
| `N11` fleet traces | replicate the session index and usage, bound to the proven host id | a renamed host cannot claim another's rows |
| `N12` layout document | one bounded document per node | oversize refused; two clients see the same list |
| `N13` read-only sharing | live link or snapshot, end-to-end encrypted, admission per guest, revocable | guest cannot send input; revoke ends the stream |
| `N15` port forward remaining | a UI for the list, per-device caps, then UDP and reload without restart; Windows on the owner's PC | only loopback; over the cap refused |

![Mock-up, not the real app: agents waiting, running and done](mock-shp19-needs-you.png)
