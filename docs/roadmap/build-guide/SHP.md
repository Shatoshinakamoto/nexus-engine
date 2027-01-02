# Build steps: Sheprd concept rows that are free to build

Written 2027-01-02. Rows and full acceptance text: [SHEPRD-CONCEPTS-PLAN.md](../SHEPRD-CONCEPTS-PLAN.md). Rules and the
completion check: [BUILD-GUIDE.md](../BUILD-GUIDE.md) sections 0 and 1.

## Do not build these: a Claude thread has them

The thread "Brainstorm Sheprd ideas for NEXUS and IDE" reported this on 2027-01-02. The plan on `main` still shows many
of them as open.

- **Built, not yet merged** (branch `claude/shp-eng2-all`): engine halves of `SHP-1` to `SHP-11` and `SHP-13` to `SHP-25`.
- **Built, not yet merged** (network): `SHP-N8`, `SHP-N9`.
- **Being built by that thread:** `SHP-12`, the TandemForge halves of `SHP-1` and `SHP-14`, and the IDE reading of
  `refs/nexus/checkpoints`.

Check these once they are merged; if a row is still open then, ask that thread before you start.

## Free to build: open parts of the fleet rows

Code: `nexus-p2p-network`, `P2P-AI-Gateways/Go/internal/fleet`. Every fleet request is signed by a live member of the same
fleet, and a removed machine is refused first. Read each row's status cell: it lists exactly what is left.

### SHP-N1 membership log: signers, Python node, LAN exchange
1. Add the signer to the desktop (`claude-rust`), then the phone, using the same record format and test vectors.
2. Add the log to the Python node.
3. LAN gossip only after there is a transport that proves both devices' keys, and a way to find a member's address
   without a gateway (the status cell lists both gaps).
Check: a removal travels before additions; a forged or reordered entry is refused by every implementation.

### SHP-N6 smart dispatch: act on the answer
1. `POST /v1/fleet/dispatch` already ranks machines. Add a screen that shows the ranking with the reason for each machine
   that cannot take the job.
2. Start the job on the chosen machine only after the person picks it.
Check: a full or removed machine cannot be chosen; the dispatch is recorded.

![Mock-up, not the real app: choosing a machine for a job](mock-shp-n6-dispatch.png)

### SHP-N7 teleport a workspace
1. Bundle unpushed commits and uncommitted changes; scan for secrets; refuse symbolic links and submodules.
2. Send only to a member of the same fleet; verify the hash; re-check the source right before retiring it.
Check: a planted key stops the send; a source changed in between stops the retire; another fleet's machine is refused.

### SHP-N11 fleet traces and usage
Replicate the session index and token or credit usage, bound to the host id proven in the handshake (never the host
name), with a device-label filter. Add the screen that shows it. Check: a renamed host cannot claim another's rows.

### SHP-N12 shared workspace layout
One document per node with a size and count limit, listing workspaces and agent tabs; every client of the node shows the
same list. Check: an oversize document is refused; two clients agree.

### SHP-N14 fleet machines as local CI runners
A member takes a queued local CI replay job with its own caps and signs the result; it also takes `SHP-24` groups.
Check: an unsigned or forged result is refused; over the cap stops the job.

### SHP-N15 port forwarding: what is left
A screen for the list (`forwards list --json` already gives the data), per-device caps, then UDP and changing ports
without a restart. Windows is checked on the owner's PC (`SHP-PC-N15`). Check: loopback only; over the cap is refused.

## Not listed as anyone's: `SHP-N3`, `SHP-N10`, `SHP-N13`

| Row | Steps | Check |
|---|---|---|
| `N3` tunnel | threat model first; hybrid X25519 + ML-KEM-768 inside the relayed stream using rustls with aws-lc-rs groups, no handshake of our own | the relay sees no plaintext; a wrong key fails closed |
| `N10` typed host API | threat model first (treat it like SSH access); chats, terminals and files through the node API when SSH is off | policy off refuses and logs every call |
| `N13` read-only sharing | live link or snapshot, end-to-end encrypted, admission per guest, revocable | a guest cannot send input; revoke ends the stream |
