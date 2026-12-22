# Community hub files (`share/hub.json`, `hub-state.json`, `revocations.json`, `hub-commons.json`)

Written and read by `crates/nexus-runtime/src/share_hub.rs` (plan rows CSH-10 and CSH-18). They live in
`<swarm folder>/share/`. Feature page: [features/community-sharing-hub.md](../features/community-sharing-hub.md),
section 4b. Security references: CWE-522, CWE-732, CWE-345, CWE-347, NIST AC-3, NIST SC-28.

| File | What it holds | Written by | Format |
|---|---|---|---|
| `hub.json` | the hub settings; can hold the access key | "Community hub" on the desktop card, or `POST .../share/hub/settings` | JSON object: `url`, `access_key`, `mature`, `revocations_url`, `revocations_key` |
| `hub-state.json` | the address it belongs to and where the next page of listings starts | each sync | JSON object: `url`, `after` |
| `revocations.json` | the last good signed revocation list, exactly as the master sent it | each sync, and before a fetch when older than 5 minutes | JSON object: `list` (text) and `sig` (Ed25519 over `NEXUS-SHARE-HUB-REVOCATIONS-V1\n` + list) |
| `hub-commons.json` | what the hub's embodied commons says about its pack listings (replay votes), with the hub address it came from | each sync | JSON object: `url`, `scores` (list of `cid`, `score`, `ok_votes`, `fail_votes`, `warning`) |

Example `hub.json` (placeholder values):

```json
{"url": "https://hub.example.org", "access_key": "", "mature": false,
 "revocations_url": "https://master.example.org", "revocations_key": "<64 hex characters>"}
```

## Entries

These files have no fixed entries: each holds what the owner entered or what the hub and master last sent. Nothing
ships in them. The format was added 2026-12-22 for CSH-10 and CSH-18.

## Changing them safely

- Change the settings through the desktop card or the route, not by hand: the route checks every field and drops a
  saved key when the address changes, so a key is never sent to a different hub.
- `hub.json` is created readable by your account only. Do not loosen that. To keep the key off the disk, leave the
  key field empty and set `NEXUS_SHARE_HUB_KEY` in the environment of a runtime you start yourself. NEXUS Desktop
  does not pass the variable on to the runtime it starts (feature page, section 4b).
- A NEXUS Desktop copy started with `--nexus-data-dir=<folder>` has its own four files, in
  `<folder>/peer-swarm/swarm/share/`, since 2026-12-22. A hub key saved in your usual copy is not known there.
- Deleting `hub-state.json` only makes the next sync start from the beginning. Deleting `revocations.json` removes
  the held list until the next sync: do that only when the status says `revocations_unreadable`.
- The owner of the computer decides which hub and which master key to trust.

## Risks of a wrong value

- A wrong `url` sends your listing requests, and your access key if you enter one, to that address.
- A wrong `revocations_key` means no list verifies, so revoked items are not blocked. The status shows the list
  age: check it after setting the key.
- `hub-commons.json` is display data only and is ignored when its `url` is not the hub now set. Deleting it only
  hides the replay votes until the next sync.
- `revocations.json` is checked against the pinned key on every read; an edited file is refused and blocks fetching
  and seeding until a fresh list arrives (fail closed, CWE-636).
