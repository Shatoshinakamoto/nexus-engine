# Trusted publishers, votes and kept items (`share/publishers.json`, `share/votes.json`, `share/keep.json`)

Written and read by `share_publishers.rs`, `share_vote.rs` and `share_keep.rs` in `crates/nexus-runtime/src/` (community
sharing hub plan rows CSH-54, CSH-57, CSH-50, CSH-51 and CSH-52). They live in `<swarm folder>/share/`. Feature page:
[features/community-sharing-hub.md](../features/community-sharing-hub.md), sections 4j to 4l. Security references:
CWE-20, CWE-200, CWE-345, CWE-362, CWE-400, CWE-636, CWE-732, NIST AC-3, NIST SI-7.

The files are made by the person's own choices. NEXUS adds no entry of its own, except kept items after the person
switched "Keep such items by itself" on: a fresh install has none of them. No file is sent anywhere.

## `publishers.json`

```json
{"trusted": [
  {"key": "<64 hex characters>", "name": "Ada", "since": "2026-12-26T14:00:00Z", "seen": "2026-12-26T14:00:00Z"}]}
```

| Field | Type | Allowed | What it is for |
|---|---|---|---|
| `key` | text | 64 small hex digits | the Ed25519 key that signs the listings. The key is the identity |
| `name` | text | at most 60 characters, no control or direction characters; may be empty | your own label |
| `since` | text | a UTC time | when you trusted the key |
| `seen` | text | a UTC time | listings that arrived later count as new |

At most 256 keys and 256 KiB. Add or remove an entry with "Trust this publisher" and "Stop trusting", or with
`POST /v1/nexus/swarm/share/publishers`. Only the owner of the computer decides about entries.

## `votes.json`

A map from the address of an item to what this computer knows about it.

| Field | Type | What it is for |
|---|---|---|
| `tried[]` | list | what the item was used with here: `with` (`sha256:<model file>`, for an adapter) and `label` (the model's name for your own screen, never sent) |
| `given[]` | list | the votes given here: `works`, `with`, `at` (seconds since 1970) |
| `counts[]` | list | the last counts from the hub, counted here: `with`, `works`, `broken` |
| `asked`, `touched` | number | when the hub was asked last, and when the entry was last changed (seconds since 1970) |

Limits: 1,000 items (the oldest go first), 16 models per item, 32 counted pairs per item, 16 MiB.

## `keep.json`

```json
{"cap_gb": 20, "items": [
  {"cid": "bafkrei...", "root": "bafybei...", "since": 1798300000, "until": 1799509600, "announced": true, "auto": true}],
 "help": true, "helped_at": 1798300000, "not_these": ["bafkrei..."]}
```

| Field | Type | Default | Allowed | What it is for |
|---|---|---|---|---|
| `cap_gb` | number | 20 | 1 to 2,000 | the most that shared data may take, in GB (10^9 bytes). A large value can fill the drive down to the free space that the growth limits keep |
| `items[].cid` | text | - | address of a signed manifest | the item this computer promised to keep |
| `items[].root` | text | - | content address | its files; they are never cleared while the promise holds |
| `items[].since`, `until` | number | - | seconds since 1970; at most 30 days apart when made here | the period. An entry whose time is over has no effect and goes at the next change |
| `items[].announced` | true or false | false | - | the hub took the signed promise |
| `items[].auto` | true or false | false | - | this computer made the promise by itself, because `help` is on |
| `help` | true or false | false | - | "Keep such items by itself". Security: a standing permission to share installed items and to say so on the hub; leave it off unless you want that (NIST AC-3) |
| `helped_at` | number | none | seconds since 1970 | the last look for items in need; the next one is 12 hours later |
| `not_these` | list | empty | at most 500 item addresses | items whose promise you ended; `help` leaves them alone |

At most 500 items and 512 KiB. Every entry comes from "Keep it available", or from this
computer itself while `help` is on. Change it with "Keep available" and "Space for
sharing", or with the routes of section 4l; a `cap_gb` changed by hand counts after a restart of the community swarm.

## Security

| Risk | Control |
|---|---|
| Somebody else on the computer reads whom you trust or what you used | all three files are readable for your account only (CWE-732) |
| A name in a listing is taken for a trusted publisher | only the whole key is compared (CWE-345) |
| A damaged file silently becomes an empty one | it is an error (`publishers_unreadable`, `votes_unreadable`, `keep_unreadable`); nothing is written over it (CWE-636) |
| A listed key does harm | trusting skips no check. Remove the key if it was stolen |

## Repair

Stop NEXUS, move the damaged file to another place and start NEXUS again. Without `publishers.json` you trust nobody.
Without `votes.json` the votes on the hub stay, but this computer no longer knows which items you used, so an item must be
used once more before you can vote on it. Without `keep.json` nothing is promised any more and the space is 20 GB again;
promises that your hub knows stay there until they end.
