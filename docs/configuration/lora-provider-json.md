# LoRA provider file (`lora-provider --config`)

> Command: [`nexus-runtime lora-provider`](../commands/lora-provider.md). Feature:
> [lora-training-service](../features/lora-training-service.md). Security: CWE-636 (off by default), CWE-400 (caps),
> CWE-73 (separate folders), NIST AC-3, CM-7.

JSON, at most 1 MiB, any path; links are refused. There is one file and no environment variables for its keys. The program
reads it again before every step and while a job trains: `"level": "off"`, a broken file or a removed file stops the job at
the next training step or the next 32 measured rows, which takes seconds, on a slow machine up to a few minutes. An unknown key is an error, so a mistyped limit never passes silently.

No value is a secret. Key files are named, never contained.

## Keys

| Key | Type | Default | Allowed | Required | Meaning and security effect |
|---|---|---|---|---|---|
| `level` | text | `off` | `off`, `trusted`, `open` | no | The switch. `trusted`: only the keys in `requesters`. `open`: strangers too, but only jobs whose data is `public`. **Recommended: `trusted`** (NIST AC-3) |
| `inbox` | folder | | | yes | Jobs (`*.json`) and sealed data (`<job cid>.nxl`) arrive here. Everything in it is untrusted |
| `outbox` | folder | | | yes | One folder per claimed job for its requester. Counts against the storage cap |
| `work` | folder | | | yes | Plain data while a job trains. Only this program may use it. Put it on an encrypted disk and keep it out of backups (NIST SC-28) |
| `ledger` | folder | | | yes | Signed records and the minutes per day (`.minutes`); may be shared with `distil-auto` |
| `keys` | folder | | | yes | Ledger key and data key, created owner-only (NIST SC-12). Never copy it to another machine |
| `adapter_key` | file | | | yes | Ed25519 key that signs adapters, created owner-only |
| `models` | list | | | yes | Models this machine trains on: `path`, `cid` (as in the jobs), `licence`. The file must match its `cid` before every job |
| `requesters` | list of keys | empty | 64 hex characters each | no | Whose jobs are taken. They go before strangers |
| `scores` | list of paths | empty | files or folders | no | Own signed host cards and benchmark results, for jobs that ask for a score |
| `admitted` | list of keys | empty | 64 hex characters each | no | Whose measurements confirm those results. An open job's score needs one |
| `require_ac_power` | yes/no | `true` | | no | No new job on battery **or when the power state is unknown** (macOS today; Linux and Windows are read) |
| `max_minutes_per_day` | number | 240 | 1..=1440 | no | Training minutes per UTC day, together with `distil-auto` on the same ledger. A job starts only when all its hours still fit |
| `max_hours_per_job` | number | 2 | 1..=24, and within the day | no | Jobs that ask for more are refused. A job is stopped at the hours it asked for |
| `max_ram_mb` | number | 3/4 of free memory | above 0 | no | Jobs that need more are refused; also the cap for the weights in memory |
| `max_data_mb` | number | 16 | 1..=16 | no | Largest training file |
| `max_open_claims` | number | 2 | 1..=16 | no | Claims that may wait for their data at once: this many for named requesters and this many for strangers, one per stranger. A claim whose job file left `inbox` is not counted. Strangers get at most 48 claims in 24 hours |
| `claim_hours` | number | 24 | 1..=168 | no | How long a claim waits for its data |
| `pq` | yes/no | `false` | | no | Also sign with ML-DSA-65 (FIPS 204) |
| `board` | section | none | see below | no | Offer this machine on one training board of a P2P gateway. Without it no offer is written (NIST CM-7) |
| `board.id` | text | | 32 characters `0-9a-f` | yes, in `board` | Id of the board (`p2pai train status`). The offer is refused by every other board (CWE-294) |
| `board.account` | text | | 1 to 64 of `A-Z a-z 0-9 _ -` | yes, in `board` | Id of your key at that gateway, from the same command. **Not the key itself.** It receives the credits |
| `board.price` | number | 0 | 0 to 2^53 - 1 | no | Credits for an accepted adapter. Jobs that allow less are refused (`price_too_low`). A price also excludes models whose licence is non-commercial |
| `board.days` | number | 7 | 1..=30 | no | Life of one offer. It is written again after half of it, so a machine that is gone disappears from the board by itself (CWE-613) |

`inbox`, `outbox`, `work`, `ledger` and `keys` must be five different folders, because the program deletes files in `work`
and other people's files arrive in `inbox`. The parameter, storage and free-space caps come from the
[growth limits](growth-limits.md) file.

`NEXUS_REQUIRE_PQ=1` makes the step refuse records without a post-quantum signature.

## Example

```json
{
  "level": "trusted",
  "inbox": "/srv/nexus-lora/inbox",
  "outbox": "/srv/nexus-lora/outbox",
  "work": "/srv/nexus-lora/work",
  "ledger": "/srv/nexus-lora/ledger",
  "keys": "/srv/nexus-lora/keys",
  "adapter_key": "/srv/nexus-lora/keys/adapter.pk8",
  "models": [
    {"path": "/srv/models/qwen2.5-0.5b-instruct-q4_k_m.gguf", "cid": "bafy...", "licence": "apache-2.0"}
  ],
  "requesters": ["<64 hex characters: the requester's key>"],
  "max_minutes_per_day": 240,
  "max_hours_per_job": 2,
  "max_ram_mb": 4096,
  "board": {"id": "<32 hex characters>", "account": "<your key's id at the gateway>", "price": 0}
}
```

## Licences

A model's `licence` decides whether it may be trained on for others. Unknown licences are refused
(`licence_unknown`), as are licences that forbid offering the model as a service (`licence_forbids_service`). A
non-commercial licence allows unpaid jobs only (`licence_non_commercial`). This is an engineering control, not legal advice.
