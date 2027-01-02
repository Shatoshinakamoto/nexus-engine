# Files of items in use (`share/used.json`, `share/manifests/`, `share/skills/`, `share/skills-kept/`)

Written and read by `crates/nexus-runtime/src/share_installed.rs` and `share_use.rs` (community sharing hub plan rows
CSH-46 and CSH-48). They live in `<swarm folder>/share/`, next to `installed/`. Feature page:
[features/community-sharing-hub.md](../features/community-sharing-hub.md), section 4g. Security references: CWE-20,
CWE-22, CWE-59, CWE-345, CWE-367, CWE-377, CWE-400, CWE-636, CWE-732, NIST AC-3, NIST CM-11, NIST SI-7.

| Path | What it holds | Written by | Read by |
|---|---|---|---|
| `installed/<address>/` | the files of one installed item, exactly as the publisher signed them | the fetch routes and the hub download | the list, `share/use`, seeding |
| `manifests/<address>.json` | the signed listing of an installed item, byte for byte as it was published. With it an item can still be checked when it is no longer in the local search | every download that installs an item (from peers, public IPFS or a hub), and `share/use` for an item that was installed before 2026-12-22 | the list and `share/use`; the signature and the address are checked on every read |
| `used.json` | which quorum, skill folder or model was made from which item | `share/use`, `share/stop`, `share/remove` | the same routes and the list |
| `skills/<name>/` | the copy of a skill that is in use | `share/use` | your Develop chats, once you attach the folder |
| `skills-kept/<name>-<time>/` | a copy in which you had changed or added a file when the skill was stopped or replaced by another version | `share/stop`, `share/remove`, `share/use` | nothing in NEXUS. It is yours |
| `.use-<random>/` | a private working folder of a running request | `share/use` | the same request; it is deleted at the end, and a left-over one after 24 hours |

Two uses are kept elsewhere, because the parts of NEXUS that already own them keep their own record:

- An adapter in use is an adapter generation of its model, in `<models folder>/.nexus-generations/`. Its entry in
  `index.json` has a field `hub` with the address of the item, the strength limit it was checked with, the strongest
  change that was measured, and the generation that was in use before it.
- A quorum in use is in the quorum list of the runtime (`<models folder>/.nexus-fourth-mode-state.json`), and a
  `.nexus` or `.nxm` model lies in the models folder as `hub--<package name>.<ending>`.

## Format of `used.json`

```json
{"format": "nexus-share-used-v1",
 "uses": [
  {"cid": "bafkrei<52 characters>", "kind": "quorum", "publisher": "<64 hex characters>",
   "package": "release-council", "name": "hub-release-council-0a1b2c3d", "sha256": "<64 hex characters>"},
  {"cid": "bafkrei<52 characters>", "kind": "skill", "publisher": "<64 hex characters>",
   "package": "tidy-pack", "name": "tidy-names"},
  {"cid": "bafkrei<52 characters>", "kind": "model", "publisher": "<64 hex characters>",
   "package": "small-model", "name": "hub--small-model",
   "files": [{"file": "hub--small-model.nexus", "bytes": 123456, "changed_ms": 1797936000000}]}]}
```

| Field | Type | Allowed | What it is for |
|---|---|---|---|
| `format` | text | `nexus-share-used-v1` | anything else counts as damaged |
| `cid` | text | an item address | the item this was made from |
| `kind` | text | `quorum`, `skill`, `model` | what was made |
| `publisher`, `package` | text | 64 hex characters; a package name | only another version of this package by the same publisher may take the place of what was made |
| `name` | text | small letters, digits and single `-`, at most 64 characters; a model name starts with `hub--` | the quorum's id, the skill folder, or the start of the model names |
| `sha256` | text, quorums only | 64 hex characters | tells whether you changed the quorum since |
| `files` | list, `.nexus` and `.nxm` models only | file names that start with `hub--`, size and change time | which files in the models folder were put there. A file with another size or change time is not deleted |

## Limits and checks

| Rule | Value | Why |
|---|---|---|
| `used.json` size and records | 1 MiB, 600 records | bounded read and growth (CWE-400) |
| Unknown field, wrong form, unknown `format` | the whole file counts as damaged: the list shows no quorum, skill or model as used, and use, stop and remove answer `used_unreadable` | the file says what may be replaced and deleted, so a doubtful one must not be acted on (CWE-636) |
| Permissions | every file and folder here is created for your account only, and no copied file is executable | CWE-732 |
| Links | never followed, neither for a folder nor for a file in it | CWE-59 |
| A file of an item counts | only with the signed size and SHA-256, taken from the same bytes that are used | CWE-345, CWE-367 |
| Items listed | the 200 newest of at most 2,000 folders | CWE-400 |

## Entries

These files have no fixed entries and nothing ships in them. An entry is added when the owner uses an item (by the
runtime, at the owner's request) and leaves when the owner stops or removes it. The formats were added 2026-12-22 for
CSH-46 and CSH-48.

## Changing them safely

- Use the card "My community items" or `nexus share stop` and `remove`. They keep the record and the files in step.
- You may edit the files in `skills/<name>/`: they are your copy. When you stop the skill, a changed copy is moved to
  `skills-kept/` and stays there until you delete it.
- To start over with a damaged `used.json`, move it out of the folder. Quorums, skill folders and models that were
  made before then count as yours: they stay until you delete them yourself.
- Do not edit files in `installed/`. A changed file is refused at the next use (`files_changed`).
- The owner of the computer decides what is used; nobody else approves it.

## Risks of a wrong value

- A forged record in `used.json` could make "Stop using" take away a quorum, a skill folder or a `hub--` file that was
  not made from the item. The names are limited to the community's own forms, a changed quorum or folder is kept (a
  quorum that a newer version replaces moves to `mine-<package>-<number>` in the quorum list), and
  the file can only be written by your account.
- Without `manifests/<address>.json`, an item that is no longer in the local search is not listed any more, because
  nothing about it could be shown as true. Its files are still there; `nexus share remove <address>` deletes them.
