# `ide-choice.json`: which IDE NEXUS opens

Feature: [Choose your IDE](../features/ide-chooser.md). Code: `claude-rust/core/src/ide_choice.rs`.

## Location, format, order, reload

- Location: the app data folder of NEXUS Desktop, beside `claude-desktop.json`
  ([where that is](claude-desktop-json.md)).
- Format: one JSON object, version 1, at most 16 KiB. Unknown keys are refused.
- Written only by the page **Choose your IDE**, after your yes in a system pop-up. Please do not edit it by hand.
- No environment variable, settings file, settings bundle, share code, board or hand-off folder reads or writes it.
- Read each time the page opens, on **Check again**, and before every start. No restart is needed.
- A missing file means the defaults. A file that is too large, damaged or of another version means the defaults too, and
  the page says so. NEXUS does not change a damaged file until your next choice.

## Keys

| Key | Type | Default | Allowed values | Required | Description | Security impact and recommended value |
|---|---|---|---|---|---|---|
| `version` | whole number | none | `1` | yes | Format version | Another number makes the file unusable, so the defaults count (fail closed) |
| `chosen` | text | `nexus-p2p-ide` | `nexus-p2p-ide`; `kairos` only in builds for testing while `showOther` is on | no | The IDE that you chose | Everything else reads as the default (CWE-20). NEXUS starts only `nexus-p2p-ide` |
| `showOther` | true or false | `false` | | no | The switch "Show other IDEs (experimental)" | A normal build ignores `true` (NIST CM-7). Recommended: `false` |
| `program` | text or `null` | `null` | A full local path that ends in `p2p-ide.exe` or `p2p-ide`, at most 200 characters | no | The program file that you picked. `null` means the usual place | Checked again before each start: owner, rights, links, name (CWE-426, CWE-59, CWE-732). Recommended: `null` |
| `approved` | object or `null` | `null` | `{path, sha256}` | no | The program that you allowed | An approval covers one file at one place. Every difference asks again (CWE-367, NIST SI-7) |
| `approved.path` | text | none | | yes, inside `approved` | The path you saw | |
| `approved.sha256` | text | none | 64 hexadecimal digits | yes, inside `approved` | SHA-256 of the file you saw | It is not a secret |

The file holds no secret. Its paths can hold your user name, so only you can read it: file mode 0600 on Linux and macOS,
an access list with only your account on Windows (CWE-732).

## Example

JSON has no comments; the lines are explained above.

```json
{
  "version": 1,
  "chosen": "nexus-p2p-ide",
  "showOther": false,
  "program": null,
  "approved": {
    "path": "/usr/bin/p2p-ide",
    "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
  }
}
```

## Start again from nothing

Close NEXUS Desktop and delete the file. The page then shows the default, and the first start asks again.
