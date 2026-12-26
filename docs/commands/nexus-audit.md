# `nexus-audit`

Security audits of your own projects. Feature page: [any-project-audit](../features/any-project-audit.md). No special rights are
needed; do not run it as root.

## Synopsis

```
nexus-audit types [--json]
nexus-audit profile <folder> [--json]
nexus-audit plan <folder> --out DIR --own|--authorized "why" [options]
nexus-audit approve --out DIR [STEP...]
nexus-audit run --out DIR [--sarif FILE] [--fail-on error|warning|note]
nexus-audit check <folder> --own|--authorized "why" --out DIR [options]
nexus-audit diff OLD_DIR NEW_DIR [--json]
nexus-audit verify --out DIR ID --by NAME --verdict verified|false-positive --shows TEXT --control TEXT
nexus-audit brief --out DIR ID
nexus-audit record --out DIR
```

## Subcommands

| Name | What it does |
|---|---|
| `types` | lists the kinds of project it knows |
| `profile` | says what a folder contains; runs nothing |
| `plan` | writes `plan.json`: every check, ready, waiting or left out, with the reason |
| `approve` | allows steps that run the project's code. Needs a terminal and a typed code. Without `STEP`: all that wait |
| `run` | runs a plan and writes the report |
| `check` | `plan` and `run` in one go; steps that need approval are left waiting |
| `diff` | new, repaired and unknown findings between two reports |
| `verify` | records that a person proved a finding, or that it is not a problem, with how it was shown and the control |
| `brief` | text for the person or model that repairs one finding |
| `record` | checks the hash chain of a run |

## Options

| Option | Value | Default | Meaning | Security |
|---|---|---|---|---|
| `--own`, `--authorized` | text of 10 to 500 characters | one is required | why you may audit the project | written into plan, report and record |
| `--out` | folder | required | results; outside the project or in its `.nexus-audit` | nothing else is written |
| `--depth` | `quick`, `standard`, `deep` | `standard` | how many checks | |
| `--only` | check id, repeat | all | only these checks | |
| `--rules` | folder | none | rules for Semgrep and YARA | given to the tool read-only |
| `--advisory-db` | folder | none | downloaded advisory database | same |
| `--image` | `TOOL=NAME@sha256:HEX`, repeat | none | run a tool from this image | an image without a digest is refused (CWE-829) |
| `--timeout` | 1 to 86400 seconds | 900; 7200 with `--kernel` | limit per step | |
| `--memory-mb` | 256 to 1048576 | 8192 | limit per step | |
| `--cpus` | 1 to 512 | processors of this computer | limit per step | |
| `--kernel` | | off | use the kernel laboratory | building and booting need approval |
| `--kernel-tree` | folder | the audited folder | the kernel tree when the folder holds patches | your tree is not changed; a copy is used |
| `--patch` | file or folder, repeat | none | patches, in name order | |
| `--kconfig` | `tiny`, `default`, file | `tiny` | base configuration | |
| `--kconfig-line` | `CONFIG_X=y`, repeat | none | extra options | only this form is accepted |
| `--no-sanitizers` | | off | build without KASAN and the other detectors | **weakens the test**: memory errors stay silent |
| `--vm-test` | C file, repeat | none | your test program, run inside the virtual machine | |
| `--vm-memory-mb` | number | 1024 | memory of the virtual machine | |
| `--boot-timeout` | seconds | 600 | limit for a boot | |
| `--sarif` | file | none | extra copy of the SARIF report | |
| `--fail-on` | `error`, `warning`, `note` | none | exit code 1 when such a finding exists | |
| `--json` | | off | JSON instead of text | |
| `--by`, `--verdict`, `--shows`, `--control` | text | required by `verify` | who, result, how it was shown, what was compared | |

## Exit codes, environment and output

`0` fine, `1` findings at or above `--fail-on`, `2` wrong use or a failure. The command reads `PATH` to find tools; tools get a
new, small environment. Output folder: `plan.json`, `report.md`, `report.json`, `report.sarif`, `record.jsonl`, `approvals/`.

## Examples

```bash
nexus-audit check . --own "This is my own project" --out ../audit                       # basic
nexus-audit check . --own "Nightly check of my project" --out ../audit --fail-on error --sarif audit.sarif   # in a pipeline
nexus-audit plan patches/ --own "My driver fix" --out ../audit --kernel --kernel-tree ~/linux --vm-test test.c
nexus-audit approve --out ../audit kernel-build kernel-boot && nexus-audit run --out ../audit
nexus-audit diff ../audit-before ../audit
```
