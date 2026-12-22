# `scripts/rust_toolchain.py` - check the pinned Rust release

**Purpose.** [`rust-toolchain.toml`](../configuration/rust-toolchain.md) pins the one Rust release that builds this
repository. A pin is only useful when four things stay true: the file really names one exact release, the compiler
that starts in the checkout really is that release, the container files build with the same release, and the release
does not grow old. This script checks those four things and prints the pinned version for other scripts, so that no
second copy of the version is needed.

It was added on 2026-12-22, after a clippy lint that was new in Rust 1.100 failed `main` with no code change while a
cloud machine with an older `stable` reported the same code as clean.

This is repository tooling. No crate, package, desktop app or container image reads it.

**Synopsis.**

```
python3 -I scripts/rust_toolchain.py pinned    [--repo DIR]
python3 -I scripts/rust_toolchain.py check     [--repo DIR] [--no-rustc]
python3 -I scripts/rust_toolchain.py freshness [--repo DIR] [--max-age-days N] [--manifest-file FILE] [--today YYYY-MM-DD]
```

**Privileges.** An ordinary user. No root. It changes no file. `check` starts `rustc --version`, which lets rustup
download the pinned release when it is missing. `freshness` makes one HTTPS request to `static.rust-lang.org`,
unless `--manifest-file` is given.

## What each sub-command does

| Sub-command | What it does | Network |
|---|---|---|
| `pinned` | Prints the pinned release, for example `1.100.1`, and nothing else. | no |
| `check` | Five checks: the file names one exact release `X.Y.Z`; `components` lists `rustfmt` and `clippy`; `rust-version` in `Cargo.toml` (the oldest Rust the workspace supports) is not newer than the pin; the container files build with the image of the pinned release (next section); `rustc --version`, started in the repository folder, is the pinned release. | only if rustup has to download the release |
| `freshness` | Reads the newest stable release and its date from the official stable channel manifest and compares it with the pin. Compares the container files with the pin as well. | yes, one request (none with `--manifest-file`) |

`freshness` knows four states:

| State | Meaning | Exit code |
|---|---|---|
| current | The pin is the newest stable release. | 0 |
| behind | A newer release exists. It is at most `--max-age-days` old and less than two feature releases ahead. The output says how many days are left. | 0 |
| stale | A newer release exists and is older than `--max-age-days`, **or** the newest release is two or more feature releases ahead (for example pin 1.100.1, newest 1.102.0). | 1 |
| ahead | The pin is newer than the manifest. This happens only with an old manifest copy. | 0 |

The second stale rule exists because the manifest gives only the date of the newest release, so every new release
would restart the day count. With it, a pin is reported as merely "behind" for one release cycle (about six weeks)
at the very most. No option switches that rule off.

### Container files

rustup does not choose the image that a container build starts from, so each container file names the Rust release
itself. The script has a fixed list of them (`CONTAINER_FILES`): `Dockerfile` and `deploy/nexus-stuns/Containerfile`.
For every `FROM` line in these files whose image has `rust` in its name, only one form is accepted:

```
FROM docker.io/library/rust:1.100.1-bookworm@sha256:<64 hex digits> AS build
```

That is the official image (`rust` or `docker.io/library/rust`), a tag that starts with exactly the pinned release, and
a digest. Anything else fails: another release, `rust:1-bookworm`, a tag without a digest, another registry or image, and
an image written with a variable (`FROM ${BASE}`), because nobody can tell what it starts from. A file of the list that
is missing, or a `FROM` line that the script does not understand, ends it with exit code 2.

The digest decides which image is used, and the tag beside it is only a label. The script cannot see a digest that
belongs to another release. So each container file compares the compiler in its image with `rust-toolchain.toml` in its
first step, and the build stops when they differ.

## Options

| Option | Sub-command | Argument | Default | What it does | Security note |
|---|---|---|---|---|---|
| `--repo` | all | an existing folder | the repository that holds the script | The repository root to check. | Only `rust-toolchain.toml`, `Cargo.toml` and the container files in that folder are read, and `rustc` is started there. |
| `--no-rustc` | `check` | none | off | Checks the files only and does not start `rustc`. For machines without Rust, such as the CI job that runs the Python tests. | Weaker: an override such as `RUSTUP_TOOLCHAIN` is not noticed. The output says that the compiler was not checked. |
| `--max-age-days` | `freshness` | whole number, 0 to 365 | `14` | How many days the pin may stay behind a newer release. `0` means the pin must follow on the release day. | A larger number weakens the check. Record the reason in `docs/SECURITY-LOG.md` when you use one. Values above 365 are refused, and two feature releases behind is stale whatever this value is. |
| `--manifest-file` | `freshness` | an existing file, at most 8 MiB | none | Reads a saved copy of the manifest instead of the network. For tests and machines without network. | The copy is as trustworthy as its source. An old copy can make a stale pin look current, so the output names the source ("a local manifest copy"). |
| `--today` | `freshness` | `YYYY-MM-DD` | today (UTC) | Judges as of that day. For tests and for reading an old result again. | A day in the past can make a stale pin look current. Do not use it in a real check. |
| `-h`, `--help` | all | none | | Prints the usage text. | |

There is no option for the address of the manifest. The script asks one fixed HTTPS address,
`https://static.rust-lang.org/dist/channel-rust-stable.toml`, and refuses redirects. Options such as `--url`,
`--host` or `--insecure` do not exist, by design.

## Environment, exit codes, output

| Variable | Read by | Effect |
|---|---|---|
| `HTTPS_PROXY`, `NO_PROXY` | Python's `urllib` (`freshness`) | The request goes through the proxy, as for every other tool on the machine. Certificate checking stays on. |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | Python's TLS library (`freshness`) | Extra trusted certificates, for example of a company proxy. |
| `RUSTUP_TOOLCHAIN` | rustup (`check`) | Overrides the pin for that process. `check` then reports a mismatch, which is what it is for. |
| `RUSTUP_AUTO_INSTALL` | rustup (`check`) | `0` stops rustup from downloading a missing release. `check` then exits with 3 and shows rustup's message. |
| `PATH` | the script (`check`) | Finds `rustc`. |

The script itself reads no other variable and no secret.

| Exit code | Meaning |
|---|---|
| 0 | All checks passed, or the pin is current or still within the allowed days and the container files follow it. |
| 1 | A check failed (`check`), or the pin is stale or a container file does not follow it (`freshness`). |
| 2 | Wrong usage, or the pin file is missing, malformed, not an exact release or has a `path` key, or a legacy file named `rust-toolchain` lies next to it, or a container file of the list is missing or cannot be read. |
| 3 | Could not find out: `rustc` is missing or failed, the manifest could not be fetched or read. This is never reported as "good". |

Output is plain text on standard output, one line per check: `ok`, `FAIL` or `note`, then `PASS` or `FAILED`.
`freshness` prints the pinned release, the newest release with its date, a `containers` line or one `STALE` line for
each container file that does not follow the pin, then a `PASS` or `STALE` line for the pin. Errors go
to standard error as one line that starts with `ERROR` (exit 2) or `UNKNOWN` (exit 3), with no stack trace.

## Examples

```bash
# Basic: which release is pinned?
python3 -I scripts/rust_toolchain.py pinned
#   1.100.1

# Common: before a local replay of the Rust CI steps. The first call downloads the pinned release if needed.
python3 -I scripts/rust_toolchain.py check
#   ok    rust-toolchain.toml pins Rust 1.100.1
#   ok    components include rustfmt, clippy
#   ok    minimum Rust in Cargo.toml (1.95) is not newer than the pin
#   ok    the container files build with the Rust 1.100.1 image: Dockerfile, deploy/nexus-stuns/Containerfile
#   ok    rustc in this checkout is 1.100.1
#   PASS

# Common: is it time to raise the pin?
python3 -I scripts/rust_toolchain.py freshness
#   pinned         Rust 1.100.1 (rust-toolchain.toml)
#   newest stable  Rust 1.100.1, published 2026-11-27, 25 day(s) ago (static.rust-lang.org)
#   containers     Dockerfile, deploy/nexus-stuns/Containerfile build with the pinned release
#   PASS  the pin is the newest stable release

# A machine without Rust (files only).
python3 -I scripts/rust_toolchain.py check --no-rustc

# In another script: use the pinned version without writing it a second time.
PINNED="$(python3 -I scripts/rust_toolchain.py pinned)"
rustup toolchain install "$PINNED" --profile minimal --component rustfmt --component clippy

# Advanced: no network. Save the manifest on a machine that has network, then judge with the copy.
curl --fail --proto '=https' --tlsv1.2 -o /tmp/channel-rust-stable.toml \
  https://static.rust-lang.org/dist/channel-rust-stable.toml
python3 -I scripts/rust_toolchain.py freshness --manifest-file /tmp/channel-rust-stable.toml

# Advanced: an override is noticed (exit code 1).
RUSTUP_TOOLCHAIN=1.95.0 python3 -I scripts/rust_toolchain.py check
#   FAIL  rustc in this checkout is 1.95.0, not the pinned 1.100.1. Is RUSTUP_TOOLCHAIN set, ...
#   FAILED
```

`python3 -I` (isolated mode) keeps Python from loading modules from the current folder or from `PYTHONPATH`.

## Security

Threat model: the repository files are project files, but they are parsed strictly all the same. The manifest
comes from the network and is untrusted. The script runs with the developer's rights and must never turn "I could
not find out" into "everything is fine".

| Threat | Control | Reference |
|---|---|---|
| The request is sent to another host, or over plain HTTP | One fixed HTTPS address in the code, no option to change it, redirects refused, certificate and host name checked by Python's defaults. | CWE-918, CWE-601, CWE-319, CWE-295; NIST SP 800-53 SC-8, SC-23 |
| A hostile or broken manifest | Only the fields `date` and `pkg.rust.version` are read, each through a full allow-list pattern. Nothing from the manifest is run, written to disk or passed to a shell. | CWE-20 |
| An endless or huge download, a server that never answers | 8 MiB cap, 30 second limit. | CWE-400, CWE-770 |
| A value from a file ends up on a command line | The pin must match `X.Y.Z` in full before it is printed or compared. `rustc` is started from a fixed argument list, with no shell. | CWE-20, CWE-78 |
| Error text carries terminal control characters or forged log lines | Every error is printed as one line, cut in length, with each non-printable character replaced. Of the output of `rustc` or rustup only the last two lines are shown. A refused value from the pin file is shown escaped and cut to 80 characters. | CWE-150, CWE-117 |
| A moving name passes as a pin | `stable`, `beta`, `nightly`, `1.100`, dated names and pre-releases are refused. | NIST SP 800-53 CM-2 |
| Another file or setting quietly replaces the pin | A legacy `rust-toolchain` file is refused; the compiler that really starts is compared with the pin. | NIST SP 800-53 CM-2 |
| A toolchain file makes the script start a program of its choosing | The key `path` (a local folder with a custom compiler) is refused before `check` starts `rustc` in that folder. Do not point `--repo` at a folder you do not trust all the same: rustup itself reads more than this script checks. | CWE-426, CWE-829 |
| A container build uses another compiler, or an image that somebody moved to other code | Only the official image of the pinned release with a SHA-256 digest passes; every form that cannot be judged is refused; a missing file is an error; the container files check the compiler in the image while they build. | CWE-829, CWE-1104; NIST SP 800-53 CM-2, NIST SP 800-161 SR-3 |
| The pin grows old | `freshness` fails on a stale pin; `--max-age-days` is capped and cannot switch off the two-release rule. | NIST SP 800-53 SI-2, CWE-1104 |
| A network problem looks like a pass | Exit code 3 and an `UNKNOWN` line. The word `PASS` is printed only after a real comparison. | fail closed |

Dependencies: Python 3.11 or newer, standard library only (`tomllib`, `urllib`, `subprocess`, `argparse`). No
third-party package, so there is nothing to check against the advisory databases beyond Python itself. For `check`:
rustup and the pinned Rust release.

Limits and known risks:

- `freshness` reports and changes nothing. The workflow ["Rust pin age"](../configuration/rust-pin-age-workflow.md)
  runs it once a week and turns red on exit code 1, 2 or 3; raising the pin is a commit that a person or a thread
  makes.
- It knows only the date of the newest release. A point release restarts the day count; the two-release rule
  bounds that to one release cycle.
- It does not read Rust's security advisories. "Raise at once for an advisory" is a rule for people; the script
  only tells that a newer release exists.
- `check` sees `RUSTUP_TOOLCHAIN` and folder overrides only when it runs in the same environment as the build.
  `cargo +name` on a single command is not visible to it.
- It does not ask the registry about the images. It cannot tell that Docker Hub has a newer build of the same release
  (the same tag with newer Debian packages). The digest is looked up again with every raise of the pin.
- It finds Rust images by the word `rust` in the image name. A builder image without that word in its name, or Rust
  installed with a download inside the file, is not seen by the script. A test catches a container file outside the
  list that mentions `cargo` or `rustup`.
- It trusts the manifest for the newest release and its date. A wrong manifest could hide a new release for a
  while; it could not make the build use another compiler, because the script changes nothing.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `ERROR rust-toolchain.toml: channel must be one exact release such as "1.100.1", not 'stable'` | A moving name is in the file. Write the exact release. |
| `ERROR a file named rust-toolchain lies next to rust-toolchain.toml ...` | Delete the file `rust-toolchain`; rustup would use it instead of the pin. |
| `ERROR rust-toolchain.toml: the key path is not allowed; name a release with channel` | Remove `path` from the file. A local compiler folder is not a pinned release. |
| `FAIL  Cargo.toml asks for Rust X or newer, but the pin is Y` | `rust-version` was raised above the pin. Raise the pin, or lower `rust-version`. |
| `FAIL  <file>, line N: the image ... brings Rust X, but rust-toolchain.toml pins Y; change the tag and the digest` | The pin was raised and the container file was not, or the other way round. Look up the new digest (steps on the [`rust-toolchain.toml` page](../configuration/rust-toolchain.md)) and change both parts of the `FROM` line. `freshness` prints the same text after `STALE`. |
| `FAIL  <file>, line N: the image ... is not the official image in the form rust:Y-VARIANT@sha256:DIGEST` | The `FROM` line has no digest, no exact release, or another image. Write it in the accepted form. |
| `ERROR <file> is missing in ...; it is on the list CONTAINER_FILES of this script` | The file was moved or deleted, or the weekly workflow does not download it. Change the list in the script and the download list of the workflow together. |
| `FAIL  rustc in this checkout is X, not the pinned Y` | `RUSTUP_TOOLCHAIN` is set, a folder override exists (`rustup override list`), or Rust was installed without rustup. |
| `UNKNOWN rustc is not installed or not on PATH` | Install rustup from https://rustup.rs, or use `--no-rustc` for a files-only check. |
| `UNKNOWN rustc --version failed: error: toolchain '1.100.1-...' is not installed / help: run ...` | rustup's automatic install is switched off (`RUSTUP_AUTO_INSTALL=0`). Run `rustup toolchain install` inside the checkout. |
| `UNKNOWN the stable channel manifest could not be fetched: ...` | No network, a proxy that blocks the host, or a redirect. Fix the network, or use `--manifest-file` with a fresh copy. |
| `STALE the pin has been behind for more than 14 day(s)` | Raise the pin: steps on the [`rust-toolchain.toml` page](../configuration/rust-toolchain.md). |
| `STALE the pin is 2 feature releases behind the newest stable release` | The same, and it is overdue. |
| `error: argument --max-age-days: expected a whole number of days from 0 to 365` | The value is out of range. |

## Tests

`tests/test_rust_toolchain.py` (41 tests, no network, no `rustc`): exact releases pass and moving or hostile values
are refused (`stable`, `nightly-2026-12-01`, `1.100`, `1.100.1-beta.2`, `1.100.1; rm -rf /`, `$(id)`); a missing or
malformed file gives exit code 2 with no stack trace; a `path` key and a legacy `rust-toolchain` file are refused; a
hostile value is printed as one short safe line; the minimum-Rust comparison; the `rustc --version` line, including a beta compiler that must not equal a pin; error text of another
program is shortened and loses its control characters before it is printed; strict manifest
parsing, where a bad manifest is "unknown"; the fixed address, refused address options and refused redirects; the
freshness states, the two-release rule and the option ranges; the container files (5 accepted and 22 refused images,
joined lines, comments and stage names, missing, huge and binary files, hostile text); and the repository's own pin file
and container files, including the line that stops an image build with another compiler.

```bash
python3 -I -m unittest discover -s tests -p "test_rust_toolchain.py"
```

## Test evidence

- [`HistoryTest/runs/2026-12-22_131800Z_ci-rust-toolchain_a959317/`](../../HistoryTest/runs/2026-12-22_131800Z_ci-rust-toolchain_a959317/RUN.md): the unit tests (30 pass), the script on the
  real pin (8 cases, among them an override that must fail and three refused options), and the release lookup of
  2026-12-22.
- [`HistoryTest/runs/2026-12-22_185833Z_ci-rust-toolchain_4bbd624/`](../../HistoryTest/runs/2026-12-22_185833Z_ci-rust-toolchain_4bbd624/RUN.md): `check` and
  `freshness` with container files that are behind and with the new ones, and the 41 unit tests on Python 3.11 and 3.13.
